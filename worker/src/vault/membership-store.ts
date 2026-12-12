/**
 * Membership log storage. The derived state is cached in memory and in the `meta`
 * table so reads and auth never replay the chain. An append resumes verification
 * from that state (`resumeMembershipChain`, spec §4 "Resuming verification"), so
 * it checks one signature whatever the chain's length; the result equals a full
 * replay. A vault without usable resume facts (last written before they were
 * stored, or by an earlier revision) gets them once, when its object starts, from
 * one full replay outside any request transaction (`backfillResumeFacts`), so a
 * stream of rejected appends never pays for a replay each. If that backfill could
 * not store them, an append falls back to a full replay from genesis, pinned to
 * the stored trust anchor. A rejected event is refused either way: a failed resume
 * never retries as a replay. Every fallback logs the stable code
 * `membership_resume_fallback` with a reason, never state or IDs.
 */
import {
  cjson,
  membershipEventHash,
  parseJson,
  parseMembershipResumePoint,
  resumeMembershipChain,
  verifyMembershipChain,
  verifyMembershipChainForResume,
  type MembershipEvent,
  type MembershipResumePoint,
  type MembershipState,
} from '@ak-vault/protocol';
import { ApiError } from '../http/errors.js';
import { logMembershipResumeFallback, type MembershipResumeFallbackReason } from '../http/operational-logger.js';
import { LIMITS } from '../limits.js';

const STATE_KEY = 'membership_state';
/**
 * `{seq, head, recovery_authors, fenced_role_set}`: the two replay facts a state
 * omits, bound to the state they complete. A plain `meta` row, so no schema change.
 */
const RESUME_KEY = 'membership_resume';

interface ResumeFacts {
  seq: number;
  head: string;
  recovery_authors: string[];
  fenced_role_set: boolean;
}

function predatesCurrentRevision(state: MembershipState): boolean {
  const removals = (state as { removals?: unknown }).removals;
  if (!Array.isArray(removals)) return true;
  return removals.some((r) => typeof (r as { log_head?: unknown } | null)?.log_head !== 'string');
}

export class MembershipStore {
  private cached: MembershipState | null | undefined;

  constructor(private readonly sql: SqlStorage) {}

  /** Current verified state, or null when the vault has no genesis yet. */
  state(): MembershipState | null {
    if (this.cached !== undefined) return this.cached;
    const row = this.sql.exec<{ v: string }>('SELECT v FROM meta WHERE k = ?', STATE_KEY).toArray()[0];
    const state = row ? (JSON.parse(row.v) as MembershipState) : null;
    // A vault created before the signed-wrap-set / removal-fence revision has a
    // state without `removals` and a chain that no longer verifies. Refuse every
    // request to it instead of serving it half-working (see the runbook).
    // A vault from before the removal `log_head` revision stored removals without
    // it, and its chain no longer verifies either: refuse it the same way.
    if (state !== null && predatesCurrentRevision(state)) {
      throw new ApiError('unsupported_version', { message: 'vault predates the current protocol revision' });
    }
    // A state stored before the role fence revision lacks `role_changes` and the
    // removals' `role` and `kind` until the next append re-derives it from the
    // chain. The Worker reads none of them; re-verify the chain before relying on them.
    this.cached = state;
    return this.cached;
  }

  requireState(): MembershipState {
    const state = this.state();
    if (!state) throw new ApiError('not_found');
    return state;
  }

  /** Verify a genesis event on its own (no stored chain). */
  static verifyGenesis(event: unknown, vaultId: string): MembershipResumePoint {
    return verifyMembershipChainForResume([event], { vaultId });
  }

  /**
   * The stored state as a resume point, or why it cannot be resumed from: no stored
   * facts (`missing`); facts for another position, or a state that does not
   * describe the last stored event (`stale`); facts or a point that fail
   * validation (`invalid`).
   */
  private resumePoint(state: MembershipState): { point: MembershipResumePoint; head: string } | { reason: MembershipResumeFallbackReason } {
    const row = this.sql.exec<{ v: string }>('SELECT v FROM meta WHERE k = ?', RESUME_KEY).toArray()[0];
    if (!row) return { reason: 'missing' };
    const last = this.lastEvent();
    if (!last || last.seq !== state.seq) return { reason: 'stale' };
    let facts: Partial<ResumeFacts> | null;
    try {
      facts = JSON.parse(row.v) as Partial<ResumeFacts> | null;
    } catch {
      return { reason: 'invalid' };
    }
    if (facts === null || typeof facts !== 'object') return { reason: 'invalid' };
    if (facts.seq !== state.seq || facts.head !== state.head) return { reason: 'stale' };
    try {
      const point = parseMembershipResumePoint({ state, recovery_authors: facts.recovery_authors, fenced_role_set: facts.fenced_role_set }, last.hash);
      return { point, head: last.hash };
    } catch {
      return { reason: 'invalid' };
    }
  }

  private lastEvent(): { seq: number; hash: string } | undefined {
    return this.sql.exec<{ seq: number; hash: string }>('SELECT seq, hash FROM membership_events ORDER BY seq DESC LIMIT 1').toArray()[0];
  }

  /**
   * Store resume facts for a vault that has none usable, from one full replay of
   * the stored chain pinned to the stored trust anchor. Runs when the object
   * starts, in its own transaction (never a request's, which a rejected append
   * rolls back), so each such vault replays once instead of on every append. The
   * replayed state replaces the stored one only when both describe the last
   * stored event. Anything else stores nothing, and appends keep falling back to
   * a full replay (fail closed). A vault that predates the current revision is
   * left alone: every request to it is refused.
   */
  backfillResumeFacts(): void {
    let state: MembershipState | null;
    try {
      state = this.state();
    } catch {
      return;
    }
    if (state === null) return;
    const found = this.resumePoint(state);
    if ('point' in found) return;
    logMembershipResumeFallback(found.reason);
    let point: MembershipResumePoint;
    try {
      point = verifyMembershipChainForResume(this.chain(), { vaultId: state.vault_id, trustedAnchor: state.trust_anchor });
    } catch {
      return;
    }
    const last = this.lastEvent();
    if (!last || point.state.seq !== state.seq || point.state.head !== state.head || last.seq !== state.seq) return;
    try {
      parseMembershipResumePoint(point, last.hash);
    } catch {
      return;
    }
    this.writeState(point);
  }

  /** Verify `event` as the next event of the stored chain; returns the resulting point without persisting. */
  verifyAppend(event: unknown): MembershipResumePoint {
    const current = this.requireState();
    // The type is only trusted after chain verification below; claiming `rekey` here
    // just selects the looser bound, and the event must still verify as a rekey.
    const requiredRekey = current.rekey_required && (event as { type?: unknown } | null)?.type === 'rekey';
    const lastSeq = LIMITS.membership_events_per_vault - (requiredRekey ? 1 : 2);
    if (current.seq + 1 > lastSeq) throw new ApiError('quota_exceeded', { status: 403 });
    const opts = { vaultId: current.vault_id, trustedAnchor: current.trust_anchor };
    const resume = this.resumePoint(current);
    if ('point' in resume) return resumeMembershipChain(resume.point, resume.head, [event], opts);
    logMembershipResumeFallback(resume.reason);
    return verifyMembershipChainForResume([...this.chain(), event], opts);
  }

  /**
   * The cached state, refused (`internal`) unless it describes the last stored
   * event: a verifier that trusts it instead of replaying the chain fails closed
   * on a state that is behind or beside its own chain.
   */
  verifiedHead(): MembershipState {
    const state = this.requireState();
    const last = this.lastEvent();
    if (!last || last.seq !== state.seq || last.hash !== state.head) throw new ApiError('internal');
    return state;
  }

  /**
   * The verified state at `seq`, below the head: a replay of the stored prefix up to
   * `seq` only, pinned to the stored vault ID and trust anchor.
   */
  stateAt(seq: number): MembershipState {
    const head = this.requireState();
    const prefix = this.sql
      .exec<{ event_json: string }>('SELECT event_json FROM membership_events WHERE seq <= ? ORDER BY seq', seq)
      .toArray()
      .map((r) => parseJson(r.event_json));
    return verifyMembershipChain(prefix, { vaultId: head.vault_id, trustedAnchor: head.trust_anchor });
  }

  /** Every stored event, genesis first (for verifiers that replay the chain). */
  chain(): unknown[] {
    return this.sql.exec<{ event_json: string }>('SELECT event_json FROM membership_events ORDER BY seq').toArray().map((r) => parseJson(r.event_json));
  }

  /** Persist a verified event, its resulting state and resume facts (caller holds the transaction). */
  persist(event: MembershipEvent, next: MembershipResumePoint): void {
    this.sql.exec('INSERT INTO membership_events (seq, hash, event_json) VALUES (?, ?, ?)', event.seq, membershipEventHash(event), cjson(event));
    this.writeState(next);
  }

  /** Store a verified point's state and its resume facts (caller holds the transaction). */
  private writeState(next: MembershipResumePoint): void {
    const state = next.state;
    const facts: ResumeFacts = { seq: state.seq, head: state.head, recovery_authors: next.recovery_authors, fenced_role_set: next.fenced_role_set };
    const upsert = 'INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v';
    this.sql.exec(upsert, STATE_KEY, JSON.stringify(state));
    this.sql.exec(upsert, RESUME_KEY, JSON.stringify(facts));
    this.cached = state;
  }

  /** Drop the in-memory cache (after a rolled-back transaction). */
  invalidate(): void {
    this.cached = undefined;
  }

  eventHash(seq: number): string | undefined {
    return this.sql.exec<{ hash: string }>('SELECT hash FROM membership_events WHERE seq = ?', seq).toArray()[0]?.hash;
  }

  page(from: number, limit: number): unknown[] {
    return this.sql
      .exec<{ event_json: string }>('SELECT event_json FROM membership_events WHERE seq >= ? ORDER BY seq LIMIT ?', from, limit)
      .toArray()
      .map((r) => JSON.parse(r.event_json) as unknown);
  }
}
