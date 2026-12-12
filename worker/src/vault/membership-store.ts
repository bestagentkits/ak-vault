/**
 * Membership log storage. The derived state is cached in memory and in the `meta`
 * table so reads and auth never replay the chain. An append resumes verification
 * from that state (`resumeMembershipChain`, spec §4 "Resuming verification"), so
 * it checks one signature whatever the chain's length; the result equals a full
 * replay. It falls back to a full replay from genesis, pinned to the stored trust
 * anchor, when the resume facts are missing (a vault last written before they were
 * stored, or by an earlier revision) or do not match the stored chain head. A
 * rejected event is refused either way: a failed resume never retries as a replay.
 */
import {
  cjson,
  membershipEventHash,
  parseJson,
  parseMembershipResumePoint,
  resumeMembershipChain,
  verifyMembershipChainForResume,
  type MembershipEvent,
  type MembershipResumePoint,
  type MembershipState,
} from '@ak-vault/protocol';
import { ApiError } from '../http/errors.js';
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
   * The stored state as a resume point, or null when it cannot be resumed from:
   * no stored facts, facts for another position, a state that does not describe
   * the last stored event, or a point that fails validation.
   */
  private resumePoint(state: MembershipState): { point: MembershipResumePoint; head: string } | null {
    const row = this.sql.exec<{ v: string }>('SELECT v FROM meta WHERE k = ?', RESUME_KEY).toArray()[0];
    const last = this.sql.exec<{ seq: number; hash: string }>('SELECT seq, hash FROM membership_events ORDER BY seq DESC LIMIT 1').toArray()[0];
    if (!row || !last || last.seq !== state.seq) return null;
    try {
      const facts = JSON.parse(row.v) as Partial<ResumeFacts> | null;
      if (facts?.seq !== state.seq || facts.head !== state.head) return null;
      const point = parseMembershipResumePoint({ state, recovery_authors: facts.recovery_authors, fenced_role_set: facts.fenced_role_set }, last.hash);
      return { point, head: last.hash };
    } catch {
      return null;
    }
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
    if (resume) return resumeMembershipChain(resume.point, resume.head, [event], opts);
    return verifyMembershipChainForResume([...this.chain(), event], opts);
  }

  /** Every stored event, genesis first (for verifiers that replay the chain). */
  chain(): unknown[] {
    return this.sql.exec<{ event_json: string }>('SELECT event_json FROM membership_events ORDER BY seq').toArray().map((r) => parseJson(r.event_json));
  }

  /** Persist a verified event, its resulting state and resume facts (caller holds the transaction). */
  persist(event: MembershipEvent, next: MembershipResumePoint): void {
    const state = next.state;
    const facts: ResumeFacts = { seq: state.seq, head: state.head, recovery_authors: next.recovery_authors, fenced_role_set: next.fenced_role_set };
    const upsert = 'INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v';
    this.sql.exec('INSERT INTO membership_events (seq, hash, event_json) VALUES (?, ?, ?)', event.seq, membershipEventHash(event), cjson(event));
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
