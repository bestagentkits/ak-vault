/**
 * One SQLite-backed Durable Object per vault: the serialization point for every
 * mutation. For an existing vault `handle` runs read-only check of the device's
 * `authorized` rate budget -> Idempotency-Key format (mutations) -> authorization
 * (membership, proof, scope, role) -> charge the `authorized` budget ->
 * idempotency replay (never for a lease fetch) -> one `transactionSync` per mutation. A refusal by the
 * Idempotency-Key check or authorization is charged to the device's separate
 * `refused` budget instead; a 429 from the pre-check charges nothing. A missing
 * vault answers 404 and a fresh-vault genesis runs its storage-free checks
 * first; neither charges a budget. Errors leave as stable codes with fixed messages.
 *
 * No storage is written for a vault that does not exist: every op other than
 * genesis answers 404 before the rate counter or proof `jti` tables are touched,
 * and genesis creates the schema only after a storage-free preflight (event,
 * author/owner, scope, proof signature, Idempotency-Key) passes. Only a valid genesis creates state.
 */
import { DurableObject } from 'cloudflare:workers';
import { randomId, type MembershipState, type Role, type SealKeyDoc } from '@ak-vault/protocol';
import { refuseLegacyRoleSet, type Env } from '../env.js';
import { hasRecoveryRights } from '../auth/jwt-verify.js';
import { ApiError, errorResult, okResult, toApiError, type ApiResult } from '../http/errors.js';
import { releaseGenesisSlot, reserveGenesisSlot } from './account-vault-cap.js';
import { appendAudit, pruneAudit, readAudit } from './audit-store.js';
import { backfillLogHeads, forgetLogHead } from './change-log-heads.js';
import { getChanges } from './changes-feed.js';
import { listCheckpoints, postCheckpoint } from './checkpoint-store.js';
import { lookupIdempotent, storeIdempotent, validateIdempotencyKey } from './idempotency.js';
import { getItem, putRecord } from './item-store.js';
import { handleGenesis, handleMembershipGet, handleMembershipPost, handleWrapsGet } from './membership-handlers.js';
import { MembershipStore } from './membership-store.js';
import { bookmarkForTime, currentBookmark, scheduleRestore } from './point-in-time-restore.js';
import { getRecovery, putRecovery } from './recovery-store.js';
import { lookupNameTags } from './lookup-store.js';
import { currentSealKey, getSealKey, putSealKey } from './seal-key-store.js';
import { ackSealedOp, cancelRevokedSealedOps, enqueueSealedOp, listSealedOps, pendingSealedGrants, type EnqueueSealedResult, type SealedGrant } from './sealed-store.js';
import {
  cancelRevokedWriteRequest,
  claimInputRequest,
  closeWriteRequest,
  completeWithItemPut,
  createInputRequest,
  createWriteRequest,
  getInputRequest,
  getWriteRequest,
  openWriteRequestGrant,
  releaseInputRequest,
  settleInputRequest,
  writeRequestRoom,
  writeRequestStatus,
  type ClaimInputResult,
  type CreateWriteRequestResult,
  type InputRequestInput,
  type WriteRequestOrigin,
  type WriteRequestReason,
  type WriteRequestState,
  type WriteRequestStatus,
} from './write-request-store.js';
import {
  cancelApprovalRequest,
  createApprovalRequest,
  decideApprovalRequest,
  denyApprovalForMcp,
  getApprovalRequest,
  hasPendingApproval,
  listApprovalRequests,
  listApprovalsForMcp,
  type ApprovalState,
} from './approval-request-store.js';
import { createLease, fetchLease, getLease, grantLease, leaseStatus, listLeases, revokeLease } from './lease-store.js';
import { enforceRateLimit, requireRateBudget } from './request-guard.js';
import { authorize, preflightGenesis, type Authorized } from './vault-authorization.js';
import { isInviteIdentityOp, isMutation, type VaultRequest } from './vault-request.js';
import { MISSING_VAULT_LOOKUP, cancelInvitation, nextInvitationPurgeAt, sweepInvitations, createInvitation, getInvitation, getJoinDocument, listInvitations, postAccept, postJoin, postOffer, postReveal } from './invitation-store.js';
import { gateInvitee } from './invitee-gate.js';
import { applyVaultSchema } from './vault-schema.js';
import { replayStateFor, setReplayFlushScheduler } from './request-replay-state.js';

export class VaultDurableObject extends DurableObject<Env> {
  private readonly sql: SqlStorage;
  private readonly membership: MembershipStore;
  /** Whether the vault tables exist (created by the first genesis attempt). */
  private schemaReady: boolean;
  /** Random per start; the operator route reads it to confirm a restart. */
  private readonly instanceId = randomId();
  /**
   * Set once an operator restore is scheduled. In memory only, so the restart that
   * applies the restore clears it; until then every request is refused, so nothing
   * is acknowledged that the restore would discard.
   */
  private restorePending = false;
  /** Tail of the genesis queue (`serializeGenesis`); in memory, as a genesis never outlives the instance. */
  private genesisQueue: Promise<unknown> = Promise.resolve();
  /** Tail of the alarm-setting queue, so two callers never interleave get and set. */
  private alarmQueue: Promise<unknown> = Promise.resolve();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.membership = new MembershipStore(this.sql);
    setReplayFlushScheduler(this.sql, (atMs) => {
      this.scheduleAlarm(atMs).catch(() => replayStateFor(this.sql, Date.now()).flushNotScheduled());
    });
    // Reading sqlite_master writes nothing; re-running the idempotent schema on an
    // existing vault applies any newly added tables or indexes.
    this.schemaReady = this.sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'").toArray().length > 0;
    if (this.schemaReady) {
      applyVaultSchema(this.sql);
      // Vaults that stored records before change-log heads existed get them once, in log order.
      ctx.storage.transactionSync(() => backfillLogHeads(this.sql));
      // Vaults without usable membership resume facts get them once, outside any request
      // transaction, so a refused append never replays the chain (see MembershipStore).
      ctx.storage.transactionSync(() => this.membership.backfillResumeFacts());
    }
  }

  /**
   * The only alarm of a vault object. It saves the request replay state once idle and runs
   * the invitation sweep (expired joins, lapsed invitations, closed rows past retention).
   * Both share it through `scheduleAlarm`, which only ever brings it forward; each handler
   * schedules its own next time again when it runs.
   */
  override async alarm(): Promise<void> {
    if (!this.schemaReady) return;
    const now = Date.now();
    try {
      replayStateFor(this.sql, now).onFlushAlarm(now);
    } catch {
      // Left `active`: the next start refuses proofs from before it (fail closed).
    }
    const state = this.vaultExists() ? this.membership.state() : null;
    if (!state) return;
    try {
      this.ctx.storage.transactionSync(() => sweepInvitations(this.sql, state, now));
    } catch {
      // Rolled back; the rows stay unreadable (expiry is checked on every read) and the
      // next alarm or invitation request sweeps again.
    }
    await this.scheduleInvitationSweep().catch(() => undefined);
  }

  /** Bring the vault alarm forward to `atMs`; a pending earlier alarm is kept. */
  private scheduleAlarm(atMs: number): Promise<void> {
    const run = this.alarmQueue.then(async () => {
      const pending = await this.ctx.storage.getAlarm();
      // A pending time not after now is firing or about to; its handler schedules again.
      if (pending === null || pending <= Date.now() || pending > atMs) await this.ctx.storage.setAlarm(atMs);
    });
    this.alarmQueue = run.catch(() => undefined);
    return run;
  }

  /** Schedule the alarm for the invitation sweep's next work, if any (at least a second ahead). */
  private async scheduleInvitationSweep(): Promise<void> {
    const due = nextInvitationPurgeAt(this.sql);
    if (due !== null) await this.scheduleAlarm(Math.max(due, Date.now() + 1000));
  }

  /** After an invitation request, schedule the sweep its rows need; never fails the request. */
  private async afterInvitationOp(req: VaultRequest, result: ApiResult): Promise<ApiResult> {
    if (req.op.startsWith('invite.') && this.vaultExists()) await this.scheduleInvitationSweep().catch(() => undefined);
    return result;
  }

  /** True once a genesis has been stored; reads only, never creates storage. */
  private vaultExists(): boolean {
    return this.schemaReady && this.membership.state() !== null;
  }

  /**
   * True when a membership state row is stored, whatever its revision. Unlike
   * `vaultExists` it never refuses a vault that predates the current protocol
   * revision, so operator recovery can still read such a vault's bookmark.
   */
  private hasStoredState(): boolean {
    return this.schemaReady && this.sql.exec("SELECT 1 FROM meta WHERE k = 'membership_state'").toArray().length > 0;
  }

  private ensureSchema(): void {
    if (this.schemaReady) return;
    applyVaultSchema(this.sql);
    this.schemaReady = true;
  }

  async handle(req: VaultRequest): Promise<ApiResult> {
    try {
      this.refuseWhileRestorePending();
      if (req.op === 'genesis') {
        if (!this.schemaReady) {
          // Everything checkable without storage runs before the schema is created.
          preflightGenesis(req);
          validateIdempotencyKey(req.idempotencyKey);
        }
        this.ensureSchema();
      } else if (!this.vaultExists()) {
        // An invitee gets the uniform refusal of an unknown invitation, after the same lookups.
        if (isInviteIdentityOp(req.op)) gateInvitee(req, { sql: null, state: null, lookup: MISSING_VAULT_LOOKUP });
        throw new ApiError('not_found');
      }
      const auth = this.authorizeAndCharge(req);
      if (!isMutation(req.op)) return await this.afterInvitationOp(req, this.read(req, auth));
      const replayed = req.op === 'lease.fetch' ? null : lookupIdempotent(this.sql, req);
      if (replayed) return replayed;
      if (req.op === 'genesis') return await this.serializeGenesis(() => this.commitGenesis(req, auth));
      return await this.afterInvitationOp(req, this.commit(req, auth));
    } catch (err) {
      return errorResult(toApiError(err));
    }
  }

  /** Run the mutation and store its idempotent answer in one transaction. */
  private commit(req: VaultRequest, auth: Authorized): ApiResult {
    try {
      return this.ctx.storage.transactionSync(() => {
        const result = this.mutate(req, auth);
        // A fetched grant is delivered once: never copied into the idempotency store, so a
        // lost response means a new lease (spec §9.6) and no ciphertext outlives the fetch.
        if (req.op !== 'lease.fetch') storeIdempotent(this.sql, req, result);
        return result;
      });
    } catch (err) {
      this.membership.invalidate(); // the cached state may describe a rolled-back append
      forgetLogHead(this.sql);
      throw err;
    }
  }

  /**
   * Genesis with the per-account vault cap (spec §10): only a genesis of a vault that
   * does not exist yet takes a slot, and one that stores nothing gives it back. Runs
   * under `serializeGenesis`: the reserve and release RPCs let other requests in, so
   * without it a failed genesis could release the slot a concurrent genesis of the same
   * vault ID had been admitted on, and that vault would then be stored uncounted.
   */
  private async commitGenesis(req: VaultRequest, auth: Authorized): Promise<ApiResult> {
    // An earlier genesis of this vault may have committed while this one waited.
    const replayed = lookupIdempotent(this.sql, req);
    if (replayed) return replayed;
    const slot = this.vaultExists() ? null : auth.state.owner_account;
    if (slot !== null) await reserveGenesisSlot(this.env, slot, req.vaultId);
    try {
      return this.commit(req, auth);
    } catch (err) {
      if (slot !== null && !this.vaultExists()) await releaseGenesisSlot(this.env, slot, req.vaultId);
      throw err;
    }
  }

  /** Genesis requests of this vault run one at a time, each to its end, release included. */
  private serializeGenesis<T>(run: () => Promise<T>): Promise<T> {
    const next = this.genesisQueue.then(run, run);
    this.genesisQueue = next.catch(() => undefined);
    return next;
  }

  /**
   * Authorize, then charge the device's `authorized` budget. A refusal charges the
   * `refused` budget instead (answering `rate_limited` once that is spent), so a
   * caller that cannot prove the device key cannot exhaust the device's budget.
   * The refused budget is shared by everyone presenting the device's token: during a
   * flood the device's own refusals also answer `rate_limited`.
   */
  private authorizeAndCharge(req: VaultRequest): Authorized {
    if (isInviteIdentityOp(req.op)) {
      // An outsider chooses its device IDs: its budgets are per account (invitee-gate.ts).
      try {
        if (isMutation(req.op)) validateIdempotencyKey(req.idempotencyKey);
        return authorize(req, this.sql, this.membership);
      } catch (err) {
        enforceRateLimit(this.sql, 'invite_refused', req.claims.sub, req.nowMs);
        throw err;
      }
    }
    requireRateBudget(this.sql, 'authorized', req.claims.did, req.nowMs);
    let auth: Authorized;
    try {
      if (isMutation(req.op)) validateIdempotencyKey(req.idempotencyKey);
      auth = authorize(req, this.sql, this.membership);
    } catch (err) {
      enforceRateLimit(this.sql, 'refused', req.claims.did, req.nowMs);
      throw err;
    }
    enforceRateLimit(this.sql, 'authorized', req.claims.did, req.nowMs);
    return auth;
  }

  private refuseWhileRestorePending(): void {
    if (this.restorePending) throw new ApiError('internal', { status: 503, message: 'vault restore in progress', headers: { 'Retry-After': '5' } });
  }

  /**
   * Operator point-in-time recovery (RPC from the operator route only; the sync
   * API never reaches it). These also run for an object without a vault, so a
   * restore to before genesis can be undone. Results are plain objects so errors
   * cross RPC as data.
   */
  async operatorBookmark(atMs: number | null, nowMs: number): Promise<ApiResult> {
    try {
      this.refuseWhileRestorePending();
      const storage = this.ctx.storage;
      const bookmark = atMs === null ? await currentBookmark(storage) : await bookmarkForTime(storage, atMs, nowMs);
      return okResult({ bookmark, vault_exists: this.hasStoredState() });
    } catch (err) {
      return errorResult(toApiError(err));
    }
  }

  /**
   * Schedule a restore (compare-and-swap on the current bookmark). Returns the undo
   * bookmark; from here until the restart every request is refused.
   */
  async operatorScheduleRestore(target: string, expectedCurrent: string): Promise<ApiResult> {
    try {
      this.refuseWhileRestorePending();
      const undo = await scheduleRestore(this.ctx.storage, target, expectedCurrent, () => {
        this.restorePending = true;
      });
      return okResult({ restored_to: target, undo_bookmark: undo });
    } catch (err) {
      return errorResult(toApiError(err));
    }
  }

  /** Restart the object so a scheduled restore takes effect. The calling RPC receives an error by design. */
  operatorRestart(): void {
    this.ctx.abort('operator point-in-time restore');
  }

  /** This start's instance ID and whether a restore is pending (confirms a restart). */
  operatorInstance(): { instance: string; restorePending: boolean } {
    return { instance: this.instanceId, restorePending: this.restorePending };
  }

  /*
   * Remote-access RPC (ADR 0002), called only by Worker code after it has
   * authenticated its caller: the relay (`hello`, `reauth`, before each call) and
   * the MCP handler (membership, sealing). None of them creates storage for a
   * vault that does not exist, and each answers "no" while a restore is pending.
   */

  /** Current state when the vault exists and no restore is pending, else null. */
  private remoteState(): MembershipState | null {
    try {
      if (this.restorePending || !this.vaultExists()) return null;
      return this.membership.state();
    } catch {
      return null; // a vault this revision refuses (see MembershipStore.state) is never a remote target
    }
  }

  /**
   * The role of `did` when it is a current `human` device of account `sub` (also a
   * current member) whose `sign_pub` is `signPub`, else null (spec §9.7 `hello`
   * and per-call checks).
   */
  async memberDeviceRole(did: string, sub: string, signPub: string): Promise<Role | null> {
    const state = this.remoteState();
    if (!state) return null;
    const device = state.devices.find((d) => d.device_id === did);
    if (!device || device.account !== sub || device.kind !== 'human' || device.sign_pub !== signPub) return null;
    if (!state.members.some((m) => m.account === sub)) return null;
    return device.role;
  }

  /** The role of account `sub` when it is a current member, else null (MCP membership check, spec §9.8). */
  async accountRole(sub: string): Promise<Role | null> {
    return this.remoteState()?.members.find((m) => m.account === sub)?.role ?? null;
  }

  /**
   * The seal-key document the MCP handler may seal to: the current key epoch's,
   * and none while `rekey_required` is set (a removed device may still derive
   * that epoch's seal key, spec §3.6).
   */
  async getSealKey(): Promise<SealKeyDoc | null> {
    const state = this.remoteState();
    if (!state || state.rekey_required) return null;
    return currentSealKey(this.sql, state);
  }

  /** Queue a sealed operation built by the MCP handler (the only way one enters the queue). */
  async enqueueSealed(wire: unknown, tokenIat: number, nowMs: number = Date.now()): Promise<EnqueueSealedResult> {
    const state = this.remoteState();
    if (!state) return 'refused';
    return this.ctx.storage.transactionSync(() => enqueueSealedOp(this.sql, state, wire, tokenIat, nowMs));
  }

  /** The grants behind account `sub`'s pending sealed operations, for the Worker's live revocation check. */
  async pendingSealedGrants(sub: string, nowMs: number = Date.now()): Promise<SealedGrant[]> {
    if (!this.remoteState()) return [];
    return pendingSealedGrants(this.sql, sub, nowMs);
  }

  /** Cancel the pending sealed operations of one revoked grant and token age (their ciphertext is cleared). */
  async cancelRevokedSealed(sub: string, grant: SealedGrant, nowMs: number = Date.now()): Promise<void> {
    if (!this.remoteState()) return;
    this.ctx.storage.transactionSync(() => cancelRevokedSealedOps(this.sql, sub, grant, nowMs));
  }

  /** Store a write request built by the MCP handler (the only way one is created). */
  async createWriteRequest(wire: unknown, tokenIat: number, nowMs: number = Date.now()): Promise<CreateWriteRequestResult> {
    const state = this.remoteState();
    if (!state) return 'refused';
    return this.ctx.storage.transactionSync(() => createWriteRequest(this.sql, state, wire, tokenIat, nowMs));
  }

  /** Status of a write request for the MCP client that made it; null for an unknown or another client's. */
  async writeRequestStatus(requestId: string, origin: WriteRequestOrigin, nowMs: number = Date.now()): Promise<WriteRequestStatus | null> {
    if (!this.remoteState()) return null;
    return this.ctx.storage.transactionSync(() => writeRequestStatus(this.sql, requestId, origin, nowMs));
  }

  /**
   * The grant behind an open write request of account `sub` (the caller's verified token),
   * for the Worker's live revocation check; null when none is open or it is another account's.
   */
  async writeRequestGrant(requestId: string, sub: string, nowMs: number = Date.now()): Promise<{ sub: string; sid: string; iat: number } | null> {
    if (!this.remoteState()) return null;
    return openWriteRequestGrant(this.sql, requestId, sub, nowMs);
  }

  /** Cancel an open write request whose grant the Worker found revoked. */
  async cancelRevokedWriteRequest(requestId: string, nowMs: number = Date.now()): Promise<void> {
    if (!this.remoteState()) return;
    this.ctx.storage.transactionSync(() => cancelRevokedWriteRequest(this.sql, requestId, nowMs));
  }

  /*
   * Device-sealed input requests (ADR 0004), called only by Worker code: the MCP handler
   * (room and creation) and the input routes after `verifyInputToken` and the grant
   * revocation checks (read, claim, release, settle). Every answer is scoped to the
   * verified account; none creates storage for a vault that does not exist.
   */

  /** Whether account `sub` may open one more request from `clientId`; false for a vault that cannot take one. */
  async writeRequestRoom(sub: string, clientId: string, nowMs: number = Date.now()): Promise<boolean> {
    if (!this.remoteState()) return false;
    return this.ctx.storage.transactionSync(() => writeRequestRoom(this.sql, sub, clientId, nowMs));
  }

  /** Store a device-flow request after its device issued the input key (the only way one is created). */
  async createInputRequest(input: InputRequestInput, nowMs: number = Date.now()): Promise<CreateWriteRequestResult> {
    const state = this.remoteState();
    if (!state) return 'refused';
    return this.ctx.storage.transactionSync(() => createInputRequest(this.sql, state, input, nowMs));
  }

  /** `GET …/input-requests/{id}` for account `sub`. */
  async getInputRequest(requestId: string, sub: string, nowMs: number = Date.now()): Promise<ApiResult> {
    if (!this.remoteState()) return errorResult(new ApiError('not_found'));
    return this.ctx.storage.transactionSync(() => getInputRequest(this.sql, requestId, sub, nowMs));
  }

  /** Take the single submission of account `sub`'s device-flow request, in one transaction. */
  async claimInputRequest(requestId: string, sub: string, nowMs: number = Date.now()): Promise<ClaimInputResult> {
    if (!this.remoteState()) return { error: errorResult(new ApiError('not_found')) };
    return this.ctx.storage.transactionSync(() => claimInputRequest(this.sql, requestId, sub, nowMs));
  }

  /** Put a claimed request whose value never reached its device back to `pending_user`. */
  async releaseInputRequest(requestId: string, nowMs: number = Date.now()): Promise<void> {
    if (!this.remoteState()) return;
    this.ctx.storage.transactionSync(() => releaseInputRequest(this.sql, requestId, nowMs));
  }

  /** Close a still-`submitted` request its device could not complete; the request's state and receipt afterwards. */
  async settleInputRequest(
    requestId: string,
    state: 'failed' | 'expired' | 'conflict',
    reason: WriteRequestReason | null,
    nowMs: number = Date.now(),
  ): Promise<{ state: WriteRequestState; receipt: string | null } | null> {
    if (!this.remoteState()) return null;
    return this.ctx.storage.transactionSync(() => settleInputRequest(this.sql, requestId, state, reason, nowMs));
  }

  /*
   * Access approvals for the MCP handler (spec §3.13): metadata only, and denial only.
   * Allowing needs a signed decision from an enrolled device, which MCP never holds.
   */

  /** The caller's pending approvals as a JSON array string (metadata only). */
  async mcpListApprovals(sub: string, nowMs: number = Date.now()): Promise<string> {
    if (!this.remoteState()) return '[]';
    return JSON.stringify(this.ctx.storage.transactionSync(() => listApprovalsForMcp(this.sql, sub, nowMs)));
  }

  /** Deny one of account `sub`'s pending requests on behalf of MCP client `clientId`; null when none is pending. */
  async mcpDenyApproval(requestId: string, sub: string, clientId: string, nowMs: number = Date.now()): Promise<ApprovalState | null> {
    if (!this.remoteState()) return null;
    return this.ctx.storage.transactionSync(() => denyApprovalForMcp(this.sql, requestId, sub, clientId, nowMs));
  }

  /** Whether account `sub` has this request pending (MCP offers the dashboard link only then). */
  async mcpHasPendingApproval(requestId: string, sub: string, nowMs: number = Date.now()): Promise<boolean> {
    if (!this.remoteState()) return false;
    return this.ctx.storage.transactionSync(() => hasPendingApproval(this.sql, requestId, sub, nowMs));
  }

  private read(req: VaultRequest, auth: Authorized): ApiResult {
    switch (req.op) {
      case 'membership.get':
        return handleMembershipGet(this.membership, req);
      case 'wraps.get':
        return handleWrapsGet(this.sql, auth.state, req);
      case 'item.get':
        return getItem(this.sql, req.itemId!);
      case 'changes.get':
        return getChanges(this.sql, auth.state, req);
      case 'checkpoints.get':
        return listCheckpoints(this.sql, auth.state);
      case 'audit.get':
        return readAudit(this.sql, auth.state, req);
      case 'recovery.get':
        return getRecovery(this.sql);
      case 'lookup.get':
        return lookupNameTags(this.sql, auth.state, req);
      case 'sealkey.get':
        return getSealKey(this.sql, auth.state);
      case 'sealed.get':
        return listSealedOps(this.sql, req);
      case 'writereq.get':
        return this.ctx.storage.transactionSync(() => getWriteRequest(this.sql, req));
      case 'approval.list':
        return this.ctx.storage.transactionSync(() => listApprovalRequests(this.sql, req));
      case 'approval.get':
        return this.ctx.storage.transactionSync(() => getApprovalRequest(this.sql, req));
      case 'lease.sealkey':
        // A removed device may still derive this epoch's seal key (spec §3.6): no lease subject is sealed to it.
        if (auth.state.rekey_required) throw new ApiError('rekey_required');
        return getSealKey(this.sql, auth.state);
      case 'lease.status':
        return this.ctx.storage.transactionSync(() => leaseStatus(this.sql, auth.state, req));
      case 'lease.list':
        return this.ctx.storage.transactionSync(() => listLeases(this.sql, auth.state, req));
      case 'lease.get':
        return this.ctx.storage.transactionSync(() => getLease(this.sql, auth.state, req));
      case 'invite.list':
        return this.ctx.storage.transactionSync(() => listInvitations(this.sql, auth.state, req));
      case 'invite.get':
        return this.ctx.storage.transactionSync(() => getInvitation(this.sql, auth.state, req));
      case 'invite.offer_get':
        return getJoinDocument(this.sql, req, 'offer');
      case 'invite.accept_get':
        return getJoinDocument(this.sql, req, 'invite_accept');
      default:
        throw new ApiError('not_found');
    }
  }

  private mutate(req: VaultRequest, auth: Authorized): ApiResult {
    const body = auth.body!;
    switch (req.op) {
      case 'genesis':
        return handleGenesis(this.sql, this.membership, body, auth.next!);
      case 'membership.post':
        return handleMembershipPost(this.sql, this.membership, req.vaultId, body, auth.next ?? this.membership.verifyAppend(body['event']), {
          refuseLegacyRoleSet: refuseLegacyRoleSet(this.env),
        });
      case 'item.put': {
        const put = () => putRecord(this.sql, auth.state, req.claims.did, req.itemId!, body, { remoteAccess: req.remoteAccess });
        return req.writeRequestId === undefined && req.inputRequestId === undefined ? put() : completeWithItemPut(this.sql, req, req.itemId!, body, put);
      }
      case 'sealkey.put':
        return putSealKey(this.sql, this.membership, req.claims.did, body);
      case 'sealed.ack':
        return ackSealedOp(this.sql, req, body);
      case 'writereq.close':
        return closeWriteRequest(this.sql, req, body);
      case 'approval.post':
        return createApprovalRequest(this.sql, auth.state, req, body);
      case 'approval.decide':
        return decideApprovalRequest(this.sql, auth.state, req, body);
      case 'approval.cancel':
        return cancelApprovalRequest(this.sql, req, body);
      case 'lease.post':
        return createLease(this.sql, auth.state, req, body);
      case 'lease.fetch':
        return fetchLease(this.sql, auth.state, req, body);
      case 'lease.grant':
        return grantLease(this.sql, auth.state, req, body);
      case 'lease.revoke':
        return revokeLease(this.sql, auth.state, req, body);
      case 'invite.create':
        return createInvitation(this.sql, auth.state, req, body);
      case 'invite.cancel':
        return cancelInvitation(this.sql, auth.state, req, body);
      case 'invite.offer':
        return postOffer(this.sql, auth.state, req, body);
      case 'invite.accept':
        return postAccept(this.sql, auth.state, req, body);
      case 'invite.join':
        return postJoin(this.sql, auth.state, req, body);
      case 'invite.reveal':
        return postReveal(this.sql, auth.state, req, body);
      case 'checkpoints.post':
        return postCheckpoint(this.sql, this.membership, auth.state, req.claims.did, body);
      case 'audit.post':
        return appendAudit(this.sql, auth.state, req.claims.did, body);
      case 'audit.prune':
        return pruneAudit(this.sql, auth.state, req.claims.did, body);
      case 'recovery.put':
        return putRecovery(this.sql, auth.state, req.vaultId, body, !hasRecoveryRights(req.claims.kind));
      default:
        throw new ApiError('not_found');
    }
  }
}
