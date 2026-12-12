/**
 * Per-account vault cap (spec §10, `vaults_per_account`). A vault's Durable Object
 * cannot see an account's other vaults, so the account's own object (the relay
 * object `acct:<sub>`, the one per-account object the Worker has) keeps the IDs of
 * the vaults whose genesis it admitted. Only genesis asks it: rekeys, recovery
 * enrollment and every other op never do, so the cap can never lock an existing
 * vault out of a required rekey or recovery.
 *
 * The registry starts empty when the cap ships: the Worker cannot list Durable
 * Objects, so vaults created before it are not counted, and an account that already
 * owns more keeps all of them. There is no vault deletion route, so a slot is held
 * for the vault's life. The cap is the deployment's `VAULT_VAULTS_PER_ACCOUNT`
 * (default `LIMITS.vaults_per_account`); lowering it never removes a vault, it only
 * refuses new ones while the account holds as many or more.
 *
 * The vault object runs reserve, store and release of one genesis serialized with any
 * other genesis of the same vault ID (`VaultDurableObject.commitGenesis`), so a failed
 * genesis never releases the slot of a concurrent one that then stores the vault.
 */
import { vaultsPerAccount, type Env } from '../env.js';
import { ApiError } from '../http/errors.js';
import { relayStub } from '../relay/relay-rpc.js';

export const OWNED_VAULTS_SCHEMA = 'CREATE TABLE IF NOT EXISTS owned_vaults (vault_id TEXT PRIMARY KEY, created_at INTEGER NOT NULL)';

/**
 * Admit `vaultId` for the account whose object holds `sql`: true when it is already
 * registered (a retried genesis) or a slot is free, which it then takes; false when
 * the account already holds `cap` vaults. Caller runs it in one transaction.
 */
export function reserveOwnedVault(sql: SqlStorage, vaultId: string, cap: number, nowMs: number): boolean {
  if (sql.exec('SELECT 1 FROM owned_vaults WHERE vault_id = ?', vaultId).toArray().length > 0) return true;
  const count = sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM owned_vaults').toArray()[0]?.n ?? 0;
  if (count >= cap) return false;
  sql.exec('INSERT INTO owned_vaults (vault_id, created_at) VALUES (?, ?)', vaultId, nowMs);
  return true;
}

/**
 * Take a vault slot of `account` for the genesis of `vaultId`. A full account is
 * `403 quota_exceeded`; an account object that cannot answer refuses the genesis
 * (`503`, fail closed), so the cap is never skipped.
 */
export async function reserveGenesisSlot(env: Pick<Env, 'RELAY' | 'VAULT_VAULTS_PER_ACCOUNT'>, account: string, vaultId: string): Promise<void> {
  let admitted: boolean;
  try {
    admitted = await relayStub(env, account).reserveVault(vaultId, vaultsPerAccount(env));
  } catch {
    throw new ApiError('internal', { status: 503, message: 'vault registry unavailable', headers: { 'Retry-After': '5' } });
  }
  if (!admitted) throw new ApiError('quota_exceeded', { status: 403 });
}

/**
 * Give back the slot of a genesis that stored nothing. Best effort: a slot left
 * behind only makes the cap stricter for that account (fail closed).
 */
export async function releaseGenesisSlot(env: Pick<Env, 'RELAY'>, account: string, vaultId: string): Promise<void> {
  try {
    await relayStub(env, account).releaseVault(vaultId);
  } catch {
    // Kept: see above.
  }
}
