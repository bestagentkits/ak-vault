/**
 * Credential headers renamed so the platform's live log stream redacts their values
 * (spec §9 items 2-3): Cloudflare tail hides a header value only when the header name
 * contains `auth`, `key`, `secret`, `token` or `jwt`. During the transition the Worker
 * accepts the old name too; the new name wins, and both names with different values is
 * a malformed request.
 */
import { ApiError } from './errors.js';

export const PROOF_HEADER = 'AKV-Auth-Proof';
export const LEGACY_PROOF_HEADER = 'AKV-Proof';
export const WEBHOOK_SIGNATURE_HEADER = 'AKV-Webhook-Auth-Signature';
export const LEGACY_WEBHOOK_SIGNATURE_HEADER = 'AKV-Webhook-Signature';

/**
 * The proof header `/v1/meta` names in `auth.proof_header`. It stays the earlier name
 * while the Worker accepts both: released `ak` clients refuse a meta document whose
 * `proof_header` is not exactly `AKV-Proof`, so it switches to `PROOF_HEADER` only
 * together with the removal of the earlier name (issue #267).
 */
export const META_PROOF_HEADER = LEGACY_PROOF_HEADER;

/**
 * The value under `name`, else under `legacy`, else null. Both present with different
 * values is `400 bad_request`; the message names the headers, never their values.
 */
export function renamedHeader(headers: Headers, name: string, legacy: string): string | null {
  const current = headers.get(name);
  const old = headers.get(legacy);
  if (current !== null && old !== null && current !== old) {
    throw new ApiError('bad_request', { message: `${name} and ${legacy} differ; send only ${name}` });
  }
  return current ?? old;
}

export function proofHeader(headers: Headers): string | null {
  return renamedHeader(headers, PROOF_HEADER, LEGACY_PROOF_HEADER);
}

export function webhookSignatureHeader(headers: Headers): string | null {
  return renamedHeader(headers, WEBHOOK_SIGNATURE_HEADER, LEGACY_WEBHOOK_SIGNATURE_HEADER);
}
