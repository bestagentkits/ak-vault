/**
 * SAS enrollment of the browser as a vault device. By default the browser uses
 * the committed codes of spec §3.9: it prints an `akj2-` join code that commits
 * to its nonce, accepts only the `ako2-` offer an owner device of the same
 * account answers with, then prints the `akr2-` reveal and shows the six-digit
 * SAS, which covers the vault origin and the trust anchor. The owner approves
 * only when both displays match. The approval is the owner's signed
 * `device_add`, which the browser checks on its next sync (`vault-sync.ts`)
 * before it trusts any wrap.
 *
 * The uncommitted `akj1-`/`ako1-` codes of spec §3.8 stay reachable as an
 * explicit fallback for an `ak` CLI that cannot answer `akj2-` yet. Their SAS
 * can be ground by an attacker who alters the codes, so they need an authentic
 * code channel. Each form uses its own `nonce_j`: switching form always draws a
 * new one, because an `akj1-` code publishes the nonce a commitment must hide.
 */
import {
  b64encode,
  encodeJoin2Code,
  encodeJoinCode,
  encodeReveal2Code,
  nonceJCommit,
  parseOffer2Code,
  parseOfferCode,
  randomBytes,
  sas2Code,
  sas2Digest,
  sasCode,
  sasDigest,
  type DeviceRecord,
  type Offer2Code,
  type OfferCode,
  type Sas2Input,
} from '@ak-vault/protocol';
import { AppError } from '../app-error.js';
import type { Enrollment, JoinForm, StoredDevice } from '../keys/device-store.js';
import { deviceIdOf, kxPubB64, signPubB64, type DeviceKeyMaterial } from '../keys/webcrypto-device-keys.js';

export const DEFAULT_DEVICE_LABEL = 'Vault dashboard (browser)';

/** The form a new join uses: committed codes (spec §3.9). */
export const DEFAULT_JOIN_FORM: JoinForm = 'akj2';

/**
 * Accepted offers that did not end in this device's own approved `device_add`,
 * after which no new join is created until the person resumes (spec §3.9).
 */
export const MAX_ENROLL_ATTEMPTS = 3;

export function newJoinNonce(): string {
  return b64encode(randomBytes(16));
}

/** The record the owner adds: a human owner device of the signed-in account. */
export function deviceRecordOf(account: string, keys: DeviceKeyMaterial): DeviceRecord {
  return { device_id: deviceIdOf(keys), sign_pub: signPubB64(keys), kx_pub: kxPubB64(keys), account, role: 'owner', kind: 'human' };
}

/** Printable-ASCII label of at most 64 bytes (the join code rule). */
export function sanitizeLabel(label: string): string {
  const ascii = label.replace(/[^\x20-\x7e]/g, '').trim().slice(0, 64);
  return ascii || DEFAULT_DEVICE_LABEL;
}

/** True once this device has used up its attempts and must not create a join. */
export function enrollmentStopped(device: StoredDevice): boolean {
  return device.attempts >= MAX_ENROLL_ATTEMPTS;
}

export function joinCodeFor(device: StoredDevice): string {
  const base = { account: device.account, device: deviceRecordOf(device.account, device.keys), label: device.label };
  if (device.joinForm === 'akj2') return encodeJoin2Code({ ...base, nonce_j_commit: nonceJCommit(device.nonceJ) });
  return encodeJoinCode({ ...base, nonce_j: device.nonceJ });
}

/** The `akr2-` reveal for an accepted committed offer; null for the uncommitted form or before an offer. */
export function revealCodeFor(device: StoredDevice): string | null {
  const enrollment = device.enrollment;
  if (device.joinForm !== 'akj2' || !enrollment) return null;
  return encodeReveal2Code({ vault_id: enrollment.vaultId, joiner: deviceIdOf(device.keys), nonce_j: device.nonceJ });
}

export function sasInputOf(device: StoredDevice, offer: Pick<OfferCode, 'vault_id' | 'initiator' | 'nonce_i' | 'nonce_j'>) {
  return { vault_id: offer.vault_id, initiator: offer.initiator, joiner: deviceRecordOf(device.account, device.keys), nonce_i: offer.nonce_i, nonce_j: offer.nonce_j };
}

/** The committed transcript input, with the origin and trust anchor of the accepted offer. */
export function sas2InputOf(device: StoredDevice, enrollment: Pick<Enrollment, 'vaultId' | 'origin' | 'trustAnchor' | 'initiator' | 'nonceI'>): Sas2Input {
  return {
    vault_id: enrollment.vaultId, vault_origin: enrollment.origin, trust_anchor: enrollment.trustAnchor, initiator: enrollment.initiator,
    joiner: deviceRecordOf(device.account, device.keys), nonce_i: enrollment.nonceI, nonce_j: device.nonceJ,
  };
}

/** The `device_add.body.sas` this device requires for its own enrollment, in the form it used. */
export function enrollmentDigest(device: StoredDevice, enrollment: Enrollment): string {
  if (device.joinForm === 'akj2') return sas2Digest(sas2InputOf(device, enrollment));
  return sasDigest(sasInputOf(device, { vault_id: enrollment.vaultId, initiator: enrollment.initiator, nonce_i: enrollment.nonceI, nonce_j: device.nonceJ }));
}

function compact(code: string): string {
  return typeof code === 'string' ? code.replace(/\p{White_Space}/gu, '') : '';
}

/**
 * Accept a pasted offer code for this device on this vault origin. Refused when
 * it is the other form's offer (`enroll_form_mismatch`), does not parse or names
 * another origin (`enroll_code_invalid`), or answers another device, join nonce
 * or commitment (`enroll_wrong_device`). Returns the pending enrollment with the
 * SAS to show. The caller stores it at once: a committed join accepts one offer.
 */
export function acceptOffer(code: string, device: StoredDevice, origin: string): Enrollment {
  const text = compact(code);
  const own = device.joinForm === 'akj2' ? 'ako2-' : 'ako1-';
  const other = device.joinForm === 'akj2' ? 'ako1-' : 'ako2-';
  if (!text.startsWith(own) && text.startsWith(other)) throw new AppError('enroll_form_mismatch');
  const selfId = deviceIdOf(device.keys);
  if (device.joinForm === 'akj2') {
    let offer: Offer2Code;
    try {
      offer = parseOffer2Code(text);
    } catch {
      throw new AppError('enroll_code_invalid');
    }
    if (offer.vault_origin !== origin) throw new AppError('enroll_code_invalid');
    if (offer.joiner !== selfId || offer.nonce_j_commit !== nonceJCommit(device.nonceJ)) throw new AppError('enroll_wrong_device');
    const pending = { origin, vaultId: offer.vault_id, initiator: offer.initiator, nonceI: offer.nonce_i, trustAnchor: offer.trust_anchor };
    return { ...pending, offerCheckpoint: offer.checkpoint, sas: sas2Code(sas2InputOf(device, pending)), confirmed: false, witnessed: null };
  }
  let offer: OfferCode;
  try {
    offer = parseOfferCode(text);
  } catch {
    throw new AppError('enroll_code_invalid');
  }
  if (offer.vault_origin !== origin) throw new AppError('enroll_code_invalid');
  if (offer.joiner !== selfId || offer.nonce_j !== device.nonceJ) throw new AppError('enroll_wrong_device');
  return {
    origin,
    vaultId: offer.vault_id,
    initiator: offer.initiator,
    nonceI: offer.nonce_i,
    trustAnchor: offer.trust_anchor,
    offerCheckpoint: offer.checkpoint,
    sas: sasCode(sasInputOf(device, offer)),
    confirmed: false,
    witnessed: null,
  };
}
