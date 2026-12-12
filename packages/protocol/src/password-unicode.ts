/**
 * Passwords are pinned to the code points assigned in Unicode 15.0 (spec §11,
 * "Passwords"). NFC is stable for assigned code points across Unicode versions, so a
 * password made only of them normalizes to the same bytes in every implementation
 * whose tables are at least 15.0 (Go golang.org/x/text, JavaScript ICU). A code point
 * unassigned in 15.0 may gain a combining class or decomposition later, so a client on
 * another Unicode version could derive another key and lock the user out.
 */
import { fail } from './errors.js';
import { UNICODE15_ASSIGNED_COUNT, UNICODE15_ASSIGNED_RANGES } from './unicode15-assigned.js';

export { PASSWORD_UNICODE_VERSION, UNICODE15_ASSIGNED_COUNT } from './unicode15-assigned.js';

let ranges: Uint32Array | undefined;

/** Decode the generated table into [start, end] pairs, checking its total once. */
function assignedRanges(): Uint32Array {
  if (ranges) return ranges;
  const pairs = UNICODE15_ASSIGNED_RANGES.split(',');
  const out = new Uint32Array(pairs.length * 2);
  let prevEnd = -1;
  let total = 0;
  pairs.forEach((pair, i) => {
    const [gap, span] = pair.split('+').map((h) => parseInt(h, 16)) as [number, number];
    const start = prevEnd + 1 + gap;
    const end = start + span;
    out[2 * i] = start;
    out[2 * i + 1] = end;
    total += span + 1;
    prevEnd = end;
  });
  if (total !== UNICODE15_ASSIGNED_COUNT || prevEnd > 0x10ffff) throw new Error('unicode table is corrupt');
  ranges = out;
  return out;
}

/** True when `cp` is assigned (General_Category not Cn) in Unicode 15.0. */
export function isAssignedUnicode15(cp: number): boolean {
  const r = assignedRanges();
  let lo = 0;
  let hi = r.length / 2 - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (cp < r[2 * mid]!) hi = mid - 1;
    else if (cp > r[2 * mid + 1]!) lo = mid + 1;
    else return true;
  }
  return false;
}

/**
 * Normalization probe: U+1E08F (Unicode 15.0, combining class 230) after U+0316 (220)
 * reorders under NFC only with 15.0 or later tables.
 */
const PROBE = 'a\u{1E08F}\u0316';
const PROBE_NFC = 'a\u0316\u{1E08F}';
let runtimeOk: boolean | undefined;

/** True when this runtime's String.prototype.normalize uses Unicode 15.0 or later tables. */
export function runtimeNormalizesUnicode15(): boolean {
  runtimeOk ??= PROBE.normalize('NFC') === PROBE_NFC;
  return runtimeOk;
}

/**
 * Refuse a password (or backup passphrase) the user is choosing that would not normalize
 * identically in every implementation: one that is not well formed (a lone surrogate),
 * holds a code point unassigned in Unicode 15.0, or any password on a runtime whose
 * normalization tables predate 15.0 (`bad_request`).
 *
 * Call it when the user chooses a new password: a vault's first password, a password
 * change, a new backup passphrase. The sealing and opening APIs do not call it, so a
 * client that re-seals with the password it just opened with (a recovery bundle reseal
 * after a rekey, a parameter-upgrade re-wrap, a kit reseal) keeps working for a password
 * chosen before this check existed (spec §11, "Passwords").
 */
export function checkPortablePassword(password: string, what = 'password'): void {
  if (typeof password !== 'string') fail('bad_request', `${what} must be a string`);
  for (const ch of password) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xd800 && cp <= 0xdfff) fail('bad_request', `${what} contains a lone surrogate`);
    if (!isAssignedUnicode15(cp)) fail('bad_request', `${what} contains a character not assigned in Unicode 15.0; choose another`);
  }
  if (!runtimeNormalizesUnicode15()) fail('bad_request', 'this runtime normalizes Unicode older than 15.0; set the password on an updated client');
}
