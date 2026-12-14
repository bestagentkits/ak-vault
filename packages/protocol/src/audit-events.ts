/**
 * Audit event plaintext (spec §7.1). `parseAuditEventEnvelope` checks the envelope
 * every reader shares; `parseAuditEvent` also checks the fields of each defined type
 * strictly and reads an unknown type on its envelope alone.
 */
import { parseAuditEventEnvelope } from './audit.js';
import { fail } from './errors.js';
import { MAX_ACCOUNT_LENGTH, ROLES } from './membership-types.js';
import { PROFILE_KEYS } from './profile.js';
import { RELAY_TOOLS } from './relay-frames.js';
import { asB64, asEnum, asId, asInt, asObject, asPrintableAscii, asString, exactKeys, type Obj } from './validate.js';

/** Outcome codes of an `mcp_call` event (spec §7.1). */
export const AUDIT_MCP_OUTCOMES = [
  'ok',
  'started',
  'duplicate',
  'guard_incomplete',
  'denied',
  'pending_approval',
  'not_found',
  'invalid_args',
  'conflict',
  'unsupported',
  'internal',
] as const;

/** Bound on `subject_device_ids`: devices_per_vault plus the recovery enrollment slot. */
export const MAX_AUDIT_SUBJECT_DEVICES = 256;
/** Bound on `client_id`, the MCP client ID a sealed operation's origin carries (spec §3.6). */
export const MAX_AUDIT_CLIENT_ID = 256;

type FieldCheck = (value: unknown, what: string) => unknown;

const revision: FieldCheck = (v, what) => asInt(v, what, 1);
const clientId: FieldCheck = (v, what) => asPrintableAscii(v, what, MAX_AUDIT_CLIENT_ID, 1);
const account: FieldCheck = (v, what) => asString(v, what, MAX_ACCOUNT_LENGTH, 1);
const role: FieldCheck = (v, what) => asEnum(v, ROLES, what);
const subjectDevices = (min: number): FieldCheck => (v, what) => {
  if (!Array.isArray(v) || v.length < min || v.length > MAX_AUDIT_SUBJECT_DEVICES) {
    fail('bad_request', `${what} must hold ${min}..${MAX_AUDIT_SUBJECT_DEVICES} device IDs`);
  }
  const ids = v.map((id, i) => asId(id, `${what}[${i}]`));
  for (let i = 1; i < ids.length; i++) {
    if (!(ids[i - 1]! < ids[i]!)) fail('bad_request', `${what} must be strictly ascending`);
  }
  return ids;
};

interface TypeSchema {
  required: Record<string, FieldCheck>;
  optional?: Record<string, FieldCheck>;
}

const ITEM_FIELDS = { item_id: asId, revision };

/** The defined event types and the fields each carries besides the envelope (spec §7.1). */
const AUDIT_EVENT_SCHEMAS: Record<string, TypeSchema> = {
  item_put: { required: ITEM_FIELDS },
  item_delete: { required: ITEM_FIELDS },
  secret_read: { required: ITEM_FIELDS },
  conflict_settled: { required: ITEM_FIELDS },
  device_add: { required: { subject_device_id: asId } },
  device_remove: { required: { subject_device_id: asId } },
  rekey: { required: {} },
  recover: { required: {} },
  recovery_rotate: { required: {} },
  member_add: { required: { account, role, subject_device_ids: subjectDevices(1) } },
  role_set: { required: { account, role, previous_role: role } },
  member_remove: { required: { account, subject_device_ids: subjectDevices(0) } },
  profile_invalid: { required: ITEM_FIELDS },
  profile_provenance_invalid: { required: { ...ITEM_FIELDS, field: (v, what) => asEnum(v, PROFILE_KEYS, what) } },
  sealed_applied: { required: { sealed_id: asId, client_id: clientId }, optional: { item_id: asId } },
  sealed_refused: { required: { sealed_id: asId, client_id: clientId } },
  audit_pruned: { required: { seq: (v, what) => asInt(v, what, 1), head: (v, what) => asB64(v, what, 32) } },
  mcp_call: { required: { client_id: clientId, tool: (v, what) => asEnum(v, RELAY_TOOLS, what), outcome: (v, what) => asEnum(v, AUDIT_MCP_OUTCOMES, what) } },
};

export const AUDIT_EVENT_TYPES: readonly string[] = Object.keys(AUDIT_EVENT_SCHEMAS).sort();

/**
 * Read event types (spec §7.1): the only types a `machine` device may write. An entry
 * the Worker attests to a non-human device with any other type is flagged.
 */
export const AUDIT_READ_EVENT_TYPES: readonly string[] = ['secret_read'];

/** Flags `auditAttestationFlags` raises, in this order (spec §7.1). */
export const AUDIT_ATTESTATION_FLAGS = ['device_id_mismatch', 'machine_non_read_event'] as const;
export type AuditAttestationFlag = (typeof AUDIT_ATTESTATION_FLAGS)[number];

/**
 * Compare a decrypted event with the device the Worker attests appended it (the
 * `device_id` beside each entry of `GET /audit`, spec §7). `attestedDeviceId` null
 * means the entry carries no attestation (appended before the Worker recorded one):
 * nothing is flagged. Any string, the empty string included, is an attestation and is
 * compared as given, so a malformed one is flagged rather than skipped. `attestedKind` is that device's `kind` in the membership state
 * (current devices or removals); null, or any value other than `human`, counts as a
 * machine, so a device the reader cannot place fails closed.
 *
 * - `device_id_mismatch`: the event names a device other than the attested one.
 * - `machine_non_read_event`: a non-human attested device wrote a type outside
 *   `AUDIT_READ_EVENT_TYPES` (an unknown type included).
 *
 * Flags are warnings to show the reader; they never refuse the entry or the chain.
 * The attestation is the Worker's word: it detects a member device writing in
 * another device's name, not a server that lies about who appended.
 */
export function auditAttestationFlags(event: Pick<AuditEvent, 'type' | 'device_id'>, attestedDeviceId: string | null, attestedKind: string | null): AuditAttestationFlag[] {
  if (attestedDeviceId === null) return [];
  const flags: AuditAttestationFlag[] = [];
  if (event.device_id !== attestedDeviceId) flags.push('device_id_mismatch');
  if (attestedKind !== 'human' && !AUDIT_READ_EVENT_TYPES.includes(event.type)) flags.push('machine_non_read_event');
  return flags;
}

const ENVELOPE_KEYS = ['v', 'type', 'device_id', 'ts'];

/**
 * A parsed audit event. `known` is true for a type spec §7.1 defines; `fields` then
 * holds every field of that type besides the envelope. An unknown type is read on its
 * envelope alone: `fields` is empty and none of its other fields are read.
 */
export interface AuditEvent {
  type: string;
  device_id: string;
  ts: number;
  known: boolean;
  fields: Record<string, unknown>;
}

/**
 * Parse the plaintext of a decrypted audit entry (spec §7.1). The envelope rules of
 * `parseAuditEventEnvelope` apply to every event. A defined type is parsed strictly:
 * a missing or malformed field, or a field its type does not carry, is `bad_request`.
 * An unknown type is accepted when its envelope is well formed, and its other fields
 * are not read, so a newer writer's event never stops a reader.
 */
export function parseAuditEvent(value: unknown, what = 'audit event'): AuditEvent {
  const env = parseAuditEventEnvelope(value, what);
  const schema = Object.prototype.hasOwnProperty.call(AUDIT_EVENT_SCHEMAS, env.type) ? AUDIT_EVENT_SCHEMAS[env.type] : undefined;
  if (!schema) return { ...env, known: false, fields: {} };
  const obj = asObject(value, what) as Obj;
  const optional = schema.optional ?? {};
  exactKeys(obj, [...ENVELOPE_KEYS, ...Object.keys(schema.required)], what, Object.keys(optional));
  const fields: Record<string, unknown> = {};
  // Check fields in sorted key order, as the Go reader does, so both report the same field.
  const checks: Record<string, FieldCheck> = { ...schema.required, ...optional };
  for (const key of Object.keys(checks).sort()) {
    if (Object.prototype.hasOwnProperty.call(obj, key)) fields[key] = checks[key]!(obj[key], `${what}.${key}`);
  }
  return { ...env, known: true, fields };
}
