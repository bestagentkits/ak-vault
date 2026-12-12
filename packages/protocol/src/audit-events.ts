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
import { asEnum, asId, asInt, asObject, asPrintableAscii, asString, exactKeys, type Obj } from './validate.js';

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
  mcp_call: { required: { client_id: clientId, tool: (v, what) => asEnum(v, RELAY_TOOLS, what), outcome: (v, what) => asEnum(v, AUDIT_MCP_OUTCOMES, what) } },
};

export const AUDIT_EVENT_TYPES: readonly string[] = Object.keys(AUDIT_EVENT_SCHEMAS).sort();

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
