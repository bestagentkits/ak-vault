package akv1

import "sort"

// AuditMCPOutcomes are the outcome codes of an mcp_call event (spec §7.1).
var AuditMCPOutcomes = []string{
	"ok", "started", "duplicate", "guard_incomplete",
	RelayErrDenied, RelayErrPendingApproval, RelayErrNotFound, RelayErrInvalidArgs,
	RelayErrConflict, RelayErrUnsupported, RelayErrInternal,
}

const (
	// MaxAuditSubjectDevices bounds subject_device_ids: devices_per_vault plus
	// the recovery enrollment slot.
	MaxAuditSubjectDevices = 256
	// MaxAuditClientID bounds client_id, the MCP client ID a sealed
	// operation's origin carries (spec §3.6).
	MaxAuditClientID = 256
)

type auditFieldCheck func(v any, what string) (any, error)

func auditRevision(v any, what string) (any, error) { return asInt(v, what, 1, MaxSafeInteger) }
func auditID(v any, what string) (any, error)       { return asID(v, what) }
func auditClientID(v any, what string) (any, error) {
	return asPrintableASCII(v, what, 1, MaxAuditClientID)
}
func auditAccount(v any, what string) (any, error) { return asString(v, what, MaxAccountLength, 1) }
func auditRole(v any, what string) (any, error)    { return asEnum(v, roles, what) }
func auditEnum(allowed []string) auditFieldCheck {
	return func(v any, what string) (any, error) { return asEnum(v, allowed, what) }
}

// auditSubjectDevices accepts min..MaxAuditSubjectDevices device IDs in
// strictly ascending byte order, so none repeats.
func auditSubjectDevices(min int) auditFieldCheck {
	return func(v any, what string) (any, error) {
		arr, ok := v.([]any)
		if !ok || len(arr) < min || len(arr) > MaxAuditSubjectDevices {
			return nil, badRequest("%s must hold %d..%d device IDs", what, min, MaxAuditSubjectDevices)
		}
		out := make([]any, len(arr))
		prev := ""
		for i, item := range arr {
			id, err := asID(item, what+"[]")
			if err != nil {
				return nil, err
			}
			if i > 0 && !(prev < id) {
				return nil, badRequest("%s must be strictly ascending", what)
			}
			out[i], prev = id, id
		}
		return out, nil
	}
}

type auditTypeSchema struct {
	required map[string]auditFieldCheck
	optional map[string]auditFieldCheck
}

func auditItemFields(extra map[string]auditFieldCheck) map[string]auditFieldCheck {
	m := map[string]auditFieldCheck{"item_id": auditID, "revision": auditRevision}
	for k, f := range extra {
		m[k] = f
	}
	return m
}

// auditEventSchemas are the defined event types and the fields each carries
// besides the envelope (spec §7.1).
var auditEventSchemas = map[string]auditTypeSchema{
	"item_put":                   {required: auditItemFields(nil)},
	"item_delete":                {required: auditItemFields(nil)},
	"conflict_settled":           {required: auditItemFields(nil)},
	"device_add":                 {required: map[string]auditFieldCheck{"subject_device_id": auditID}},
	"device_remove":              {required: map[string]auditFieldCheck{"subject_device_id": auditID}},
	"rekey":                      {},
	"recover":                    {},
	"recovery_rotate":            {},
	"member_add":                 {required: map[string]auditFieldCheck{"account": auditAccount, "role": auditRole, "subject_device_ids": auditSubjectDevices(1)}},
	"role_set":                   {required: map[string]auditFieldCheck{"account": auditAccount, "role": auditRole, "previous_role": auditRole}},
	"member_remove":              {required: map[string]auditFieldCheck{"account": auditAccount, "subject_device_ids": auditSubjectDevices(0)}},
	"profile_invalid":            {required: auditItemFields(nil)},
	"profile_provenance_invalid": {required: auditItemFields(map[string]auditFieldCheck{"field": auditEnum(ProfileKeys)})},
	"sealed_applied":             {required: map[string]auditFieldCheck{"sealed_id": auditID, "client_id": auditClientID}, optional: map[string]auditFieldCheck{"item_id": auditID}},
	"sealed_refused":             {required: map[string]auditFieldCheck{"sealed_id": auditID, "client_id": auditClientID}},
	"mcp_call":                   {required: map[string]auditFieldCheck{"client_id": auditClientID, "tool": auditEnum(RelayTools), "outcome": auditEnum(AuditMCPOutcomes)}},
}

// AuditEventTypes lists the event types spec §7.1 defines, sorted.
var AuditEventTypes = func() []string {
	out := make([]string, 0, len(auditEventSchemas))
	for k := range auditEventSchemas {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}()

// AuditEvent is a parsed audit event. Known is true for a type spec §7.1
// defines; Fields then holds every field of that type besides the envelope.
// An unknown type is read on its envelope alone and Fields is empty.
type AuditEvent struct {
	Type     string
	DeviceID string
	TS       int64
	Known    bool
	Fields   map[string]any
}

// JSONValue returns {"type","device_id","ts","known","fields"}.
func (e AuditEvent) JSONValue() any {
	return map[string]any{"type": e.Type, "device_id": e.DeviceID, "ts": e.TS, "known": e.Known, "fields": e.Fields}
}

// ParseAuditEvent parses the plaintext of a decrypted audit entry (spec §7.1).
// The envelope rules of ParseAuditEventEnvelope apply to every event. A defined
// type is parsed strictly: a missing or malformed field, or a field its type
// does not carry, is bad_request. An unknown type is accepted when its
// envelope is well formed and its other fields are not read, so a newer
// writer's event never stops a reader.
func ParseAuditEvent(v any) (AuditEvent, error) {
	const what = "audit event"
	env, err := ParseAuditEventEnvelope(v)
	if err != nil {
		return AuditEvent{}, err
	}
	out := AuditEvent{Type: env.Type, DeviceID: env.DeviceID, TS: env.TS, Fields: map[string]any{}}
	schema, known := auditEventSchemas[env.Type]
	if !known {
		return out, nil
	}
	out.Known = true
	obj, _ := v.(map[string]any)
	required := []string{"v", "type", "device_id", "ts"}
	for k := range schema.required {
		required = append(required, k)
	}
	optional := make([]string, 0, len(schema.optional))
	for k := range schema.optional {
		optional = append(optional, k)
	}
	if err := exactKeys(obj, required, what, optional...); err != nil {
		return AuditEvent{}, err
	}
	// Check fields in a fixed order so the reported error does not depend on map iteration.
	keys := append(append([]string{}, required[4:]...), optional...)
	sort.Strings(keys)
	for _, k := range keys {
		raw, present := obj[k]
		if !present {
			continue
		}
		check := schema.required[k]
		if check == nil {
			check = schema.optional[k]
		}
		val, err := check(raw, what+"."+k)
		if err != nil {
			return AuditEvent{}, err
		}
		out.Fields[k] = val
	}
	return out, nil
}
