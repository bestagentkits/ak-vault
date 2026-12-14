/**
 * `/v1/vaults/...` route table: method + path -> vault op and the route template
 * used in operational logs. IDs in the path must be canonical b64 of 16 bytes.
 * The remote-access routes (spec §9.6) match only when remote access is enabled;
 * otherwise they are unknown paths (404). The sandbox lease routes also need the lease
 * flag (`opts.leases`). The member invitation routes (spec §9.10) need only the invitation
 * flag (`opts.invitations`).
 */
import { b64decodeLength } from '@ak-vault/protocol';
import { ApiError } from '../http/errors.js';
import type { VaultOp } from '../vault/vault-request.js';

export interface MatchedRoute {
  op: VaultOp;
  template: string;
  vaultId: string;
  itemId?: string;
  sealedId?: string;
  writeRequestId?: string;
  approvalRequestId?: string;
  leaseId?: string;
  inviteId?: string;
  joinCommit?: string;
}

const COLLECTIONS: Record<string, Partial<Record<string, VaultOp>>> = {
  membership: { GET: 'membership.get', POST: 'membership.post' },
  wraps: { GET: 'wraps.get' },
  changes: { GET: 'changes.get' },
  checkpoints: { GET: 'checkpoints.get', POST: 'checkpoints.post' },
  audit: { GET: 'audit.get', POST: 'audit.post' },
  'audit-prune': { POST: 'audit.prune' },
  recovery: { GET: 'recovery.get', PUT: 'recovery.put' },
};

const REMOTE_COLLECTIONS: Record<string, Partial<Record<string, VaultOp>>> = {
  lookup: { GET: 'lookup.get' },
  'seal-key': { GET: 'sealkey.get', PUT: 'sealkey.put' },
  sealed: { GET: 'sealed.get' },
};

function opaqueId(value: string): string {
  try {
    b64decodeLength(value, 16);
  } catch {
    throw new ApiError('bad_request', { message: 'malformed id in path' });
  }
  return value;
}

/** A join commit in the path: canonical b64 of 32 bytes. */
function commitId(value: string): string {
  try {
    b64decodeLength(value, 32);
  } catch {
    throw new ApiError('bad_request', { message: 'malformed id in path' });
  }
  return value;
}

/** `…/invitations` routes (spec §9.10). */
function matchInvitationRoute(method: string, parts: string[], vid: string): MatchedRoute | null {
  const t = '/v1/vaults/:vid/invitations';
  if (parts.length === 5) {
    if (method === 'POST') return { op: 'invite.create', template: `POST ${t}`, vaultId: opaqueId(vid) };
    if (method === 'GET') return { op: 'invite.list', template: `GET ${t}`, vaultId: opaqueId(vid) };
    return null;
  }
  const iid = parts[5];
  if (!iid) return null;
  if (parts.length === 6) return method === 'GET' ? { op: 'invite.get', template: `GET ${t}/:iid`, vaultId: opaqueId(vid), inviteId: opaqueId(iid) } : null;
  if (parts.length === 7) {
    if (method !== 'POST') return null;
    if (parts[6] === 'cancel') return { op: 'invite.cancel', template: `POST ${t}/:iid/cancel`, vaultId: opaqueId(vid), inviteId: opaqueId(iid) };
    if (parts[6] === 'joins') return { op: 'invite.join', template: `POST ${t}/:iid/joins`, vaultId: opaqueId(vid), inviteId: opaqueId(iid) };
    return null;
  }
  // ['', 'v1', 'vaults', vid, 'invitations', iid, 'joins', commit, action]
  if (parts.length !== 9 || parts[6] !== 'joins' || !parts[7]) return null;
  const action = parts[8];
  const ops: Record<string, Partial<Record<string, VaultOp>>> = {
    offer: { POST: 'invite.offer', GET: 'invite.offer_get' },
    reveal: { POST: 'invite.reveal' },
    accept: { POST: 'invite.accept', GET: 'invite.accept_get' },
  };
  const op = action ? ops[action]?.[method] : undefined;
  if (!op) return null;
  return { op, template: `${method} ${t}/:iid/joins/:commit/${action}`, vaultId: opaqueId(vid), inviteId: opaqueId(iid), joinCommit: commitId(parts[7]) };
}

/** `…/leases` routes (spec §9.6). `seal-key` is a literal segment: a lease ID is 22 b64 characters. */
function matchLeaseRoute(method: string, parts: string[], vid: string): MatchedRoute | null {
  const t = '/v1/vaults/:vid/leases';
  if (parts.length === 5) {
    if (method === 'POST') return { op: 'lease.post', template: `POST ${t}`, vaultId: opaqueId(vid) };
    if (method === 'GET') return { op: 'lease.list', template: `GET ${t}`, vaultId: opaqueId(vid) };
    return null;
  }
  const seg = parts[5];
  if (!seg) return null;
  if (seg === 'seal-key') return parts.length === 6 && method === 'GET' ? { op: 'lease.sealkey', template: `GET ${t}/seal-key`, vaultId: opaqueId(vid) } : null;
  if (parts.length === 6) return method === 'GET' ? { op: 'lease.get', template: `GET ${t}/:lid`, vaultId: opaqueId(vid), leaseId: opaqueId(seg) } : null;
  if (parts.length !== 7) return null;
  const action = parts[6];
  if (method === 'GET' && action === 'status') return { op: 'lease.status', template: `GET ${t}/:lid/status`, vaultId: opaqueId(vid), leaseId: opaqueId(seg) };
  if (method !== 'POST') return null;
  const op: VaultOp | undefined = action === 'fetch' ? 'lease.fetch' : action === 'grant' ? 'lease.grant' : action === 'revoke' ? 'lease.revoke' : undefined;
  return op ? { op, template: `POST ${t}/:lid/${action}`, vaultId: opaqueId(vid), leaseId: opaqueId(seg) } : null;
}

/** Match `/v1/vaults/...`; returns null for paths that are not vault routes (404). */
export function matchVaultRoute(method: string, pathname: string, opts: { remoteAccess: boolean; leases?: boolean; invitations?: boolean }): MatchedRoute | null {
  const parts = pathname.split('/');
  // ['', 'v1', 'vaults', vid, collection?, itemId?]
  if (parts.length < 4 || parts[1] !== 'v1' || parts[2] !== 'vaults' || !parts[3]) return null;
  const vid = parts[3];
  if (parts.length === 4) {
    if (method !== 'PUT') return null;
    return { op: 'genesis', template: 'PUT /v1/vaults/:vid', vaultId: opaqueId(vid) };
  }
  const collection = parts[4]!;
  if (collection === 'items' && parts.length === 6 && parts[5]) {
    const op: VaultOp | undefined = method === 'GET' ? 'item.get' : method === 'PUT' ? 'item.put' : undefined;
    if (!op) return null;
    return { op, template: `${method} /v1/vaults/:vid/items/:iid`, vaultId: opaqueId(vid), itemId: opaqueId(parts[5]) };
  }
  if (opts.remoteAccess && collection === 'sealed' && parts.length === 7 && parts[5] && parts[6] === 'ack') {
    if (method !== 'POST') return null;
    return { op: 'sealed.ack', template: 'POST /v1/vaults/:vid/sealed/:sid/ack', vaultId: opaqueId(vid), sealedId: opaqueId(parts[5]) };
  }
  if (opts.remoteAccess && collection === 'write-requests' && parts[5]) {
    if (parts.length === 6 && method === 'GET') return { op: 'writereq.get', template: 'GET /v1/vaults/:vid/write-requests/:rid', vaultId: opaqueId(vid), writeRequestId: opaqueId(parts[5]) };
    if (parts.length === 7 && parts[6] === 'close' && method === 'POST') {
      return { op: 'writereq.close', template: 'POST /v1/vaults/:vid/write-requests/:rid/close', vaultId: opaqueId(vid), writeRequestId: opaqueId(parts[5]) };
    }
    return null;
  }
  if (opts.remoteAccess && collection === 'approval-requests') {
    const t = 'approval-requests';
    if (parts.length === 5) {
      if (method === 'POST') return { op: 'approval.post', template: `POST /v1/vaults/:vid/${t}`, vaultId: opaqueId(vid) };
      if (method === 'GET') return { op: 'approval.list', template: `GET /v1/vaults/:vid/${t}`, vaultId: opaqueId(vid) };
      return null;
    }
    if (!parts[5]) return null;
    if (parts.length === 6 && method === 'GET') return { op: 'approval.get', template: `GET /v1/vaults/:vid/${t}/:rid`, vaultId: opaqueId(vid), approvalRequestId: opaqueId(parts[5]) };
    if (parts.length === 7 && method === 'POST' && parts[6] === 'decision') return { op: 'approval.decide', template: `POST /v1/vaults/:vid/${t}/:rid/decision`, vaultId: opaqueId(vid), approvalRequestId: opaqueId(parts[5]) };
    if (parts.length === 7 && method === 'POST' && parts[6] === 'cancel') return { op: 'approval.cancel', template: `POST /v1/vaults/:vid/${t}/:rid/cancel`, vaultId: opaqueId(vid), approvalRequestId: opaqueId(parts[5]) };
    return null;
  }
  if (opts.remoteAccess && opts.leases === true && collection === 'leases') return matchLeaseRoute(method, parts, vid);
  if (opts.invitations === true && collection === 'invitations') return matchInvitationRoute(method, parts, vid);
  if (parts.length !== 5) return null;
  const op = COLLECTIONS[collection]?.[method] ?? (opts.remoteAccess ? REMOTE_COLLECTIONS[collection]?.[method] : undefined);
  if (!op) return null;
  return { op, template: `${method} /v1/vaults/:vid/${collection}`, vaultId: opaqueId(vid) };
}
