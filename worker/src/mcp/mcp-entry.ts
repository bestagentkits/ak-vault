/**
 * Remote MCP endpoint (spec §9.8): `POST /mcp` and the RFC 9728 protected-resource
 * metadata at `/.well-known/oauth-protected-resource/mcp`. The Worker entry routes
 * these paths here only where remote access is enabled and adds the security headers.
 *
 * `/mcp` is stateless Streamable HTTP, MCP 2026-07-28, with 2025-11-25 clients
 * answered statelessly (`initialize` works, no `Mcp-Session-Id` is ever issued).
 * Order: method -> Origin -> kill switch -> MCP token and live revocation ->
 * headers and protocol version -> body (capped) -> one JSON-RPC message -> rate
 * budget -> method. Every request is charged to the client's and the account's
 * budgets once (a `tools/call` that reaches its tool is charged with that tool, so
 * `run` also spends its own budget); a refused non-tool request is `429
 * rate_limited`. `tools/call` also checks the tool's scope before dispatch. Responses
 * are `application/json`; no CORS headers, so browsers cannot read them
 * cross-origin.
 */
import type { McpClaims } from '../auth/jwt-verify.js';
import type { Env } from '../env.js';
import { ApiError, errorResult } from '../http/errors.js';
import { readBodyCapped } from '../http/read-body-capped.js';
import { jsonResponse, resultResponse } from '../http/responses.js';
import { LIMITS, WORKER_VERSION } from '../limits.js';
import { syncEnabled } from '../routes/meta-routes.js';
import { relayStub } from '../relay/relay-rpc.js';
import { RPC, accepted, parseMessage, rpcError, rpcResult, type JsonRpcId, type JsonRpcRequest } from './json-rpc.js';
import { authenticateMcp, hasScope, insufficientScope } from './mcp-auth.js';
import { PRM_MCP_PATH, handleProtectedResourceMetadata } from './protected-resource-metadata.js';
import {
  LEGACY_VERSION,
  META_CLIENT_CAPABILITIES,
  META_PROTOCOL_VERSION,
  META_SERVER_INFO,
  PROTOCOL_VERSION_HEADER,
  SUPPORTED_VERSIONS,
  decodeHeaderValue,
  isModern,
  resolveVersion,
  type ProtocolVersion,
} from './protocol-version.js';
import { callTool, toolResult } from './tool-dispatch.js';
import { TOOL_DEFINITIONS, localScopeOf, localToolOf, relayToolOf, scopeOf } from './tools.js';
import { callLocalTool } from './write-request-tools.js';

const SERVER_INFO = { name: 'ak-vault', title: 'AgentKit Vault', version: WORKER_VERSION };
const INSTRUCTIONS =
  'Search, describe and use the secrets in your AgentKit Vault. Secret values are never returned. To store a secret you do not have, call secrets_request_input (name only) and give the user the form_url so they type the value in their browser; never ask for or pass a secret value in chat, even when that tool fails. Reads, requests and run need one of your devices online with `ak secrets sync now --watch --relay`; a set or delete with no device online is sealed and queued until a device applies it.';
const CAPABILITIES = { tools: { listChanged: false } };
const CHATGPT_CLIENT_ID = 'https://chatgpt.com/oauth/client.json';

export async function handleMcp(request: Request, env: Env): Promise<Response> {
  const { pathname } = new URL(request.url);
  if (pathname === PRM_MCP_PATH) return handleProtectedResourceMetadata(request, env);
  return handleEndpoint(request, env);
}

function plainError(status: number, code: 'bad_request' | 'forbidden', message: string, headers: Record<string, string> = {}): Response {
  return jsonResponse({ error: { code, message } }, status, headers);
}

/**
 * Absent → allowed (non-browser clients); present → must be a well-formed `https:` origin.
 * This is a coarse filter, not an allowlist: it refuses `null`, `http:` (including loopback)
 * and `file:` origins but accepts any `https:` site. The actual cross-site guard is that
 * `/mcp` takes only an `Authorization: Bearer` token (never a cookie or query token) and
 * sends no CORS headers, so a web page can neither attach a credential nor read a reply
 * (spec §9.8).
 */
function originAllowed(origin: string | null): boolean {
  if (origin === null) return true;
  try {
    const url = new URL(origin);
    return url.protocol === 'https:' && url.origin === origin;
  } catch {
    return false;
  }
}

function mediaType(header: string | null): string {
  return (header ?? '').split(';')[0]!.trim().toLowerCase();
}

/** Media ranges listed in `Accept`, lower-cased without parameters. */
function acceptRanges(header: string | null): string[] {
  return (header ?? '')
    .split(',')
    .map((part) => mediaType(part))
    .filter((r) => r.length > 0);
}

function acceptsJson(ranges: string[]): boolean {
  return ranges.some((r) => r === 'application/json' || r === 'application/*' || r === '*/*');
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

async function handleEndpoint(request: Request, env: Env): Promise<Response> {
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: { Allow: 'POST' } });
  if (request.method !== 'POST') return plainError(405, 'bad_request', 'method not allowed', { Allow: 'POST' });
  if (!originAllowed(request.headers.get('Origin'))) return plainError(403, 'forbidden', 'origin not allowed');
  if (!syncEnabled(env)) return resultResponse(errorResult(new ApiError('sync_disabled')));

  const auth = await authenticateMcp(request, env);
  if (!auth.ok) return auth.response;

  const resolved = resolveVersion(request.headers.get(PROTOCOL_VERSION_HEADER));
  if (!resolved.ok) {
    const id = await requestIdOf(request);
    return rpcError(id, RPC.unsupportedProtocolVersion, 'Unsupported protocol version', 400, { supported: [...SUPPORTED_VERSIONS], requested: resolved.requested });
  }
  const version = resolved.version;
  if (mediaType(request.headers.get('Content-Type')) !== 'application/json') return plainError(415, 'bad_request', 'Content-Type must be application/json');
  const ranges = acceptRanges(request.headers.get('Accept'));
  // 2026-07-28 clients list both types; a 2025-11-25 client may omit Accept entirely.
  const acceptable = isModern(version) ? acceptsJson(ranges) && ranges.includes('text/event-stream') : ranges.length === 0 || acceptsJson(ranges);
  if (!acceptable) return plainError(406, 'bad_request', 'Accept must list application/json and text/event-stream');

  const parsed = parseMessage(await readBodyCapped(request, LIMITS.request_body_max_bytes));
  if (!parsed.ok) return rpcError(parsed.id, parsed.code, parsed.message, 400);
  const message = parsed.message;
  if (message.kind === 'notification') return accepted();

  if (isModern(version)) {
    const refusal = modernHeaderRefusal(request, message, version);
    if (refusal) return refusal;
  }
  if (message.method !== 'tools/call') {
    const limited = await rateRefusal(env, auth.claims);
    if (limited) return limited;
  }
  return dispatchMethod(env, auth.claims, version, message);
}

/**
 * The JSON-RPC `id` of a request whose protocol version is refused, so the client
 * can correlate the `-32022` answer; null when the body is unreadable, unparseable
 * or a notification.
 */
async function requestIdOf(request: Request): Promise<JsonRpcId | null> {
  let body: Uint8Array;
  try {
    body = await readBodyCapped(request, LIMITS.request_body_max_bytes);
  } catch {
    // An oversize or unreadable body has no id to echo; the version refusal still stands.
    return null;
  }
  const parsed = parseMessage(body);
  if (!parsed.ok) return parsed.id;
  return parsed.message.kind === 'request' ? parsed.message.id : null;
}

/**
 * Charge one request that does not reach a tool to the client's and the account's
 * per-minute budgets; `429 rate_limited` with `Retry-After` once either is spent.
 */
async function rateRefusal(env: Env, claims: McpClaims): Promise<Response | null> {
  const rate = await relayStub(env, claims.sub).takeRate(claims.client_id, null);
  if (rate.ok) return null;
  return resultResponse(errorResult(new ApiError('rate_limited', { headers: { 'Retry-After': String(rate.retryAfterS ?? 60) } })));
}

/** 2026-07-28 request metadata: headers mirror the body, and `_meta` names the version (400 otherwise). */
function modernHeaderRefusal(request: Request, message: JsonRpcRequest, version: ProtocolVersion): Response | null {
  const mismatch = (what: string) => rpcError(message.id, RPC.headerMismatch, `Header mismatch: ${what}`, 400);
  if (request.headers.get('Mcp-Method') !== message.method) return mismatch('Mcp-Method is missing or does not match the body method');
  if (message.method === 'tools/call') {
    const header = request.headers.get('Mcp-Name');
    const name = header === null ? null : decodeHeaderValue(header);
    if (name === null || name !== message.params['name']) return mismatch('Mcp-Name is missing or does not match the tool name');
  }
  const meta = message.params['_meta'];
  if (!isObject(meta) || typeof meta[META_PROTOCOL_VERSION] !== 'string' || !isObject(meta[META_CLIENT_CAPABILITIES])) {
    return rpcError(message.id, RPC.invalidParams, 'Invalid params: _meta must carry the protocol version and client capabilities', 400);
  }
  if (meta[META_PROTOCOL_VERSION] !== version) return mismatch('MCP-Protocol-Version does not match _meta');
  return null;
}

/** Cache hints for `tools/list`: `private` because the list is served behind the caller's token. */
const TOOLS_LIST_CACHE = { ttlMs: 5 * 60_000, cacheScope: 'private' } as const;

function complete(version: ProtocolVersion, result: Record<string, unknown>): Record<string, unknown> {
  return isModern(version) ? { resultType: 'complete', ...result, _meta: { [META_SERVER_INFO]: SERVER_INFO } } : result;
}

async function dispatchMethod(env: Env, claims: McpClaims, version: ProtocolVersion, message: JsonRpcRequest): Promise<Response> {
  const { id, method } = message;
  switch (method) {
    case 'server/discover':
      if (!isModern(version)) break;
      return rpcResult(id, complete(version, { supportedVersions: [...SUPPORTED_VERSIONS], capabilities: CAPABILITIES, instructions: INSTRUCTIONS }));
    case 'initialize':
      if (isModern(version)) break;
      // Stateless: the negotiated version is the legacy one and no session is created.
      return rpcResult(id, { protocolVersion: LEGACY_VERSION, capabilities: CAPABILITIES, serverInfo: SERVER_INFO, instructions: INSTRUCTIONS });
    case 'ping':
      return rpcResult(id, complete(version, {}));
    case 'tools/list':
      // 2026-07-28 list results must carry cache hints; the tool set only changes on deploy.
      return rpcResult(id, complete(version, isModern(version) ? { tools: TOOL_DEFINITIONS, ...TOOLS_LIST_CACHE } : { tools: TOOL_DEFINITIONS }));
    case 'tools/call':
      return toolsCall(env, claims, version, message);
  }
  // 2026-07-28 answers an unknown method with 404; 2025-11-25 with a 200 JSON-RPC error.
  return rpcError(id, RPC.methodNotFound, 'Method not found', isModern(version) ? 404 : 200);
}

async function toolsCall(env: Env, claims: McpClaims, version: ProtocolVersion, message: JsonRpcRequest): Promise<Response> {
  const { id, params } = message;
  const name = params['name'];
  const tool = typeof name === 'string' ? relayToolOf(name) : null;
  const local = typeof name === 'string' ? localToolOf(name) : null;
  const args = params['arguments'] ?? {};
  // A call refused before its tool runs is still charged, as a non-tool request.
  const refuse = async (refusal: Response) => (await rateRefusal(env, claims)) ?? refusal;
  if (local !== null) {
    if (!isObject(args)) return refuse(rpcError(id, RPC.invalidParams, 'Invalid params: arguments must be an object', 200));
    const localScope = localScopeOf(local);
    if (!hasScope(claims, localScope)) return refuse(insufficientScope(env, claims, localScope));
    return rpcResult(id, complete(version, { ...(await callLocalTool(env, claims, local, args)) }));
  }
  if (tool === null) return refuse(rpcError(id, RPC.invalidParams, 'Unknown tool', 200));
  if (!isObject(args)) return refuse(rpcError(id, RPC.invalidParams, 'Invalid params: arguments must be an object', 200));
  const needed = scopeOf(tool);
  if (!hasScope(claims, needed)) {
    // This client treats a 403 as an expired session and repeats the same grant.
    // Only the refusal format depends on the verified client ID. Neither an HTTP
    // challenge nor mcp/www_authenticate should reopen the login prompt here.
    if (needed === 'vault-mcp:use' && claims.client_id === CHATGPT_CLIENT_ID) {
      const error = {
        code: 'insufficient_scope',
        required_scope: needed,
        retryable: false,
        message: 'AKVault is connected without vault-mcp:use. Stop retrying. Reconnect AKVault in ChatGPT settings and approve use of secrets before trying again. If that permission is missing, check the connector scopes.',
      };
      return refuse(rpcResult(id, complete(version, { ...toolResult(error, true) })));
    }
    return refuse(insufficientScope(env, claims, needed));
  }
  // `callTool` charges the call with its tool and answers a refusal as a tool error.
  const result = await callTool(env, claims, tool, args);
  return rpcResult(id, complete(version, { ...result }));
}
