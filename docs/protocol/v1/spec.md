# ak-vault protocol v1 (`akv1`) — normative wire specification

Status: **Proposed**; the review gate on #8 was accepted by the owner on 2026-10-16
(owner instruction recorded by an agent, no written findings,
[record](https://github.com/bestagentkits/ak-vault/issues/8#issuecomment-6212706397)); that is the owner's review, not an independent third-party review.
The design rationale,
[ADR 0001](../../adr/0001-opt-in-zero-knowledge-sync.md), was accepted by the owner on
2026-10-16. Not approved for production credentials until every security gate in
issue #8 is met.

The key words MUST, MUST NOT, SHOULD and MAY are normative. Every implementation
(TypeScript reference in `packages/protocol`, Go in `go/akv1`, the Worker in `worker/`)
MUST reproduce the deterministic vectors in `protocol/v1/vectors/` byte for byte.

## 1. Primitives (no custom cryptography)

| Purpose | Algorithm | TypeScript | Go |
|---|---|---|---|
| AEAD | XChaCha20-Poly1305, 24-byte nonce, 16-byte tag | `@noble/ciphers` | `golang.org/x/crypto/chacha20poly1305.NewX` |
| Signatures | Ed25519 (RFC 8032, pure) | `@noble/curves/ed25519` | `crypto/ed25519` |
| Key agreement | X25519 (RFC 7748) | `@noble/curves/ed25519` `x25519` | `crypto/ecdh` X25519 |
| KDF | HKDF-SHA256 (RFC 5869) | `@noble/hashes/hkdf` | `golang.org/x/crypto/hkdf` |
| Hash | SHA-256 | `@noble/hashes/sha2` | `crypto/sha256` |
| Password KDF | Argon2id v1.3 (RFC 9106) | `@noble/hashes/argon2` | `golang.org/x/crypto/argon2.IDKey` |
| Server tokens | ES256 JWT (P-256) | WebCrypto (Worker) | issuer side (ak-web) |

Algorithm identifiers are closed sets. A verifier MUST reject an unknown `v`, `alg`,
event `type` or `suite` value (fail closed). Crypto agility = a new identifier plus a
new protocol version; never silent negotiation down.

Remote access (§3.6–§3.8, §3.10, §3.14, §9.6, §9.7) adds no primitive; a sandbox lease
(§3.14) is the same X25519 + HKDF-SHA256 + XChaCha20-Poly1305 shape aimed at the seal key
and at a one-time lease key, under its own `info`, AAD `ctx` and signing contexts. The seal construction
(§3.6), and the write intent (§3.10) that reuses it under its own HKDF `info` and AAD
context, is the §3.3 shape (X25519, HKDF-SHA256, XChaCha20-Poly1305) aimed at a
recipient key derived from `VK[e]`, and a name tag (§3.7) is HKDF-SHA256 output used
as a keyed pseudorandom function. Its new identifiers (`x25519-xc20p-seal`, the
`browser` session kind, the relay frame types) belong to new message types with their
own closed sets; no existing set gains a member that an existing verifier would meet,
so they do not need a new protocol version.

## 2. Encodings

- **Binary on the wire:** base64url without padding (`b64`). Decoders MUST reject
  padding, non-alphabet characters and non-canonical trailing bits.
- **Canonical JSON (`cjson`)** — restricted RFC 8785:
  - Values: objects, arrays, strings, booleans, `null`, and integers in
    `[0, 2^53-1]`. Floats, negative numbers and exponents MUST be rejected.
  - Object keys are ASCII `[a-z0-9_]+`, sorted by byte order, no duplicates.
  - No insignificant whitespace.
  - Strings: escape `"` as `\"`, `\` as `\\`, `\b \f \n \r \t` as such, other
    U+0000–U+001F as `\u00xx` (lowercase hex). Every other code point is emitted
    as raw UTF-8 (no `\u` escaping of `<`, `>`, `&`, U+2028, U+2029). Lone
    surrogates MUST be rejected.
- **Signing input:** `utf8(context) || 0x0A || cjson(object_without_sig)`.
- **Key ID (`kid`):** `b64(SHA-256(utf8("akv1/kid") || 0x0A || pubkey)[0:16])`.
  A device ID is the `kid` of its Ed25519 signing public key.
- Opaque IDs (`vault_id`, `item_id`, `conflict_id`, `event ids`) are `b64` of 16
  random bytes. They MUST NOT be derived from names or values.

## 3. Key hierarchy

```
Device (per install): Ed25519 signing key  (sign_pub)   -> device_id = kid(sign_pub)
                      X25519 exchange key  (kx_pub)
Vault key VK[e] (32 random bytes) per vault per key_epoch e
  ItemKey = HKDF(ikm=VK[e], salt=b64decode(vault_id),
                 info=utf8("akv1/item-key\n") || cjson({item_id, key_epoch}), L=32)
  VK[e] is wrapped to: every current member device (X25519 wrap),
                       the owner's password KEK and recovery KEK (symmetric wrap)
```

Personal and shared vaults use the same vault-wide key. **A vault key grants
decryption of every item in that vault.** v1 therefore makes no per-secret access
claim; least privilege is achieved with separate vaults (e.g. a dedicated CI vault).

### 3.1 AEAD envelope

```json
{"v":1,"alg":"xc20p","kid":"<key id or epoch tag>","n":"<b64 24B>","ct":"<b64 ct||tag>"}
```

AAD = `cjson(aad_object)`; the AAD object is defined by each use below and is never
transmitted — the receiver rebuilds it from authenticated context. Limits: plaintext
≤ 65 536 bytes. Nonces are random (24 bytes); a sender MUST NOT reuse a nonce under
the same key; vectors inject fixed nonces.

### 3.2 Item payload

Plaintext = `cjson({"name":…,"value":…,"meta":{…},"sensitivity":"normal"|"high"})`.
Names, values, descriptions, tags and profile data are all inside the ciphertext.
Item AAD:

```json
{"ctx":"akv1/item","vault_id":…,"item_id":…,"base_revision":n,"key_epoch":e,"author":device_id,"tombstone":bool}
```

### 3.3 Device key wrap (`x25519-xc20p`)

```
esk, epk  = fresh X25519 keypair
shared    = X25519(esk, recipient.kx_pub)       ; reject all-zero output
wrap_key  = HKDF(ikm=shared, salt=epk||recipient.kx_pub, info="akv1/wrap/x25519", L=32)
ct        = XC20P(wrap_key, n, VK[e], aad={"ctx":"akv1/wrap","vault_id","key_epoch","recipient":device_id})
wire      = {"v":1,"alg":"x25519-xc20p","rcpt":device_id,"key_epoch":e,"epk":b64,"n":b64,"ct":b64}
```

**Signed wrap sets.** Every device wrap belongs to the set of exactly one
owner-signed membership event whose body commits to it with `wraps_digest`: the
event that added the recipient (`genesis`, `device_add`, `member_add`) or a
`rekey`. The set is uploaded in the same request as the event and stored as
uploaded; there is no other way to deliver a wrap. A device MUST NOT unwrap a
vault key from a wrap that has not passed `verifyDeviceWraps` or
`verifyRekeyWraps` against the event from its verified chain (§11). The server
cannot substitute a recipient's key, add a wrap or drop one without changing the
digest the owner signed.

### 3.4 Password and recovery wraps

```
KEK_pw = Argon2id(password_utf8_nfc, salt16, t, m_KiB, p, L=32)
wire   = {"v":1,"alg":"argon2id-xc20p","key_epoch":e,"s":b64,"t":t,"m":m,"p":p,"n":b64,"ct":b64}
aad    = {"ctx":"akv1/pw-wrap","vault_id","key_epoch","t","m","p"}
```

A client MUST run the portable-password check (§11, "Passwords") on a password the
user chooses. Sealing does not run it, so a re-wrap with the password that just
opened a wrap always succeeds. Defaults `t=3, m=65536, p=1`. Verifiers MUST reject `t<2`, `m<19456`, `p<1`,
`m>1048576`. Clients re-wrap with current defaults after a successful unlock under
weaker parameters (parameter upgrade). Test vectors use `t=2,m=19456,p=1`.

Recovery key: 32 random bytes shown as Crockford base32 in groups of 4.
`KEK_rk = HKDF(ikm=rk, salt=utf8("akv1"), info="akv1/recovery-kek", L=32)`,
wire `alg:"rk-xc20p"`, aad `{"ctx":"akv1/rk-wrap","vault_id","key_epoch"}`.

The **recovery bundle** (stored by the server, opaque) is an AEAD envelope under a
random bundle key BK, which is wrapped under KEK_pw and under KEK_rk; the plaintext is
`cjson({"v":1,"vault_id","bundle_seq","vk":{epoch:b64},"owner_sign_pub","recovery_sign_sk":b64,"checkpoint":<signed checkpoint>})`.
Exact wire format, AADs and checks: §11 "Recovery bundle". It gives a fresh device the owner trust anchor and the newest checkpoint the owner
witnessed, so recovery is not a TOFU on the server's word.

### 3.5 Owner recovery signing key and SAS enrollment

At genesis the owner generates an Ed25519 **recovery signing key**; its public key is
`genesis.body.recovery_sign_pub` and its private key is stored only inside the recovery
bundle (`cjson` field `recovery_sign_sk`). If every owner device is lost, a fresh device
unlocks the bundle with the password or recovery key and authors `device_add` for itself
with the recovery key, so ownership is restored without trusting the server. Before
signing, the device MUST verify the membership chain from the pinned owner anchor and
check that the bundle's recovery key is the chain's current `recovery_sign_pub`
(`openRecoveryBundle` option `recoverySignPub`, `forbidden` on mismatch), and that the
bundle holds `VK` of the chain's current `key_epoch`. A bundle without it cannot enroll
a device (§4: every device-adding event delivers the current epoch), so the device MUST
refuse before posting anything; finishing the stopped rekey-and-reseal on a device that
still syncs is the only way to make that bundle usable again. The recovery
key authors `device_add` only: it cannot read the change log, so it cannot sign an
honest removal fence (§5). The enrolled device removes the lost devices itself and
rekeys.

**Recovery-key rotation.** An owner device replaces the recovery signing key with a
`recovery_rotate` event (§4) whose body names the new public key. The request carries
the resealed bundle (`bundle_seq` incremented, `recovery_sign_sk` = the new key) and
the server stores the event and the bundle in one transaction: a `recovery_rotate`
without a bundle, or with a `bundle_seq` not above the stored one, is refused and the
chain does not advance. From that event on, a `device_add` signed by any earlier
recovery key is `forbidden`; a recovery key is never reused and never collides with a
device key (`bad_request`). The server cannot open the bundle, so it cannot check that
the bundle holds the key the event names; the recovering device does (above).

**A new recovery key retires the old one.** The recovery signing key lives inside every
bundle ever sealed with it, and the server accepts a `device_add` signed by the chain's
current key whichever bundle or recovery key the signer opened. A client that hands out
a new recovery key therefore MUST rotate the recovery signing key in the same request (a
`recovery_rotate` event with the resealed bundle), on every path: recovery-key rotation,
member or device removal, device-key rotation and a reseal that only replaces the kit. A
reseal under the recovery key already in use keeps the signing key and needs no event.
The server cannot check this: it sees neither the kit nor the bundle. Until the chain
rotates, an old kit and a copy of the bundle it opened can still author `device_add`; a
bundle without the current epoch cannot give that device the vault keys, but the chain
accepts it as an owner device. As an owner device it can then post a voluntary `rekey`
under a key it chose, which makes it read everything written after that, and remove
honest devices. The same holds for a new password: an old bundle copy still opens with
the old password, so a client that replaces the password rotates the signing key too.
A reseal with the password already in use (after a rekey, a removal or a recovery-key
rotation) does not run the portable-password check of §11, so a password chosen before
that check keeps resealing. A client runs the check only when the user chooses a new
password: at genesis and on a password change.

**Reads by a device outside membership (recovery identity).** The server returns the
opaque bundle (`GET /v1/vaults/{vid}/recovery`) to a current owner device, and the
bundle or the signed membership log (`GET /v1/vaults/{vid}/membership`, read-only) to a
fresh device when all of these hold: the token `sub` is the vault's `owner_account`; the token `did` is
neither a current nor a removed device; the request carries
`AKV-Device-Key: <b64 Ed25519 sign_pub>` with `kid(sign_pub) == did`; and the proof
(`AKV-Auth-Proof`, §9 item 2) verifies against that key; and the token's session kind (§9.1) is `email_otp`. A device outside
membership whose session kind is `api_key_device` or `machine` is refused (`403`) on this
path (the bundle and membership reads) and on recovery enrollment, so a leaked API key or a CI
runner cannot collect recovery bundles by itself. Once an owner device approves such a
device with a signed `device_add`, it is a current member and its role decides: an owner-role
device may read and replace the bundle and rotate the recovery key, but only in an
`email_otp` session; an `api_key_device` or `machine` session may only store the
first bundle of a vault that has none (genesis seal, §9 item 4). Every other route
answers such a device `forbidden`;
without the `AKV-Device-Key` header, a membership read by a non-member is `forbidden`
as before. The membership log is metadata already visible to the server (§4,
[data classification](../../security/data-classification.md)); reading it lets the
fresh device verify the chain before it trusts the bundle. Exposure: anyone holding an owner-account token can obtain
the bundle ciphertext and attempt offline guessing, which the Argon2id parameters
(§3.4) and the 256-bit recovery key bound. The server refuses a removed device ID on
this path, but a thief who still holds a live owner-account session can mint a token
for a new device ID and fetch the ciphertext; after a loss the owner MUST revoke their
ak-web sessions, and the password or recovery key remains the barrier.
Because the device ID on this path is the caller's choice, every request on it whose
proof verifies also spends a per-account budget in the vault,
`recovery_identity_requests_per_window` per `rate_window_seconds` (§10), on top of the
per-device budgets; once it is spent the path answers `429 rate_limited` with
`Retry-After`, before the key and proof checks, for every not-yet-enrolled device ID of
the account until the window ends. A refused proof does not spend it, so a token without
its key cannot exhaust it; current devices do not spend it. The budget slows repeated
reads and membership scraping; it cannot stop a single fetch of the bundle, and requests
whose proof fails still cost their verification work.

SAS transcript = `cjson({"ctx":"akv1/sas","vault_id","initiator":device_id,"joiner":device,
"nonce_i":b64 16B,"nonce_j":b64 16B})`; both devices display
`uint32be(sha256(transcript)[0:4]) mod 10^6` as six digits; `device_add.body.sas` is
`b64(sha256(transcript))`. A mismatch aborts enrollment. The joiner and the
initiator exchange the transcript inputs as enrollment codes (§3.8).

**Limit of this SAS.** Both nonces travel in the clear and nothing commits to either
before the other is known, so a party that can alter the codes learns one nonce and
searches for the other (about 10^6 hashes) until the six digits match the honest
side's display. This SAS therefore does not authenticate an enrollment against an
attacker on the code channel. §3.9 adds the commitment that closes the search and
supersedes this transcript for new enrollments.

### 3.6 Seal key and sealed operations

A **sealed operation** lets the Worker queue a write that a remote MCP client asked
for while no device is online (§9.6), without the Worker holding any vault key. The
Worker encrypts the operation to a per-epoch public key whose private key every
holder of `VK[e]` can derive; an opted-in device later opens it and writes a normal
signed record.

```
SealSK[e]   = HKDF(ikm=VK[e], salt=b64decode(vault_id),
                   info=utf8("akv1/seal-key\n") || cjson({"key_epoch":e}), L=32)
seal_pub[e] = X25519(SealSK[e], 9)        ; the RFC 7748 base point
```

`SealSK[e]` is used unmodified as an X25519 private key; X25519 applies the RFC 7748
scalar clamping itself, so implementations never store a pre-clamped copy.

**Seal-key document.** Owner-signed, stored by the server, never a membership event
(older clients keep verifying the chain unchanged). Signing context `akv1/seal-key`;
exactly these keys:

```json
{"v":1,"vault_id":…,"key_epoch":e,"membership_seq":n,"seal_pub":"<b64 32B>","author":device_id,"ts":unix_ms,"sig":"<b64 ed25519>"}
```

`verifySealKeyDoc(doc, chain, {vault_id, vk?, trusted_anchor?, witnessed_checkpoint?})`
checks, in order, the first failure being the result. `chain` is the verifier's
membership chain, verified in full (with the verifier's own pinned anchor and highest
witnessed checkpoint when it has them, as in §4: a device passes both); its head
MUST be at or after `membership_seq`, and its prefix up to `membership_seq`, verified
under the same anchor, gives the key epoch and the devices current when the
document was signed.

1. shape: exact keys, `v` = 1 (`unsupported_version` otherwise), IDs, `seal_pub` of
   32 bytes, integers (`bad_request`);
2. `vault_id` is the expected vault (`bad_request`);
3. `membership_seq` is at most the verified head seq, and `key_epoch` equals the
   chain's key epoch at `membership_seq` (`bad_request`);
4. `author` is a human `owner` device current at `membership_seq`; the recovery
   signing key never authors a seal-key document (`forbidden`);
5. the signature verifies under the author's `sign_pub` (`invalid_signature`);
6. when the verifier holds `VK[key_epoch]` (`vk`), `seal_pub` equals
   `seal_pub[key_epoch]` recomputed from it (`forbidden`). A device that holds the
   key MUST pass it. A device that finds a mismatch raises a vault alarm, drains
   nothing sealed to that epoch, and, if it is an owner device, publishes a correct
   document.

Owner devices SHOULD publish a document after genesis and after every `rekey`, and
on their first sync when the vault has none for the current key epoch.

**Sealed operation (wire).** Exactly these keys:

```json
{"v":1,"alg":"x25519-xc20p-seal","sealed_id":"<b64 16B>","vault_id":…,"key_epoch":e,
 "epk":"<b64 32B>","n":"<b64 24B>","ct":"<b64 ct||tag>",
 "origin":{"kind":"mcp","account":"<token sub>","client_id":"<string>","grant_id":"<string>"},"ts":unix_ms}
```

```
esk, epk = fresh X25519 keypair
shared   = X25519(esk, seal_pub[e])                      ; reject all-zero output
seal_key = HKDF(ikm=shared, salt=epk || seal_pub[e], info=utf8("akv1/seal"), L=32)
aad      = {"ctx":"akv1/sealed-op","vault_id","sealed_id","key_epoch","origin","ts"}
pt       = cjson({"op":"set","name":…,"value":…,"sensitivity"?:"normal"|"high"})
         | cjson({"op":"delete","name":…})
ct       = XC20P(seal_key, n, pt, aad)
```

- `sealed_id` is 16 random bytes (§2). `origin` has exactly the keys `kind`,
  `account`, `client_id` and `grant_id`; `kind` is the closed set {`mcp`}; `account` is
  the MCP token's `sub`, in the account form device records use (§4); `client_id` is
  1–256 and `grant_id` 1–64 bytes of printable ASCII (0x20–0x7E). The device cannot
  verify `origin` beyond its binding into the AAD: it records who the Worker says
  asked, nothing more.
- `pt` is canonical; `op` is the closed set {`set`, `delete`}; `name` is 1–4096 and
  `value` 0–65 536 UTF-16 code units, the item payload limits the reference
  implementations enforce; a `set` carries `value` and MAY carry `sensitivity`, a
  `delete` carries neither. `pt` ≤ 65 536 bytes (§3.1), which bounds a `value` more
  tightly than its own limit.
- `openSealedOp(SealSK[e], wire, {vaultId})`, in order: parse the wire (`v`/`alg`
  unknown → `unsupported_version`; keys, lengths, `origin` → `bad_request`);
  `vault_id` ≠ expected → `bad_request`; an all-zero shared secret → `bad_request`;
  AEAD failure → `decrypt_failed`; `pt` not canonical, unknown `op`, missing `value` on
  `set`, `value` or `sensitivity` on `delete`, unknown keys → `bad_request`.
  `sealOp` applies the same checks before encrypting.

**Who seals.** Only the Worker's MCP handler creates sealed operations; there is no
public route that accepts one. It seals only when the MCP token carries
`vault-mcp:write` and its `sub` is an `owner` or `editor` member of the vault, only to
the stored seal-key document whose `key_epoch` is the vault's current key epoch, and
never while the vault has `rekey_required` set (a removed device may still derive
that epoch's seal key). Otherwise it does not seal and the tool answers
`no_device_online` (§10). The queue holds at most `sealed_queue_max` operations per
vault, counting acknowledged ones whose ID it still keeps to refuse a replay
(`sealed_queue_full` beyond), and drops an operation `sealed_ttl_s` after its `ts`.

**Draining.** A device drains the queue (`GET …/sealed`, `POST …/sealed/{id}/ack`,
§9.6) only when its operator opted in to sealed writes, and only if it is a human
`owner` or `editor` device of a non-`browser` session. The server serves a device only
operations whose `origin.account` is its token `sub`, so an account's sealed writes
are applied only by that account's own devices. For each operation, in order:

1. open it with `SealSK[key_epoch]` (any failure: refuse), and refuse an
   `origin.account` other than its own account;
2. refuse a `sealed_id` it already applied or refused (it MUST NOT apply one twice;
   it keeps every such ID until at least `sealed_ttl_s` after the later of its `ts`
   and the time it handled it, so an ID is never forgotten while its `ts` still
   passes the age check), and refuse a `ts` more than `sealed_ttl_s` in the past or
   more than 300 s in the future by its own clock. `checkSealedDrain(opened,
   {account, now, sealedTtlS, seen})` runs steps 1 and 2 on the result of
   `openSealedOp`, never on a raw wire, so it reads only authenticated header fields:
   another account → `forbidden`, an applied or refused `sealed_id` → `conflict`, a
   `ts` out of bounds → `bad_request`. Before step 1 it refuses with `bad_request`
   a malformed context (an `account` outside 1..256 UTF-16 code units, no `seen`
   set) and any value `openSealedOp` did not return;
3. resolve `name` against all its own decrypted live items: those whose payload
   `name` equals `name` after NFC normalization of both. More than one match, any
   match that is a policy item (§8.1), or a `delete` with no match → refuse. A `set`
   with no match creates a new item (fresh `item_id`). Resolution uses the device's
   full synced state, never a name-tag lookup (§3.7);
4. write a normal signed record (§5): author = itself, `base_revision` = the
   revision it holds, current `key_epoch`. The payload is what a local set or delete
   by this device would write, including the meta keys its own item mapping requires
   for a new item and the timestamps it updates on a changed value; beyond that, a
   `set` keeps every other payload field of the head (`meta.profile` unchanged, so
   profile provenance is untouched, §5.1). Its sensitivity is the higher of the
   head's (`normal` for a new item) and the requested one, so a sealed write never
   lowers sensitivity. A `delete` writes a tombstone. A `409` is an ordinary conflict
   branch (§5), never retried as an overwrite;
5. append an encrypted audit entry (§7) with `type` `sealed_applied` or
   `sealed_refused` (event envelope, §7.1), the `sealed_id`, `origin.client_id` and, when applied, the
   `item_id`; never the name or value;
6. acknowledge it with the outcome.

**Revoked grants.** A queued sealed operation lives only while the MCP grant that queued
it does, as for a write request (§3.10). The vault object keeps, beside the wire, the
operation's `grant_id` and the `iat` of the MCP token that queued it. Before serving the
queue (`GET …/sealed`) the Worker asks the revocation registry, in a single batched call, about each
distinct grant-and-`iat` pair among the account's pending operations (`sid` = `grant_id`, and the
account's minimum `iat`, §9.3) and cancels the pending operations of a revoked one: their
ciphertext is cleared, the `sealed_id` is kept until expiry as for an acknowledged one (a
replay is still refused), and the operation is not served or acknowledgeable
(`not_found`). The registry failing to answer fails the request closed (`503`), and a
batch answer that is missing or not exactly `false` for a pair counts that pair as revoked. Limits:
revocation does not recall an operation already served to a device, which applies it as
any other (audited `sealed_applied`); and the check and the listing are separate steps, so
an operation queued by a request that passed its own revocation check just before the grant
was revoked can be served by a drain in progress at that moment. Rows stored without the
grant (queued before the vault object kept it, or by an earlier Worker revision) are
backfilled from their wire, with the token `iat` set below the oldest a token accepted at
queue time could carry (its lifetime, clock skew and a processing margin), erring toward
over-cancelling them under a minimum-`iat` revocation.

Vectors (`seal-key.json`, `sealed-op.json`): `seal_pub` derived for two epochs;
document sign and verify; a `seal_pub` that does not match `VK` → `forbidden`; a
non-owner author → `forbidden`; `set` and `delete` round trips; wrong epoch key and
tampered `origin` (including `account`), `ts` or `sealed_id` (AAD) → `decrypt_failed`;
`delete` with a value → `bad_request`; oversize `pt` → `bad_request`; all-zero shared
secret → `bad_request`; unknown `alg` → `unsupported_version`; a document verified
under a pinned trust anchor and witnessed checkpoint, and refused under another
anchor (`forbidden`) or a forked or longer checkpoint (`rollback`); drain admission:
a replayed `sealed_id`, also after its TTL → `conflict`, another account →
`forbidden`, an expired or too-far-future `ts` → `bad_request`.

### 3.7 Name tags (keyed blind index)

A **name tag** lets a device find an item by name without pulling the vault. Only
devices compute tags; the Worker never holds or derives the index key.

```
NameIndexKey[e] = HKDF(ikm=VK[e], salt=b64decode(vault_id),
                       info=utf8("akv1/name-index\n") || cjson({"key_epoch":e}), L=32)
name_tag        = b64(HKDF(ikm=NameIndexKey[e], salt="", info=utf8("akv1/name-tag\n") || utf8(NFC(name)), L=16))
```

`salt=""` is the RFC 5869 default (HashLen zero bytes). `e` is the record's
`key_epoch`.

- **Upload.** `PUT /v1/vaults/{vid}/items/{iid}` accepts either the bare record (§5,
  unchanged) or the wrapper `{"record":<record>,"name_tag":{"key_epoch":e,"tag":"<b64 16B>"}}`
  (keys exactly `record` and optional `name_tag`; `name_tag` keys exactly `key_epoch`
  and `tag`). The tag is beside the record, not inside it: it is not signed, not
  encrypted and not trusted. The server refuses a `name_tag.key_epoch` other than
  `record.key_epoch` and a `name_tag` on a tombstone (`bad_request`). It stores the tag
  only when the record is applied (never for a conflict branch or a replay); an
  applied record without a tag, a tombstone included, clears the item's stored tag.
  The `Idempotency-Key` covers the whole body. Writers SHOULD send a tag with every
  live secret item record and SHOULD NOT send one for policy items. Where the
  deployment has remote access disabled, the wrapper is `bad_request`; writers send
  it only when `GET /v1/meta` publishes `lookup_tags_max`.
- **Lookup.** `GET /v1/vaults/{vid}/lookup` (§9.6) returns the items whose current
  head carries a requested `(key_epoch, tag)`. A reader computes a tag for each epoch
  it holds that the item may still be at. A hit is a hint: the reader MUST fetch,
  verify (§5) and decrypt the record and compare the decrypted name (NFC) before
  acting on it. A miss is never evidence that no item has the name: items written by
  clients that send no tags, or whose tag the server dropped, are not found this way.
  Before creating an item, a reader checks its full synced state.
- **Leakage.** The server learns which items share a name within an epoch, when an
  item is renamed back to an earlier name, and which tags a reader asks for. It does
  not learn names. A rekey changes the tag of every record written after it; items
  not yet rotated forward keep their old-epoch tags.

Vectors (`name-tag.json`): NFC and NFD spellings give the same tag; another epoch and
another vault give different tags; known-answer tags for ASCII and non-ASCII names.

### 3.8 Enrollment codes

The join code a new device prints and the offer code the approving owner device
answers with carry the SAS inputs (§3.5). They hold only public keys, nonces, IDs and
a signed checkpoint, so they are not secret; the six-digit SAS is what authenticates
the exchange. Each is a prefix followed by `b64(cjson(obj))`. The contexts keep their
`agentkit/` prefix because shipped CLIs already produce and accept these codes.

```
join  = "akj1-" || b64(cjson({"v":1,"ctx":"agentkit/akv1-join","account":…,"device":<device record>,"nonce_j":"<b64 16B>","label":…}))
offer = "ako1-" || b64(cjson({"v":1,"ctx":"agentkit/akv1-offer","vault_origin":…,"vault_id":…,"initiator":device_id,
                               "joiner":device_id,"nonce_i":"<b64 16B>","nonce_j":"<b64 16B>",
                               "trust_anchor":"<b64 32B Ed25519 sign_pub>","checkpoint":<signed checkpoint>}))
```

`parseJoinCode` and `parseOfferCode`, in order, every failure `bad_request` except
`v`:

1. remove every Unicode `White_Space` character (a terminal may wrap a pasted code);
2. the result is at most 8192 bytes and starts with its prefix;
3. the rest decodes as `b64` to a canonical `cjson` object with exactly the keys
   above; `v` other than 1 → `unsupported_version`;
4. `ctx` is the code's own context (a join code is never accepted as an offer);
5. join: `device` parses as a device record (§4) whose `account` equals `account`,
   with `role` `owner` and `kind` `human` (v1 codes enroll another device of an owner
   account, which is what shipped CLIs produce; a browser device is therefore enrolled
   only for an account that owns the vault); `nonce_j` is 16 bytes; `label` is
   0–64 bytes of printable ASCII (0x20–0x7E). The label is chosen by the joiner and is
   display text only;
6. offer: `vault_origin` is in canonical form, `https://host[:port]` with a lowercase
   scheme and host, no default port, no trailing dot, path, query, fragment or
   userinfo (`http://` only for `localhost`, `127.0.0.0/8` or `::1`); `vault_id`,
   `initiator` and `joiner` are IDs; both nonces are 16 bytes; `trust_anchor` is a
   32-byte key; `checkpoint` parses (§6) and names `vault_id`.

Encoders apply the same checks before encoding. Parsing checks no signature. The
joiner MUST then verify the membership chain from `trust_anchor` (the genesis
author's `sign_pub`, §4), the checkpoint signature and its non-rollback against that
chain (§6), and that the `device_add` adding it carries `sas` = `b64(sha256(transcript))`
for its own device record before it trusts any wrap.

**Authenticity of the code channel.** The `akj1-`/`ako1-` codes do not commit to the
nonces before they are revealed: the join code carries `nonce_j` and the offer code
carries `nonce_i`, and neither is bound to the other. The six-digit SAS (about 20 bits) therefore authenticates
the exchange only while the two codes travel between the two devices without an active
attacker on that path. An attacker who carries both codes can read `nonce_j`, put its own
device towards the owner, learn the owner's digits, then choose the nonce it hands the
joiner and grind about 10^6 SHA-256 values until both sides show the same six digits. These
codes therefore require an authentic code channel: the user copies the codes between two
terminals or screens they control. A service that relays the codes for the user (the
Worker, ak-web or another service) is outside what these codes protect, and an
implementation MUST NOT offer such a flow on `akj1-`/`ako1-` codes. A relayed flow MUST use
the committed codes of §3.9 on both sides, in which the joiner commits to `nonce_j` before
it sees `nonce_i` and reveals it only afterwards, and MUST NOT fall back to these codes.

Vectors (`enroll-codes.json`): byte-exact round trips of a join and an offer code in
the format shipped CLIs produce; a code split by whitespace parses; oversize, wrong
prefix, wrong `ctx`, an extra or missing key, non-canonical JSON, a non-owner or
machine device, a non-ASCII label and a non-canonical origin → `bad_request`; `v` 2 →
`unsupported_version`.

These `akj1-`/`ako1-` codes carry the uncommitted SAS and its limit (§3.5). They stay
accepted because shipped CLIs and the dashboard produce them; a new implementation
MUST also implement the committed codes of §3.9 and SHOULD offer them first.

### 3.9 Committed enrollment codes

Committed enrollment replaces the uncommitted exchange of §3.8 with three codes and a
commitment, so the six-digit SAS cannot be ground. The joiner chooses `nonce_j`
(16 random bytes) and commits to it before it sees `nonce_i`; it reveals `nonce_j`
only after it holds the offer. Same envelope as §3.8: a prefix followed by
`b64(cjson(obj))`, `v` 1, no signature checked while parsing, and the same
`White_Space`, size, key-set and context rules. Contexts use the `akv1/` prefix.

```
commit = b64(sha256(cjson({"ctx":"akv1/enroll-nonce-j","nonce_j":"<b64 16B>"})))
join   = "akj2-" || b64(cjson({"v":1,"ctx":"akv1/enroll-join","account":…,"device":<device record>,"nonce_j_commit":commit,"label":…}))
offer  = "ako2-" || b64(cjson({"v":1,"ctx":"akv1/enroll-offer","vault_origin":…,"vault_id":…,"initiator":device_id,
                                "joiner":device_id,"nonce_i":"<b64 16B>","nonce_j_commit":commit,
                                "trust_anchor":"<b64 32B Ed25519 sign_pub>","checkpoint":<signed checkpoint>}))
reveal = "akr2-" || b64(cjson({"v":1,"ctx":"akv1/enroll-reveal","vault_id":…,"joiner":device_id,"nonce_j":"<b64 16B>"}))
```

`join` and `offer` follow the §3.8 field rules with `nonce_j_commit` a 32-byte value in
place of `nonce_j`; `reveal` has `vault_id` and `joiner` as IDs and a 16-byte `nonce_j`.
Order:

1. The joiner prints `join` and keeps `nonce_j`. The joiner MUST create each join only
   on an explicit human action; it MUST NOT retry a join automatically.
2. The owner device parses it, draws `nonce_i` (16 fresh random bytes, drawn after the
   join is received), and answers with `offer`, echoing `nonce_j_commit`. It does not
   yet have `nonce_j` and shows no SAS. The owner device MUST issue each offer only on an
   explicit human action for that join; it MUST NOT answer joins automatically, including
   joins relayed by a service. The pending enrollment is bound to (`joiner`,
   `nonce_j_commit`, `nonce_i`). An owner device holds **at most one pending enrollment
   in total**, not one per joiner: answering a further join, for any joiner, discards the
   pending one and draws a new `nonce_i`, so a `nonce_i` is never paired with a second
   commitment. A pending enrollment MUST expire 600 seconds (10 minutes) after its offer
   is issued; a reveal that arrives later is refused (`forbidden`) because nothing is
   pending. A pending enrollment that was discarded, expired, or lost because the owner
   device restarted, without having received a reveal, is **abandoned**; it counts as a
   failed attempt (see below), and the owner device SHOULD tell the human plainly that it
   was abandoned. Because a join is public, anyone who replays a joiner's join can, once
   the owner answers it, cancel that joiner's pending enrollment, and the abandoned offers
   count toward the owner's stop limit and can trip it. Both affect availability only,
   since the replayer cannot reveal the committed `nonce_j`.
3. The joiner accepts the offer only if `joiner` is its own device ID and
   `nonce_j_commit` is its own commitment, then prints `reveal` and shows its SAS.
   **A joiner accepts at most one offer per join.** Once it has printed a reveal it
   discards `nonce_j` and refuses every further offer for that commitment; a retry
   starts with a new join and a fresh `nonce_j`. Otherwise a second offer could be
   ground against the revealed `nonce_j`. Each reveal the joiner prints is one of its
   attempts (see below).
4. The owner device accepts `reveal` only if `vault_id` and `joiner` are those of the
   pending enrollment (otherwise `forbidden`) and `verifyNonceJReveal` passes
   (`nonce_j` hashes to the stored commitment; otherwise `forbidden`, and no SAS is
   computed). It then shows its SAS. The owner device discards the pending enrollment
   on the first failed reveal.

```
transcript = cjson({"ctx":"akv1/sas2","vault_id","vault_origin","trust_anchor",
                    "initiator":device_id,"joiner":device,"nonce_i","nonce_j"})
code       = uint32be(sha256(transcript)[0:4]) mod 10^6, shown as 6 digits
device_add.body.sas = b64(sha256(transcript))
```

The owner device MUST NOT sign `device_add` until the human confirms that both
displays show the same digits over a channel other than the one that carried the codes.
The joiner's final check of §3.8 uses this transcript: the `device_add` that adds it
carries `sas` = `b64(sha256(transcript))` for its own device record, with the
`vault_origin` and `trust_anchor` of the offer it accepted. The origin and anchor are in
the transcript, so a substituted anchor or origin changes the digits.

Why the search fails. A forger that replaces the join fixes its own key and a
commitment before the owner device reveals `nonce_i`, so the owner's digits are not
known to the forger when it fixes `nonce_j`. A forger that replaces the offer must pick
`nonce_i` without knowing the honest `nonce_j`, which only the commitment hides. Given the
single-use and fresh-nonce rules of steps 2 and 3, each attempt therefore matches with
probability 10^-6 and costs a fresh offer from the owner device or a fresh join and
reveal from the joiner.

**Attempts are counted on both devices.** A forger on the code channel can grind
against either side without the other noticing. Against the owner: it sends its own
join, computes the owner's digits once it holds the offer, never reveals when they do
not match, and sends another join. Against the joiner: it obtains one offer from the
owner with its own join and so learns the owner's digits, withholds its reveal, then
answers each new join from the real joiner with a forged offer and compares the
joiner's digits with the owner's until they match. Therefore:

- On the owner device an **attempt** is an offer it issues. It MUST count every issued
  offer that does not end in a confirmed match toward its stop limit: a failed reveal, a
  mismatch the human reports, a reveal after which the SAS was shown but the human
  neither confirmed nor rejected it, and an abandoned pending enrollment (superseded by
  a later join, expired, or lost to a restart, without a reveal).
- On the joiner an **attempt** is a reveal it prints. It MUST count every reveal that
  is not followed by a `device_add` for its own device record that passes the final
  check of §3.8, including a reveal whose SAS the human neither confirmed nor rejected.
- Each device SHOULD stop after three counted attempts, show a visible notice, and
  refuse to issue offers (owner) or create joins (joiner) until the human deliberately
  resumes. The count MUST persist across restarts of the client until that deliberate
  resume, and a pending enrollment lost to a restart counts as abandoned.
- The limit is per device. Owner devices share no authenticated attempt state in v1,
  so each owner device of an account counts separately, and an account with k owner
  devices tolerates up to 3k counted owner-side attempts before every owner device
  stops; the joiner's own limit still applies to each joining device.

A SAS shorter than the key material still cannot stop an attacker who is given
unlimited attempts; this construction bounds each attempt, not the number the humans
tolerate.

Compatibility. §3.8 codes remain accepted (§3.8), so the construction protects a
joiner only when both sides use committed codes. An `akj2-` joiner accepts only
`ako2-`, and swapping its join for an `akj1-` join does not weaken it: the joiner still
reveals last, and the owner's digits are fixed by a `nonce_j` that was already public
before `nonce_i` was drawn. The weak case is a joiner that prints or accepts `akj1-`/
`ako1-` (shipped CLIs and the dashboard), because its nonce is public before the offer
arrives and the digits can be ground (§3.5). An owner device that accepts `akj1-`
therefore enrolls those joiners without that protection, and only over the authentic
code channel that §3.8 requires; it MAY refuse `akj1-` (a policy switch, not a wire
rule) and SHOULD display which form was used.

Vectors (`enroll-commit.json`): byte-exact round trips of all three codes; the
commitment, matching and mismatching reveals (`forbidden`); the SAS transcript, code and
digest as known answers, with each field (origin, anchor, initiator, joiner, both
nonces) changing the digest; a ground nonce that reproduces the six digits but is refused
against the forger's commitment (`forbidden`); and wrong prefix, legacy context, extra or
missing key, a plain `nonce_j` in the join, a short commitment or nonce, a reader-role or
machine device, a non-canonical origin, another vault's checkpoint → `bad_request`;
`v` 2 → `unsupported_version`.

### 3.10 Write intents (human write requests)

A **write request** lets an MCP client ask for a secret it must never see: the client
names the secret, the person types the value into the dashboard, and an enrolled
browser device (§9 item 1) writes a normal signed record. The value never reaches the
MCP client or the Worker in plaintext. The secret name and purpose transit Worker
memory once, when the client asks (ADR 0002 D7), and are stored only inside a **write
intent** sealed to the epoch's seal key (§3.6).

**Write intent (wire).** Exactly these keys:

```json
{"v":1,"alg":"x25519-xc20p-seal","request_id":"<b64 16B>","vault_id":…,"key_epoch":e,
 "epk":"<b64 32B>","n":"<b64 24B>","ct":"<b64 ct||tag>",
 "origin":{"kind":"mcp","account":…,"client_id":…,"grant_id":…},
 "operation":"create"|"replace","ts":unix_ms,"expires_at":unix_ms}
```

```
esk, epk = fresh X25519 keypair
shared   = X25519(esk, seal_pub[e])                      ; reject all-zero output
key      = HKDF(ikm=shared, salt=epk || seal_pub[e], info=utf8("akv1/write-intent"), L=32)
aad      = {"ctx":"akv1/write-intent","vault_id","request_id","key_epoch","origin","operation","ts","expires_at"}
pt       = cjson({"name":…,"purpose"?:…,"sensitivity"?:"normal"|"high"})
ct       = XC20P(key, n, pt, aad)
```

- The `alg` identifier is the sealed-operation one, but the HKDF `info` and the AAD
  `ctx` differ, so a write intent never opens as a sealed operation (§3.6) or the
  reverse. `request_id` is 16 random bytes (§2); `origin` is as in §3.6;
  `operation` is the closed set {`create`, `replace`}; `expires_at` > `ts`.
- `pt` is canonical and carries no value: `name` 1–4096 UTF-16 code units (§3.6),
  `purpose` 1–200, `sensitivity` from the item set; any other key → `bad_request`.
  `pt` ≤ 16 384 bytes.
- `openWriteIntent(SealSK[e], wire, {vaultId})`, in order: parse the wire (`v`/`alg`
  unknown → `unsupported_version`; keys, lengths, `origin`, `operation`, `expires_at`
  not after `ts` → `bad_request`); `vault_id` ≠ expected → `bad_request`; an all-zero
  shared secret → `bad_request`; AEAD failure → `decrypt_failed`; `pt` not canonical,
  no `name`, unknown keys, or a field outside its limits → `bad_request`.
  `sealWriteIntent` applies the same checks before encrypting.

**Who requests.** Only the Worker's MCP handler creates write requests, through
`secrets_prepare_write` (§9.8); there is no route that accepts one. As for sealing
(§3.6), it needs `vault-mcp:write`, an `owner` account (an `editor` is refused with `invalid_args`: only an owner can enroll the browser device that completes the request), the stored seal-key
document of the current key epoch, and no pending `rekey_required`. The vault object
stores the request only with a `ts` within 300 s of its own clock, a lifetime between
`write_request_min_ttl_s` and `write_request_ttl_s`, a `request_id` it does not hold, and
room under `write_requests_pending_per_account`, `write_requests_pending_per_client` and
`write_requests_retained_per_account` (§10).
It keeps the intent ciphertext and, in the clear, the requesting account, `client_id`,
`grant_id`, the MCP token's `iat`, the operation, the state and the times.

**States.** A request starts `pending_user` and ends exactly once:

| State | `reason` | When |
|---|---|---|
| `completed` | — | the person's item PUT was applied; carries an opaque `receipt` |
| `conflict` | `revision_conflict` | that PUT lost compare-and-swap; its record is a preserved branch (§5) |
| `cancelled` | `user_cancelled`, `grant_revoked` | the person cancelled, or the requesting grant was revoked |
| `failed` | `already_exists`, `not_found`, `device_error` | the browser device could not complete it |
| `failed` | `device_lost`, `decrypt_failed`, `bad_request`, `denied`, `internal`, `timeout` | input requests only (§3.11): the issuing device could not take the submitted value |
| `expired` | — | `expires_at` passed while it was open |

An input request (§3.11) also has the intermediate state `submitted`: its one sealed
submission was accepted and is being relayed to the device. It leaves `submitted` for
`completed` (the device's item PUT), a closed state above, or back to `pending_user`
only when the device was offline or busy before anything was sent. Input-request rows
hold no intent ciphertext; they add in the clear the flow (`dashboard` or `device`),
the issuing `device_id` and the public `input_pub`.

The reason set is closed and never carries text from the request. The states
`processing` and `queued` are reserved and not emitted: completion is a single step.
Closing a request clears its intent ciphertext. An expired request is never served;
it is marked `expired` and its ciphertext cleared, and rows closed more than
`write_request_retention_s` ago are purged, whenever the vault next handles a write
request.

**Completing.** The person opens `<origin>/app#write=<request_id>&vault=<vault_id>`
(the fragment never reaches the server). Every route in §9.6 that touches a request
needs a `browser` session of the requesting account; the `request_id` alone
authorizes nothing. The browser device:

1. fetches the request and opens its intent with `SealSK[key_epoch]` (any failure:
   refuse), and refuses a `request_id` or `vault_id` other than the link's;
2. shows the person the name, purpose, operation and requesting `client_id`. They are
   chosen by the MCP client, not by the person;
3. resolves `name` against its own decrypted live items as in §3.6 step 3: `create`
   with a match closes the request `failed`/`already_exists`, `replace` with no single
   match `failed`/`not_found`;
4. writes a normal signed record (§5) carrying the typed value as §3.6 step 4 writes
   a sealed `set` with the intent's `sensitivity` (author itself, `base_revision` the
   revision it holds), and PUTs it with `?write_request=<request_id>`, or closes the
   request `cancelled`/`user_cancelled` when the person declines.

The server cannot read the name, so the name binding and the compare-and-swap base
are the browser device's obligations. The server enforces the account, vault,
operation against the target item (`create`: no live item; `replace`: a live item),
expiry, single use and the requesting grant's liveness. Completion and the item PUT
are one transaction: a request is never consumed without its record, nor completed
twice. Before serving or completing an open request the Worker checks the revocation
registry for the requesting grant (`sid` = `grant_id`, and the account's minimum
`iat`), closes a revoked one `cancelled`/`grant_revoked`, and fails closed (`503`)
when the registry cannot answer.

Vectors (`write-intent.json`): `create`, name-only and `replace` round trips at two
epochs; wrong epoch key and tampered `origin` (account, grant), `operation`, `ts`,
`expires_at`, `request_id`, `key_epoch` or `ct` → `decrypt_failed`; another vault, an
all-zero `epk`, `expires_at` not after `ts`, an unknown `operation` or `origin.kind`,
an extra wire or plaintext key (a `value` included), a missing `name`, an empty
`purpose`, an unknown `sensitivity` and a non-canonical `pt` → `bad_request`; unknown
`alg` and `v` 2 → `unsupported_version`; sealing refuses an empty name, a `value` key
and an oversize `purpose`.

### 3.11 Input seals (device-sealed input requests)

An **input request** is the write request of §3.10 for an account with no enrolled
browser device ([ADR 0004](../../adr/0004-device-sealed-input-requests.md)). The
person types the value into the `/input` form, the page seals it to a one-time X25519
**input key** that one online device of the requesting account generated for this
request and holds in memory only, and that device writes a normal signed record. The
Worker relays the ciphertext and never stores it; it never holds the input secret.

**Input seal (wire).** Exactly these keys:

```json
{"v":1,"alg":"x25519-xc20p-input","request_id":"<b64 16B>",
 "epk":"<b64 32B>","n":"<b64 24B>","ct":"<b64 ct||tag>"}
```

```
esk, epk = fresh X25519 keypair
shared   = X25519(esk, input_pub)                         ; reject all-zero output
key      = HKDF(ikm=shared, salt=epk || input_pub, info=utf8("akv1/input-seal"), L=32)
aad      = {"ctx":"akv1/input-seal","request_id","vault_id","account","device_id",
            "name","purpose","operation","expires_at"}
pt       = cjson({"value":…,"sensitivity"?:"normal"|"high"})
ct       = XC20P(key, n, pt, aad)
```

- The **input-seal context** is the AAD without `ctx`: `request_id` and `vault_id`
  (IDs), `account` (1–256 UTF-16 code units, the requesting account), `device_id` (the
  device that issued `input_pub`), `name` (1–4096, §3.6), `purpose` (1–200, or `null`
  when the request has none; the key is always present), `operation` ∈ {`create`,
  `replace`} and `expires_at` (unix ms). The device builds it from what **it** recorded
  when it issued the key, never from the delivered message, so a seal moved to another
  request, vault, account, device, name, purpose, operation or expiry fails
  `decrypt_failed`.
- The `alg`, HKDF `info` and AAD `ctx` are distinct from every other seal, so an input
  seal never opens as a write intent (§3.10) or sealed operation (§3.6), nor the
  reverse. `input_pub` is a fresh X25519 key per request (`generateInputKeyPair`),
  never a device's `kx_pub` or a seal key.
- `pt` is canonical with exactly `value` (well-formed text of 0–65 536 UTF-16 code
  units, §3.6; an empty value is valid) and optional `sensitivity` from the item set;
  `pt` ≤ 65 536 bytes (§3.1), so `ct` is 16–65 552 bytes.
- `openInput(input_sk, wire, context)`, in order: parse the wire (`v`/`alg` unknown →
  `unsupported_version`; keys, `request_id`, `epk` 32 B, `n` 24 B, `ct` length →
  `bad_request`); `request_id` ≠ the context's → `bad_request`; an all-zero shared
  secret → `bad_request`; AEAD failure → `decrypt_failed`; `pt` not canonical, no
  `value`, unknown keys, or a field outside its limits → `bad_request`. `sealInput`
  applies the same context and payload checks before encrypting.

**Flow.** The Worker asks the online device for a key with relay tool `request_input`,
returns the form link whose fragment carries `request_id`, `vault_id`, `input_pub`,
`name` and `purpose` for display, accepts one sealed submission from the requesting
account's `input` session, and relays it to the same device with `input_deliver`.
Lifetime, caps, states and receipts are those of §3.10; the Worker completes the request
in the same transaction as the device's item PUT.

#### Device contract (relay side)

A device that implements this section lists **both** `request_input` and
`input_deliver` in `hello.tools`; a `hello` listing one without the other is refused
(`bad_request`, close 4400). A device that lists neither never receives these calls.
Both tools need `vault-mcp:write` in `caller.scopes` (`denied` otherwise, §9.7). The
ADR's device error names map onto the closed relay error set:

| Device condition | `error.code` |
|---|---|
| `caller.scopes` lack `vault-mcp:write`, the device's own grants refuse, or the device already holds its cap of input keys (suggested 8) | `denied` |
| `args` shape, an unknown seal `v`/`alg`, a `sealed.request_id` other than `args.request_id`, an all-zero shared secret, or a plaintext that is not canonical, has unknown keys or a value over the item limit | `invalid_args` |
| no held key for `request_id` (restarted, completed, or never issued): *unknown request* | `not_found` |
| its clock is at or past `expires_at` | `expired` |
| AEAD failure under the rebuilt AAD | `decrypt_failed` |
| `request_input`: `create` with a live item of that name, `replace` without exactly one; `input_deliver`: the item PUT lost compare-and-swap | `conflict` |

**`request_input`.** `args` =
`{"request_id","name","purpose"?,"operation","sensitivity"?,"expires_at"}` (§9.7). In
order the device refuses: scopes (`denied`); `args` (`invalid_args`); a `request_id`
it already holds (`invalid_args`); `expires_at` at or before its clock (`expired`); its
own grants or key cap (`denied`); `operation` against its own decrypted live items,
resolving `name` as §3.6 step 3 (`conflict`). Otherwise it generates a fresh input key
pair, keeps in memory only `{request_id, vault_id = call.vault_id, account = its
relay token's sub, device_id = itself, name, purpose (null when absent), operation,
sensitivity, expires_at, input_sk}`, never persists or logs `input_sk`, and answers
`result` = `{"request_id","input_pub":<b64 32 B>}`, signed as every relay result
(`akv1/relay-result`). It drops the key at `expires_at`.

**`input_deliver`.** `args` = `{"request_id","sealed":<input seal>}` with
`sealed.request_id` = `args.request_id`. In order the device refuses: scopes
(`denied`); `args`, including the seal's shape and version (`invalid_args`); no held
key for `request_id` (`not_found`); its clock at or past `expires_at` (`expired`);
then `openInput(input_sk, sealed, context)` with the context it recorded (all-zero
shared secret and invalid plaintext `invalid_args`, AEAD failure `decrypt_failed`). An
`input_deliver` that reaches a held key **drops that key** whatever the outcome, and on
success drops it **before** writing: the key is single use on the device too. It then
writes a normal signed record (§5) as §3.6 step 4 writes a sealed `set` (sensitivity
the higher of the head's and the payload's `sensitivity`, else the request's), with
`PUT …/items/{item_id}?input_request=<request_id>`, and answers
`{"status":"stored","receipt":<the receipt that PUT returned, 1–128 printable ASCII>}`,
or `conflict` when the PUT loses compare-and-swap (the record is a preserved branch,
§5). The device never logs, returns, caches or audits the value, and keeps it in
memory no longer than the write.

Vectors (`input-seal.json`): seal round trips reproduced byte for byte from a fixed
input secret, ephemeral secret and nonce (with `sensitivity`, with `purpose` `null`,
and an empty `replace` value); a wrong input key, a seal moved with its `request_id`
to another request, another `vault_id`, `account`, `device_id`, `name`, `purpose`,
`purpose` `null` instead of set, `operation` or `expires_at` in the context, a tampered
`ct` or `epk`, and a key derived with the write-intent `info` or sealed under the
write-intent `ctx` → `decrypt_failed`; a `request_id` other than the context's, an
all-zero `epk`, an extra or missing wire key, short `epk`, `n` or `ct`, an oversize
`ct`, a non-canonical `pt`, an extra `pt` key, no `value`, a non-string `value` and an
unknown `sensitivity` → `bad_request`; unknown `alg` and `v` 2 →
`unsupported_version`; sealing refuses an empty name or `purpose`, an oversize
`purpose`, an unknown `operation`, an extra context or payload key and a plaintext
over 65 536 bytes. `relay-frames.json` carries the two tools' `args` and `result`
cases and the both-or-neither `hello` rule.

#### Input sessions and routes (Worker)

Everything in this subsection answers `404 not_found` unless remote access and
`VAULT_INPUT_REQUESTS_ENABLED` = `true` are both set; while it is off,
`secrets_request_input` (§9.8) uses only the §3.10 dashboard flow.

**`input` session token.** ak-web mints it for the signed-in requesting account; it
carries no device key and needs no proof. `Authorization: Bearer <ES256 JWT>` from the
configured issuer and JWKS (§9 item 1 rules for `alg`, `kid`, skew and JWKS loading),
header `typ` `JWT` or `at+jwt`, and **exactly** the claims `iss` (exact), `aud` =
`<origin>/input` (exact), `sub` (the account), `sid` (the ak-web sign-in grant it was
minted from), `session_kind` = `"input"`, `jti`, `iat`, `nbf`, `exp`, with
`0 < exp − iat ≤ 600`. Any other or missing claim (`did`, `scope`, …) is
`401 unauthorized`. After verification the Worker checks live revocation by `sid`
(a lookup failure is `503`, fail closed). The request must be a device-flow request
whose `account` equals `sub`; any other request ID is `404 not_found`, so the ID alone
reveals and authorizes nothing. No other route accepts this token (its audience is
refused there), and these two routes accept no other token.

**`GET /v1/vaults/{vid}/input-requests/{rid}`** → `200`
`{"request_id","state","operation","client_id","device_id","expires_at"}`; never the
name, purpose, value or ciphertext.

**`POST /v1/vaults/{vid}/input-requests/{rid}`**, body exactly `{"sealed":<input
seal>}` with `sealed.request_id` = `rid` (`400 bad_request`; unknown `v`/`alg`
`400 unsupported_version`). In one vault-object transaction the Worker claims the
request: `pending_user` and not expired → `submitted` (expired → state `expired`,
`410 expired`; any other state → `409 conflict`, so a second submission is refused).
It then relays `input_deliver` to the recorded `device_id` only and never stores,
logs or echoes the seal. Outcomes (each error carries `error.state`):

| Outcome | HTTP | State after |
|---|---|---|
| device answered `stored` and its `?input_request` PUT completed the request | `200 {"status":"stored","receipt"}` | `completed` |
| recorded device not online | `503 device_offline`, `Retry-After: 5` | `pending_user` (released) |
| device busy | `429 rate_limited` | `pending_user` (released) |
| the relay refused the call before sending it (oversize frame, caller) | `400 bad_request` | `pending_user` (released) |
| device timeout | `504 device_timeout` | `failed` |
| a revocation or membership lookup failed during the relay | `503` | `failed` (`internal`), since the frame may have been sent |
| `decrypt_failed` / `invalid_args` | `400 bad_request` | `failed` |
| `conflict` | `409 conflict` | `conflict` |
| `denied` | `403 forbidden` | `failed` |
| `not_found` / `expired` | `410 expired` | `failed` / `expired` |
| anything else, or `stored` without a completed PUT | `500 internal` | `failed` |

**Item PUT `?input_request=<rid>`** (only on `PUT …/items/{id}`, at most once, never
with `?write_request`; `400 bad_request` otherwise) runs the full §9 pipeline and, in
the same transaction as the write, requires a device-flow request in state
`submitted`, not expired, whose `account` is the token's `sub` and `device_id` its
`did`, from a session kind other than `browser` and `machine`, and the operation
against the live item as §3.10; it then marks the request `completed` with a receipt
and answers it as `input_request: {"state":"completed","receipt"}`. Any mismatch
refuses the PUT and writes nothing. Expiry also moves `pending_user` and `submitted`
requests to `expired`; revoking the requesting MCP grant cancels them as §3.10.

#### Input form (browser)

`GET`/`HEAD /input` answers `302` with `Location: /app/` and `Cache-Control: no-store`
(`404 not_found` under the same flags as the routes above, and for any other method).
The browser keeps the link's fragment across the redirect, so the dashboard bundle at
`/app/` reads `#r=<request_id>&v=<vault_id>&k=<input_pub>&n=<name>[&p=<purpose>]`: IDs
and `input_pub` (32 B) base64url, `name` and `purpose` percent-encoded, exactly these
keys, each at most once. Any other fragment that carries one of these keys is an
invalid link and is refused, never shown as the dashboard. The page drops the fragment
from the address bar once read and never sends it to a server.

The person signs in with the dashboard's OAuth client unchanged (`<origin>/app/client.json`,
redirect `<origin>/app/`, resource `<origin>/app`, scope `vault-app:session`); the
link waits in `sessionStorage` under its own key across the redirect; it is deleted when
the callback, a new input link or a dashboard load reads it (or when the tab closes),
and a callback more than 10 minutes after the sign-in started is refused. The page then trades the app access token for an `input`
token at ak-web `POST <issuer>/api/agentkit/vault/input-token` (bearer app token, no
body) and refuses it unless `aud` = `<origin>/input`, `session_kind` = `input`, `sub`
is the signed-in account and there is no `did`. It fetches the request, shows the form
only for `pending_user` before `expires_at`, and seals the value with the
input-seal context built from: `request_id`, `vault_id`, `name` and `purpose` (`null`
when absent) from the fragment; `device_id`, `operation` and `expires_at` from the
`GET`; `account` = the app token's `sub`. The value is cleared from the field before
sealing, never stored, logged or rendered, and posted as `{"sealed": …}`; the Worker's
claim is what makes the request single use (a renewed token may repost the same seal,
and an outcome that releases the request lets the person submit again). After a
terminal outcome, and when the page is left, the page revokes the sign-in grant, which
also ends the `input` token. A fragment edited to show another name or purpose seals
under an AAD the device does not hold and fails `decrypt_failed`.

### 3.12 Recovery kit backup (client-encrypted email backup)

A **kit backup** is the recovery kit (vault ID, account, vault origin and the 32-byte
recovery key) encrypted on the owner's trusted device under a separate **backup
passphrase**, so the file can be kept in a mailbox
([ADR 0005](../../adr/0005-client-encrypted-recovery-kit-email-backup.md)). It is a
client-side file format: no Worker route stores or reads it, and the Worker never sees
the passphrase, the key or the file.

**File (wire).** UTF-8 JSON, at most 4096 bytes; a sealer writes canonical JSON, and an opener accepts any JSON in the restricted data model (key order and whitespace are free, duplicate keys are not) because the AAD is rebuilt from the parsed values. Exactly these keys:

```json
{"v":1,"alg":"argon2id-xc20p-kit","vault_id":"<b64 16B>","account":"<1..256>",
 "recovery_sign_pub":"<b64 32B>","s":"<b64 16B>","t":3,"m":262144,"p":1,
 "n":"<b64 24B>","ct":"<b64 ct||tag, 16..1280 bytes>"}
```

```
K_pw  = Argon2id(utf8(NFC(passphrase)), s, t, m KiB, p, L=32)
key   = HKDF-SHA256(ikm=K_pw, salt=utf8("akv1"), info=utf8("akv1/kit-backup-key"), L=32)
aad   = cjson({"ctx":"akv1/kit-backup","vault_id","account","recovery_sign_pub","t","m","p"})
ct    = XChaCha20-Poly1305(key, n, cjson({"v":1,"vault_id","account","vault_origin","recovery_key":b64 32B}), aad)
```

`vault_origin` is 1..256 bytes of printable ASCII. `recovery_sign_pub` is the recovery
signing public key (§3.5) of the recovery key in the kit and is replaced exactly by
`recovery_rotate`. It identifies one kit only when every new recovery key comes with a
`recovery_rotate`; a kit replaced without one shares its predecessor's key.

**Bounds, checked before any KDF work** (`bad_request`): `t` 3..10, `m` 65536..524288
KiB, `p` 1..4, a 16-byte salt, a 24-byte nonce, a ciphertext of 16..1280 bytes. Defaults
for sealing are `t=3`, `m=262144`, `p=1`. Salt and nonce come from a CSPRNG; only vectors
inject fixed values.

**Passphrase.** Sealing requires a non-empty well-formed string of at least 12 Unicode
code points and at most 1024 bytes after NFC (`bad_request`). A client MUST also run
the portable-password check (§11, "Passwords") on a passphrase the user chooses.
Sealing does not run it, so a reseal with the passphrase already in use still works.
Opening accepts any non-empty one of at most 1024 bytes. It is used as typed (NFC only): no case folding,
no trimming. A generated passphrase is 20 CSPRNG bytes as 32 Crockford base32 symbols
(§11 alphabet, uppercase) in 8 groups of 4 joined by `-`, entered exactly as shown. A
client MUST NOT accept the vault password or the account password as the backup
passphrase when it can tell, MUST read the passphrase only from the user (never from a
command-line argument, environment variable or agent-visible channel), and MUST NOT
log or persist it.

**Opening.** The opener supplies the expected `account` from its own signed-in session,
and SHOULD supply `vault_id` and, when it has verified the chain, the chain's current
`recovery_sign_pub`. Order: file longer than 4096 bytes or invalid JSON
(`bad_request`; duplicate keys and values outside the data model are refused); unknown `v` or `alg` (`unsupported_version`); wrong keys, shape
or bounds (`bad_request`); header `account`, `vault_id` or `recovery_sign_pub` different
from what the opener expects (`bad_request`, before any KDF work); AEAD failure
(`decrypt_failed`: wrong passphrase, or any change to the header, the parameters, the
salt, the nonce or the ciphertext); inner payload not canonical, with unknown keys,
a missing or invalid field, or `vault_id` or `account` different from the
header (`bad_request`); an inner `v` other than 1 is `unsupported_version`. The opened
kit is the input of the existing recovery flow (§3.5): the file is never trusted for the
recovery signing key, which recovery checks against the membership chain, so a stale or
substituted kit fails there.

**Guarantees and limits.** Without the passphrase the file reveals only its header
(vault ID, account, recovery signing public key, parameters, sizes). The passphrase
alone reveals nothing: a recovery additionally needs an owner `email_otp` session and
the device proof (§9). The file can be guessed offline against the passphrase; Argon2id
bounds the rate, entropy bounds the outcome. Opening a file made for an earlier recovery
key yields that key and the vault keys its bundle held; the chain refuses enrollment by
it (§3.5). Vectors: `kit-backup.json`.

### 3.13 Access approvals (remote approval of a secret use)

A device whose local resolve finds no grant for an agent MAY publish an approval
request and wait; the person answers it from another enrolled human device of the same
account (a CLI device elsewhere, or the `/app` browser device). No secret value ever
travels on this channel: the request carries metadata only, and a decision only
authorises the requesting device to use a value it already holds.

```
subject = {secret, agent, fingerprint:"sha256:<hex>", max_ttl_s, project?, purpose?, reason?, exec?}
exec    = {path, hash:"sha256:<hex>", env}
key     = HKDF(ikm=VK[e], salt=b64decode(request_id), info=utf8("akv1/approval-request"), L=32)
aad     = {ctx:"akv1/approval-request", vault_id, request_id, key_epoch, requester, ts, expires_at}
request = {v:1, alg:"xc20p", request_id, vault_id, key_epoch, requester, n, ct, ts, expires_at, sig}
          ct = XC20P(key, n, cjson(subject), cjson(aad)); sig = Ed25519(requester, "akv1/approval-request", request without sig)
decision = {v:1, request_id, vault_id, requester, request_digest, decision, ttl_s?, approver, ts, sig}
          request_digest = b64(SHA-256(cjson(request))); sig = Ed25519(approver, "akv1/approval-decision", decision without sig)
```

- `exec` is present exactly when the device asks for an **exec scope**: the value is
  to be delivered only in the environment variable `env` of the program at `path` whose
  content hash is `hash` (`ak secrets run`). `path` is the program's absolute path as the
  requesting device pinned it (1–4096 code units, well formed, no code point the
  profile text rules forbid (§5.1: controls, bidi marks, embeddings, overrides and
  isolates, the zero-width space, line and paragraph separators, the byte order mark),
  so the approver is never shown a path that renders as something else, starting with `/`, a drive letter followed by `:` and `\` or `/`, or two
  backslashes); `hash` is `sha256:<64 lowercase hex>`; `env` matches
  `^[A-Za-z_][A-Za-z0-9_]*$` and is 1–128 bytes. `exec` has exactly these keys: an
  unknown one (a later delivery mode, say) is `bad_request`, so a device that does not
  know it never shows or answers that request. A decision on a request with `exec`
  authorises only that exact exec scope, and one on a request without it only the
  ordinary scope; the requester never writes one kind of grant from the other. Which
  programs and variables may carry a secret at all stays the requesting device's local
  rule, applied before it publishes; the approver shows `path`, `hash` and `env` as the
  requester stated them.
- **Displayed text.** `secret`, `project`, `purpose` and `reason` are well formed and hold no code point the profile text rules forbid
  (§5.1), so the approver never reads text that renders as something else; `agent` is
  printable ASCII. A subject that breaks this is `bad_request`, so the approver never
  shows it and the request expires unanswered. Item names themselves need only be well
  formed (1–4096, §3.6), so a secret whose name holds one of these code points can be
  stored and used locally but cannot be requested remotely: the requester refuses to
  seal the subject (`bad_request`). Rename it to request it.
- `decision` is `deny`, `allow_once` or `allow_ttl`; `ttl_s` is present exactly for
  `allow_ttl`, within `60..max_ttl_s`, and `max_ttl_s` within `60..2592000`.
- **Requester checks** (before writing any local grant): the decision parses, its
  `request_id`, `vault_id`, `requester` and `request_digest` match a request this device
  has open, `approver` is a current human `owner`/`editor` device of the same account
  other than this device, the signature verifies against its `sign_pub`, and the
  decision arrived before `expires_at`. It accepts at most one decision per request; a
  second, a replay or one for a closed request is ignored. An `allow_once` grant is
  consumed by one resolve; an `allow_ttl` grant lapses after `ttl_s`. The grant has the scope of the subject the
  device sealed, `exec` included.
- **Approver checks** (before showing anything): the request names this vault, the
  requester is a current human device of this account and not this device, the key
  epoch is held, the signature verifies, the subject opens and the request has not
  expired. For a request with `exec` it shows the program path, its hash and the
  variable beside the secret. Any current device of the account may ask (a `machine` device included);
  only a human `owner`/`editor` device answers. `reason` is the agent's own text and is shown as unverified.
- **Server** (§9.6) stores the request and decision opaque, enforces account binding,
  both signatures against current membership, the clock window, lifetime, caps and
  single use (a second decision is `409 conflict`), refuses a decision once the key
  epoch moved past the request's (`409`), and refuses a self-approval or a
  non-human or non-writer approver (`forbidden`). It cannot forge or upgrade a
  decision; it can only withhold one, which fails closed (the request expires).
- **MCP** (§9.8) may list pending requests (metadata only) and deny one; a deny there is
  unsigned, recorded with `source:"mcp"` and its client ID, and can only refuse access.
  An MCP allow returns the dashboard link `/app#approval=<request_id>&vault=<vault_id>`,
  so every allow is signed by an enrolled device key.

### 3.14 Sandbox secret leases

A **lease** gives a sandbox that is not a vault member exactly the values a person
approved, for a bounded time ([ADR 0007](../../adr/0007-sandbox-secret-leases.md)). The
sandbox holds a one-time X25519 **lease key** and an Ed25519 **request key**, both in
memory; the person approves on an enrolled human device, which seals the approved values to
the lease key. The Worker relays ciphertext and never sees a reference or value.

```
subject  = {secrets:[{var, ref}…], purpose?}
shared   = X25519(esk, seal_pub[e])                              ; reject all-zero output
key      = HKDF(ikm=shared, salt=epk || seal_pub[e], info=utf8("akv1/lease-request"), L=32)
aad      = {ctx:"akv1/lease-request", lease_id, vault_id, key_epoch, account, requester, lease_pub, ttl_s, ts, expires_at}
request  = {v:1, alg:"x25519-xc20p-lease-req", lease_id, vault_id, key_epoch, account, requester, requester_key,
            lease_pub, ttl_s, ts, expires_at, epk, n, ct, sig}
           ct = XC20P(key, n, cjson(subject), aad); requester = kid(requester_key)
           sig = Ed25519(request key, "akv1/lease-request", request without sig)
code     = b64(SHA-256(cjson(request)))                          ; the lease code (request digest)
payload  = {secrets:[{var, value}…]}
shared'  = X25519(esk', lease_pub)
key'     = HKDF(ikm=shared', salt=epk' || lease_pub, info=utf8("akv1/lease-seal"), L=32)
aad'     = {ctx:"akv1/lease-seal", lease_id, vault_id, account, requester, lease_pub, request_digest, approver, ts, expires_at}
grant    = {v:1, alg:"x25519-xc20p-lease", lease_id, vault_id, account, requester, request_digest:code, decision,
            approver, approver_key, ts, [expires_at, epk', n', ct'], sig}
           ct' = XC20P(key', n', cjson(payload), aad'); approver = kid(approver_key)
           sig = Ed25519(approver device key, "akv1/lease-grant", grant without sig)
```

- `lease_id` is 16 random bytes; `account` is the requesting account (1–256); `ttl_s`, the
  lease lifetime counted from the grant, is `60..86400`; `expires_at > ts` bounds the
  approval window. `subject.secrets` has 1–32 entries with unique `var` matching
  `^[A-Z_][A-Z0-9_]{0,127}$` and `ref` an item name (1–4096, well-formed); `purpose` is
  1–200. The subject plaintext is at most 16 384 bytes. `payload.secrets` has 1–32 unique
  vars, values well-formed text of 0–65 536 code units, and the whole payload plaintext is at
  most 65 536 bytes (§3.1), so a lease whose values do not fit is split by the person into
  several leases.
- `decision` ∈ {`allow`, `deny`}. An allow carries exactly `expires_at`, `epk`, `n`, `ct`
  (`expires_at` in `(ts, ts + ttl_s·1000]`); a deny carries none of them.
- Every HKDF `info`, AAD `ctx`, `alg` and signing context here is distinct from every other
  seal and signature, so a lease request never opens as a write intent or sealed operation
  and a grant never verifies as an approval decision, nor the reverse. `lease_pub` is fresh
  per lease, never a device `kx_pub` or a seal key.
- **Lease code.** The request is self-signed, so a holder of the account's token (or the
  Worker) can publish a look-alike request with its own lease key. The sandbox shows the
  full code; the approving device MUST refuse a request whose digest is not the code the
  person entered (`forbidden`). Implementations never shorten or truncate the code.
- **Approver** (`openLeaseRequest(SealSK[key_epoch], request, {vault_id, account,
  lease_code})`), in order: parse (`v`/`alg` unknown → `unsupported_version`; keys, IDs,
  `requester` = kid(`requester_key`), key and nonce lengths, `ct` length, `ttl_s`,
  `expires_at > ts` → `bad_request`); `vault_id` or `account` other than the approver's
  (`bad_request`); signature under `requester_key` (`invalid_signature`); digest ≠ the lease
  code (`forbidden`); all-zero shared secret (`bad_request`); AEAD (`decrypt_failed`);
  subject not canonical or out of limits (`bad_request`). The approver also checks its clock
  is before `expires_at`, that it is a human `owner`/`editor` device of `account`, and holds
  `VK[key_epoch]`; it seals only vars the subject names (`forbidden` otherwise) and the
  values it resolves for their references.
- **Sandbox** (`openLeaseGrant(lease_sk, grant, request, {now, requested_vars,
  approvers?})`), in order: parse (`unsupported_version` / `bad_request`, `approver` =
  kid(`approver_key`), allow/deny key sets); `lease_id`, `vault_id`, `account`,
  `requester` or `request_digest` other than its request (`bad_request`); `ts` outside
  `[request.ts, request.expires_at)` or `expires_at > ts + ttl_s·1000` (`bad_request`);
  `approver` = `requester` (`forbidden`); signature under `approver_key`
  (`invalid_signature`); `approver` outside a pinned set (`forbidden`); a deny returns;
  `now ≥ expires_at` (`bad_request`); lease key not the request's, or AEAD failure
  (`decrypt_failed`); payload invalid (`bad_request`); a var not requested (`forbidden`).
  The sandbox cannot check `approver_key` against membership; without a pin it trusts the
  Worker's check (§9.6) for that binding. It keeps values in memory only and discards them
  and both keys at `expires_at`.
- **Server** (§9.6) stores the request and grant opaque; checks the request signature,
  account and vault binding, current key epoch (and no pending `rekey_required`), clock window, lifetime and caps; accepts one
  grant per lease from a human `owner`/`editor` device of the same account whose `sign_pub`
  is `approver_key` (`forbidden` otherwise) and that verifies against the stored request;
  refuses a grant once the key epoch moved past the request's (`409`); and releases an
  allow at most once, only while its approver is still current with the same key and the
  key epoch is unchanged (§9.6).

### 3.15 Member invitations

An owner adds a person who has no device in the vault yet through an **invitation**
([ADR 0003](../../adr/0003-owner-signed-member-invitations.md)). Every document below
is owner-signed (or, for the join and reveal, the joiner's) and stored **beside** the
membership chain, like the seal-key document (§3.6): none of them is a membership event,
none grants anything, and membership still comes only from an owner-signed `member_add`
(§4). Invitations exist only in `shared` vaults. Times are unix milliseconds.

```
invitation = {"v":1,"vault_id","invite_id","role":"editor"|"reader","inviter":device_id,
              "iat","exp","secret_hash":b64(sha256(secret)),"sig"}             ; context "akv1/invite"
code       = "aki1-" || b64(cjson({"v":1,"ctx":"agentkit/akv1-invite","vault_origin","vault_id","invite_id",
                                   "role","secret":"<b64 16B>","trust_anchor","inviter_sign_pub"}))
join       = {"v":1,"vault_id","invite_id","secret","commit"}
commit     = b64(sha256(cjson({"ctx":"akv1/invite-commit","vault_id","invite_id",
                               "device":<device record>,"nonce_j":"<b64 16B>","label"})))
offer      = {"v":1,"vault_id","invite_id","initiator":device_id,"nonce_i":"<b64 16B>","commit",
              "attempt":1..a,"invitation":<signed invitation>,"checkpoint":<signed checkpoint>,"ts","sig"}
                                                                               ; context "akv1/invite-offer"
reveal     = {"v":1,"vault_id","invite_id","commit","device":<device record>,"nonce_j","label"}
transcript = the §3.5 SAS transcript with initiator = the inviter, joiner = the revealed device record
invite_accept = {"v":1,"vault_id","invite_id","author","transcript_hash":b64(sha256(transcript)),
                 "joiner_record_hash":b64(sha256(cjson(device record))),"ts","sig"}
                                                                               ; context "akv1/invite-accept"
cancel     = {"v":1,"vault_id","invite_id","scope":"join"|"invitation","joiner_record_hash"?,
              "author","ts","sig"}                                             ; context "akv1/invite-cancel"
```

Constants: `a` = 5 offers per invitation; 3 wrong SAS entries per invitation; `exp - iat`
in `(0, 72 h]`; 60 s skew on `iat` only. Parsers refuse an unknown or missing key, a
wrong length, an `owner` role and a `machine` or `owner` device record (`bad_request`)
and `v` other than 1 (`unsupported_version`; an embedded invitation or checkpoint that
fails on `v` is `bad_request`).

**Invitation.** The inviting owner device draws `invite_id` and `secret` (16 CSPRNG bytes
each; it refuses a duplicate `invite_id` and never takes one from the Worker), signs the
invitation and prints the code. `role` is `editor` or `reader`: `owner` and `machine`
devices are not invitable in v1. A verifier holding the chain (`verifyInvitation`)
checks, in order: shape; `vault_id` (`bad_request`); a `shared` vault (`forbidden`);
`inviter` a human owner device **current when the document is verified**, never the
recovery key, so removing that device voids its invitations (`forbidden`); the signature
(`invalid_signature`); and, with a clock, `iat` at most 60 s ahead (`bad_request`) and
`now < exp` (`forbidden`). The Worker MUST refuse an invitation whose `inviter` is not the
token `did` (as for the seal-key document).

**Code.** Parsed like §3.8 (`White_Space` removed, at most 8192 bytes, prefix, canonical
JSON with exactly these keys, `v`, `ctx`; every failure `bad_request` except `v`).
`vault_origin` is canonical (§3.8) and MUST equal the client's configured vault origin
(`bad_request`). `role` is the invited role. `trust_anchor` is the genesis author's
`sign_pub` and `inviter_sign_pub` the only key from which the joiner accepts an owner
signature before membership; the joiner never fetches a signer key from the Worker. The
code is a bearer for the join gate and the root of the invitee's trust: it is never
logged, put in a URL, fixture or error, and the owner sends it over a channel that is
authentic from owner to invitee. Only `secret_hash` is stored by the Worker.

**Join (commit).** The invitee's device generates its own keys and a device record with
`account` = its token `sub`, `role` = the code's role and `kind` `human`, draws
`nonce_j`, and posts `join`. The join carries only the commitment: a `device`, `nonce_j`
or `label` in it is `bad_request`, so the Worker sees the token `sub`, the device ID and
`sign_pub` (from the proof headers) and the `secret`, but not `kx_pub`, `nonce_j` or the
label. `label` is 0–64 bytes of printable ASCII, display text only. A join posted with a
`secret` whose hash is not `secret_hash` spends nothing. A join neither uses up nor voids
the invitation and gives no priority; the owner chooses which join to answer. The joiner
creates each join only on an explicit human action.

**Offer.** A human at the inviter device selects one join; only then does the device draw
a fresh `nonce_i` and sign an offer over that join's `commit`, with the signed invitation
and a checkpoint (§6) it signs at its verified head. The offer, its checkpoint and
`invite_accept` are signed by that one device (`initiator` = `inviter` =
`kid(inviter_sign_pub)`); other owner devices may only cancel. The inviter device keeps,
per invitation and never synced, the count of offers it signed, the count of wrong SAS
entries and at most one live offer (`inviteApprovalStep`): an offer while another is live
is `conflict`; it signs no offer beyond `attempt` = `a` (`forbidden`), and an offer whose
join is abandoned (expired, a failed reveal, the human gave up) keeps its attempt spent.
Digits are shown only for the offer signed in the current session.

The joiner checks an offer (`verifyInviteOffer`), in order: shape (`attempt` outside
`1..a` is `bad_request`); a commit it already revealed for takes no further offer
(`forbidden`; it starts a new join with a fresh `nonce_j`); `vault_id` and `invite_id` of
the code (`bad_request`); `initiator` = `kid(inviter_sign_pub)` (`forbidden`); the offer
signature under `inviter_sign_pub` (`invalid_signature`); `commit` is its own
(`forbidden`); the embedded invitation's `inviter` is `initiator` (`forbidden`), its
signature (`invalid_signature`), `secret_hash` = `sha256(secret)` and `role` = the code's
role (`forbidden`), `iat` at most 60 s ahead (`bad_request`) and `now < exp`
(`forbidden`); the offer `ts` in `[iat, exp)` (`bad_request`); the checkpoint's author is
`initiator` (`forbidden`) and its signature (`invalid_signature`). Only then does it post
`reveal`. It accepts exactly one offer per commit.

**Reveal.** The inviter device checks the reveal before it shows any digit
(`verifyInviteReveal`): shape; `vault_id`/`invite_id` of the join (`bad_request`); the
reveal names the join's `commit` and recomputes to it, so a substituted `kx_pub`, nonce
or label is refused (`forbidden`); the device ID and account are those the Worker
attested for the join and the role is the invited role (`forbidden`); the device is
neither a current nor a removed device of the vault and the account not a member
(`forbidden`).

**SAS.** Both devices display the six digits of the transcript (§3.5) over the full
revealed device record. The inviter device refuses to proceed until the owner types the
digits the invitee reads out. A wrong entry ends that join (the device signs a `cancel`
of scope `join` with the revealed record's hash; the attempt stays spent); the third wrong
entry of an invitation makes it sign a `cancel` of scope `invitation`, and the owner
issues a new invitation to try again. On a match the device signs `invite_accept` and
**afterwards** a normal `member_add` (§4) whose `devices` is exactly the byte-identical
revealed record, with the invited role and account. `invite_accept` alone grants nothing;
the inviter device keeps the verified reveal locally until the `member_add` lands, so a
stopped approval resumes.

**History sharing.** The `member_add` wrap set MUST hold the current key epoch (§4). By
default it holds **only** the current epoch: the new member reads what is written from
then on and what was re-encrypted under that epoch. The owner MAY opt in, per invitation
approval, to wrap every retained epoch as well; the client asks before approval and says
that a member can never be made to forget an epoch it was given. Without the opt-in,
items still encrypted under an older epoch stay unreadable to the new member until a
device that holds that epoch rotates them forward (§4), and a portable policy under an
older epoch makes the new member's client refuse the vault until then (§8.1).

**Cancellation.** `scope` `join` carries `joiner_record_hash` and ends one attempt;
`scope` `invitation` carries none and ends the invitation (`bad_request` otherwise). Any
current human owner device may sign one (`verifyInviteCancel`: shape; `vault_id`
`bad_request`; author a current human owner device `forbidden`; signature
`invalid_signature`).

**Joiner, after the `member_add`** (`verifyInviteAccept`, `verifyInviteMembership`).
Before membership the joiner can check only what `inviter_sign_pub` covers.
`invite_accept`: `vault_id`/`invite_id` (`bad_request`), `author` = `initiator`
(`forbidden`), signature (`invalid_signature`), `transcript_hash` and
`joiner_record_hash` of its own transcript and record (`forbidden`). Then it reads the
chain as a member and checks, in order: the chain verifies from `trust_anchor` with the
offer's checkpoint as witnessed, so an older prefix or a fork is `rollback` (§6); a
`shared` vault; a `member_add` after the checkpoint whose `devices` holds exactly its own
record byte for byte, with its account and the invited role; its author is `initiator`
and was a current human owner device just before it; its device is still current
(`forbidden` for each). Any failure means it discards what it unwrapped and refuses.

**Derived state.** A reader (owner device, or the dashboard read-only) verifies every
document and derives `accepted` (the chain holds the `member_add`), else `cancelled` (a
verified `cancel` of scope `invitation`), else `expired` (`now >= exp` by its own clock),
else `joined` (a live join), else `pending` (`deriveInvitationStatus`). A join-scoped
cancellation or another join never ends an invitation. A document that fails
verification is shown as unverifiable, never as an invitation. `void` and the join expiry
are Worker availability state. Create, offer, approve and cancel need an owner human
device; editors and readers see nothing of it. The routes, the Worker limits and the
outsider reads are in §9.10.

Vectors (`invite.json`): byte-exact signing of the invitation, offer, `invite_accept`
and both cancellations; the code round trip, whitespace and origin checks; the commit and
SAS known answers; refusals for expired, issued-in-future, non-owner, removed-owner and
outsider signers, wrong vault, personal vault, owner or unknown role, lifetime over 72 h,
extra or missing key, non-canonical JSON, a nonce, device or label sent in the join, a
reveal that does not match its commit or carries a substituted `kx_pub`, an offer over a
foreign commit, a second offer for a revealed commit, an attempt above `a`, an offer
signed by a device other than the inviter, a wrong secret or role, a checkpoint of
another author or vault, and an old checkpoint (`rollback`); inviter flows showing that
a second join does not void an open invitation and that the third wrong SAS entry
cancels it; and the derived states.

## 4. Membership log (owner-signed, hash-chained)

```json
{"v":1,"type":T,"vault_id":…,"seq":n,"prev":"<b64 sha256 of previous event signing input or ''>",
 "membership_epoch":m,"key_epoch":e,"ts":unix_ms,"author":device_id,"body":{…},"sig":"<b64 ed25519>"}
```

Signing context `akv1/membership`. `seq` starts at 0 (genesis) and increments by 1;
`membership_epoch` = `seq`; `key_epoch` changes only on `rekey`. Device record:
`{"device_id","sign_pub","kx_pub","account","role":"owner"|"editor"|"reader","kind":"human"|"machine"}`.

| type | body | rules |
|---|---|---|
| `genesis` | `{"vault_kind":"personal"|"shared"|"ci","owner_account","recovery_sign_pub","devices":[device],"wraps_digest":b64}` | seq 0, key_epoch 1, author ∈ devices with role owner. The genesis author `sign_pub` is the pinned trust anchor (TOFU, or from the recovery bundle / SAS). `recovery_sign_pub` is the owner recovery signing key (§3.5). `wraps_digest` commits to the wrap set of the genesis devices (§3.3). |
| `device_add` | `{"device":device,"sas":"<b64 sha256 of SAS transcript>","wraps_digest":b64}` | author is an owner device or the current recovery signing key (§3.5). `sas` = `""` only when authored by the recovery key. `wraps_digest` commits to the new device's wrap set. |
| `device_remove` | `{"device_id","reason":"lost"|"stolen"|"retired"|"compromised","log_fence":n,"log_head":b64|""}` | closed reason set; `log_fence` and `log_head` are the removal fence (§5); sets `rekey_required`. |
| `member_add` | `{"account","role","devices":[device],"wraps_digest":b64}` | shared vaults only; `wraps_digest` commits to the new devices' wrap set. |
| `member_remove` | `{"account","log_fence":n,"log_head":b64|""}` | removes all its devices, each fenced at `log_fence` and `log_head` (§5); sets `rekey_required`. |
| `role_set` | `{"account","role","log_fence":n,"log_head":b64|""}` | cannot demote the last owner; `log_fence` and `log_head` are the role fence (§5). A legacy `{"account","role"}` body still verifies before the chain's first fenced one; whether the Worker accepts a new one is a transition setting (§5). |
| `rekey` | `{"new_key_epoch":e+1,"wraps_digest":b64,"needs_rotate":[item_id…]}` | clears `rekey_required`; `wraps_digest` (§11) commits to the wrap list for the new epoch. |
| `recovery_rotate` | `{"recovery_sign_pub":b64}` | owner device only; replaces the recovery signing key (§3.5). The new key was never a recovery key of this chain and is not the key of a current or removed device (`bad_request`). |

Only devices whose current role is `owner` may author events; additionally the
current recovery signing key (author = `kid(recovery_sign_pub)`) may author
`device_add` (role `owner`) and nothing else. A device whose ID equals any recovery
key ID the chain has trusted is refused (`bad_request`).

**Wrap sets of device-adding events.** The set carried by `genesis`, `device_add` or
`member_add` (checked by `verifyDeviceWraps`, §11) holds only wraps to devices the
event adds, at epochs `1..event.key_epoch`. Every such event, a recovery-authored
`device_add` included, MUST include a wrap at the event's `key_epoch` for every added
device, so every device holds the key of the epoch it joins at, which the audit
verifier requires (§7). It SHOULD include every retained older epoch (for a
recovery-authored `device_add`, every older epoch the bundle holds), so items written
before a rekey stay readable; a `member_add` that approves an invitation holds only the
current epoch unless the owner opts in (§3.15). An epoch missing from the signed set is never delivered
later; items the device cannot read are rotated forward by a device that can. A
bundle sealed before the latest rekey lacks the current epoch and cannot enroll a
device (§3.5): a removal whose author stopped after its rekey and before it resealed
the bundle leaves recovery dependent on a device that still syncs. A verifier replays the
chain from genesis (or from a trusted checkpoint) and MUST reject: bad signature,
wrong `prev`, non-sequential `seq`, author not an owner at that point, a removed
device reappearing without a fresh `device_add`, `key_epoch` decreasing, or any wrap
whose `rcpt` is not a current member device (**injected recipient**).

**Resuming verification.** A verifier MAY resume from a chain it has already
verified instead of replaying from genesis. This is an implementation optimisation,
not a different rule set: for every chain and every split point, resuming MUST
accept exactly the chains full replay accepts, derive the identical state, and
reject with the same error code (vectors: `membership-resume.json`). A **resume
point** is `{"state":<the derived state>,"recovery_authors":[<every recovery author
ID the chain has trusted, sorted>],"fenced_role_set":<whether the chain holds a
fenced role_set>}`: the derived state plus the two facts later events depend on that
the state does not list. The verifier binds the point to `head`, its own hash of the
last event it stored, and refuses (`bad_request`) a malformed point, a list out of
canonical order, an internally inconsistent point (`membership_epoch ≠ seq`,
`recovery_author ≠ kid(recovery_sign_pub)`, a device whose role differs from its
account's, a removed device still current, a removal or role change after `seq`,
`recovery_authors` without the current recovery author, `fenced_role_set` false
beside a fenced role change) and `state.head ≠ head`. It then verifies each new event
with every rule above, starting at `seq + 1` with `prev = head`, so an append costs
one signature check whatever the chain's length. A point carries no signature: it is
only as trustworthy as the storage it was kept in. A verifier resumes only from a
point it derived itself, never from one a server or a peer supplied, and replays from
genesis when it has none, or when the one it has does not describe its stored head.
A witnessed-checkpoint comparison below the point needs the full chain.

## 5. Records, revisions, conflicts and tombstones

```json
{"v":1,"vault_id","item_id","base_revision":n,"key_epoch":e,"tombstone":bool,"author":device_id,
 "ts":unix_ms,"resolves":[conflict_id…],"env":{"v":1,"alg":"xc20p","kid":…,"n":…,"ct":…},"sig":…}
```

Signing context `akv1/record`. The server assigns `revision = base_revision + 1` only
if `base_revision` equals the item's current revision (0 for a new item) —
**compare-and-swap**. There is no last-writer-wins:

- Mismatch → `409 conflict`; the rejected record is **preserved** as a conflict branch
  (`conflict_id`) and returned on pull so a client can resolve explicitly by writing a
  record whose `resolves` lists the branch IDs.
- A tombstone is a record with `tombstone:true` (ciphertext of `{"deleted":true}`).
  Writes with `base_revision` lower than the tombstone revision get `409 tombstoned`
  and are **not** preserved as live branches — a stale offline device cannot resurrect a
  deleted secret. Re-creating requires `base_revision` = tombstone revision.
- `key_epoch` MUST equal the vault's current key epoch; writes are refused while
  `rekey_required` is set. Only current member devices author accepted records: the
  server refuses a record whose author is not a current device (`forbidden`), whoever
  submits it.
- Requests carry `Idempotency-Key`; a retried key with an identical body returns the
  original response; a different body under the same key is `422`.
- **Change-log positions.** The server assigns every accepted record a position
  `log_seq`, starting at 1 and contiguous (no gaps, no reuse). A client that sees a
  gap, or a different record at a position it already holds, MUST raise the rollback
  alarm (§6).
- **Change-log heads.** Every position has a head that commits to the whole prefix:
  `log_head[0] = ""` and `log_head[n] = b64 sha256(utf8("akv1/log-head") || 0x0A ||
  cjson({"conflict_id","log_seq":n,"prev":log_head[n-1],"record":recordDigest}))`, where
  `conflict_id` is the preserved branch's ID or `null` for an applied record and
  `recordDigest` is `b64 sha256(record signing input)`. The domain tag keeps it
  distinct from every other cjson hash. The change feed returns each entry's
  `log_head` and the head at the current `log_seq`; clients compute the chain
  themselves and never sign or trust a served head. The head binds only
  `log_seq`, `conflict_id` and the record: clients take an entry's kind from
  `conflict_id` and its revision and resolution from their own replay of the
  records (`applyRecord`, `resolves`), never from the served `kind`, `revision` or
  `resolved_revision`.

**Removal fence.** A removed device keeps its signing key and the vault keys it held,
so with a colluding server it could keep appending validly signed records. Every
`device_remove` and `member_remove` therefore signs `log_fence` and `log_head`: the
change-log position its author verified, gap-free, when it removed the device, and the
head it computed itself at that position from the records it verified (`""` exactly
when `log_fence` is 0, else 32 bytes; `bad_request` otherwise). The server MUST refuse a
removal whose `log_fence` is behind the current head (`409 conflict`: pull and
re-sign) or ahead of it (`bad_request` with `error.reason` `log_fence_ahead`), or whose
`log_head` is not the stored head at the fence (`bad_request` with `error.reason`
`log_head_mismatch`). The server checks `log_head` only when `log_fence` equals its
head, so a `log_head_mismatch` after a verified pull is not a race: the log the client
verified and the log the server stores disagree at the fence (a forked or substituted
log, or a head-computation fault on either side). Right after the removal lands, the remover
MUST sign and post a checkpoint (§6, accepted while `rekey_required` is set) so other
devices witness the log at the fence; the fence itself is the signed `log_fence`, so
verification never depends on the server keeping that checkpoint.

A device that is still live can write between the remover's pull and its removal and
so keep the fence stale. The device MUST therefore be revoked first (§9, live
revocation stops its requests); the remover then retries a `409` fence with backoff.

**Role fence.** A demoted editor stays a reader: it keeps its signing key and the vault
keys, so with a colluding server it could keep appending validly signed records. A
`reader` account or a `machine` device could do the same at any time. Every `role_set`
therefore signs `log_fence` and `log_head` exactly like a removal, with the same server
rules (`409 conflict` when behind the current head, `bad_request` with the same
`error.reason` when ahead or when `log_head` is not the stored head at the fence) and
the same scope: records at or
below the fence were accepted under the account's previous role, records above it
under the new one. A writing editor can keep the fence of its own demotion stale like
a removal's; revoke it first. The membership state lists each role change per device
of the account at that event (`role_changes`: `device_id`, `changed_seq`, `prev_role`,
`role`, `log_fence`, `log_head`, in chain order, then by `device_id`), and each removal
also records the removed device's `role` and `kind`. A client checks a role fence's
head and keeps the head at it exactly as for a removal fence; one that learns of a
role change after its cursor passed the fence re-checks the records above it (replay
again, or compare kept heads and re-verify those records).

A **legacy** `role_set`, signed by a client of an earlier revision with the body
`{"account","role"}` and no fence, still verifies, so a stored chain that holds one
keeps working; a body with only one of `log_fence` and `log_head` is `bad_request`.
Its `role_changes` rows have `log_fence` and `log_head` `null`; such a row binds no
log position or head and is skipped wherever fences are checked. A legacy `role_set`
after a fenced `role_set` in the same chain is `bad_request` (no Worker ever accepted
that order), so once a vault holds a fenced `role_set` no legacy span can open. While
clients of earlier revisions are still in use, the Worker accepts a new `role_set`
without a fence; an operator setting later makes it refuse one (`bad_request`), and
stored legacy events keep verifying either way. An owner bounds a legacy change by
appending a fenced `role_set` for that account, which may keep the role unchanged (a
re-affirm). A client of an earlier revision parses only the legacy body, so it
refuses (`bad_request`) any chain that holds a fenced `role_set`, and treats that as
a membership integrity failure.

**Scope of the fence.** `log_fence` guarantees that no record by a removed author is
accepted above the fence; `log_head` binds the contents of every position at or below
it. A device that first reads the log after the removal (newly enrolled, recovered,
or offline when it landed) replays the log with `verifyChangeLog` and refuses
(`rollback`) any prefix whose head differs from a signed fence: a record substituted,
dropped or reordered, or a `conflict_id` changed, at or below the fence changes the head. The fence
binds the log as its remover verified it. It cannot vouch for records the removed
device got accepted before its removal, including any it wrote after it was
compromised but before it was removed, and it says nothing about positions above the
latest fence (§6 checkpoints and the freeze limitation apply there).

A client MUST check every removal of its verified chain against the head it computed
at that removal's `log_fence`. A client that learns of a removal after its cursor
passed the fence compares the head it kept for that position (`keptHeads`), or
replays the log again from position 1; it MUST NOT take the head from the server. Once the client has
read the whole log, a fence beyond the last position means the log is behind a signed
removal (`rollback`).

`verifyLoggedRecord(record, state, log_seq)` (vectors: `removal-fence.json`,
`role-history.json`) checks a record read from the change log against the verified
membership state, in order: the record parses; same vault; `log_seq ≥ 1`
(`bad_request`); the record `key_epoch` is not above the state's `key_epoch`
(`forbidden`); the author is a current device, or a removed device whose record
`key_epoch` is not newer than the key epoch current at its last removal (`forbidden`);
the signature verifies under that device's key (`invalid_signature`); for every
removal of the author whose key epoch is ≥ the record's `key_epoch`, a `log_seq` above
that removal's `log_fence` is `forbidden`; and the author was a writer at `log_seq`
(`forbidden`): its kind is `human` and its role there is `owner` or `editor`, an
allowlist, so any other role or kind is refused. Because writes are refused between a
removal and the next rekey, every legitimate later write, including one by a re-added
device ID, uses a newer key epoch and is unaffected. The same rule picks the author's
**term**, the device as it was when it wrote the record: the first removal of the
author (chain order) whose key epoch is ≥ the record's `key_epoch` ends it (kind and
role from that removal), else the current device does. The term's role changes are
those of the device after its previous removal (if any) and before the removal that
ends the term (if any). Let *i* be the first fenced term change (chain order) whose
`log_fence` is ≥ `log_seq`, and *j* the last fenced term change before *i*. The
candidate roles at `log_seq` are the `prev_role` of every term change after *j* up to
and including *i*, plus the role at the term's end when there is no *i*. Every
candidate MUST be in the closed role set, and the author was a writer if at least one
candidate is `owner` or `editor`. Without legacy changes there is exactly one
candidate: the `prev_role` of the first change whose `log_fence` is ≥ `log_seq`, or
the role at the term's end. A legacy change has no position, so around one any role
the author held between the neighbouring fenced changes counts: for that span the
Worker's check at write time is the only evidence (refusing instead would make every
full replay of such a vault fail, with no way to repair the log). The membership state lists each removal (`removals`: `device_id`, `sign_pub`,
`removed_seq`, `key_epoch`, `log_fence`, `log_head`, `role`, `kind`). A client that
reads membership before the change log can see a legitimate record accepted after
its membership read (a rekey, enrollment or promotion in between); on a refusal it
reads membership again and replays once more before treating the refusal as final.

`verifyChangeLog(entries, state, {from?, complete?, keptHeads?})` (vectors: `removal-fence.json`,
`role-history.json`) treats every fenced role change exactly like a removal fence
(below, "removal" means either; a legacy role change binds nothing) and replays change-log entries `{"log_seq","conflict_id","record"}` that continue from
`from` (a cursor `{log_seq, log_head}` the client computed itself; default position 0,
head `""`). `keptHeads` are heads the client computed earlier, by position. In order:
`from` is a valid position (`bad_request`); every removal whose `log_fence` is the
`from` position carries `from.log_head` (`rollback`); a kept head at the `from` position
equals `from.log_head` (`rollback`); every removal whose `log_fence` lies in
`1..from.log_seq - 1` has a kept head (missing: `bad_request`) equal to its `log_head`
(`rollback`); per entry: exact keys,
`log_seq` an integer ≥ 1, `conflict_id` `null` or an ID (`bad_request`); `log_seq` is the
previous position + 1 (`rollback`: gap, repeat or reorder); `verifyLoggedRecord`; the
head advances; every removal whose `log_fence` is the entry's position carries the head
computed there (`rollback`); a kept head at the entry's position equals the head
computed there (`rollback`: a different record at a position the client already
holds). With `complete` (the entries reach the current head), a `log_fence` beyond the
last position is `rollback`, then a kept head beyond the last position is `rollback`.
It returns the new cursor and the verified records. Apart from fences below `from`,
no position requires a kept head, and on a page that is not `complete` a kept head
beyond the last entry is not checked.

**Conditional pull.** `GET /v1/vaults/{vid}/changes?cursor=<n>&limit=<n>` answers
`{"changes","next_cursor","has_more","head"}`, where `head` is
`{log_seq, log_head, membership_seq, membership_head, key_epoch, rekey_required}`.
`changesHeadTag(head)` = b64url(sha256(cjson(head))) over exactly those six fields
(vectors: `changes-head-tag.json`). A client that holds a head may add
`if_head=<changesHeadTag of that head>`. When the server's current head has that tag
and `cursor >= head.log_seq`, it answers `304` with no body; otherwise the query is
ignored and the answer is the full `200`. Authentication, proof single use and rate
limits apply to a conditional pull exactly as to any other. A `304` tells the client
only that nothing it verifies has changed; it never replaces verification, and a client
that sees a `304` keeps its own cursor, heads and checkpoints unchanged.

### 5.1 Profile layout

A secret item MAY carry a **profile**: operator-facing text that helps a person or an
agent choose a credential. It lives inside the item ciphertext as `meta.profile`, an
object whose keys are drawn from the closed set below. A policy item (§8.1) never
carries one. Each value is a field object with exactly the keys `value`, `by`, `at`
and `src`:

```json
"profile":{"provider":{"value":"stripe","by":"<device_id>","at":1767225600000,"src":"local"},
           "tags":{"value":["billing","live"],"by":"<device_id>","at":1767225600000,"src":"import"}}
```

- `by` is the device ID (§2) that last changed the field; `at` is that change's
  unix milliseconds; `src` is the closed set {`local`: typed by that device's
  operator, `import`: derived by an importer on that device}.
- Text rules for every string (a text `value` and each list item): non-empty, at most
  the limit in Unicode code points, and no code point in U+0000–U+001F, U+007F,
  U+0080–U+009F, U+061C, U+200B, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069,
  U+2028, U+2029 or U+FEFF (controls, bidi marks, embeddings, overrides and
  isolates, the zero-width space, line and paragraph separators, and the byte order
  mark). The zero-width non-joiner and joiner (U+200C, U+200D) are allowed: Persian
  and Indic text and emoji sequences need them.
- Lists: 1–32 items, each at most 64 code points, without a comma, no two items equal.

| Key | `value` | Limit |
|---|---|---|
| `description`, `when_to_use`, `when_not_to_use` | text | 1024 |
| `provider`, `account`, `environment`, `owner` | text | 128 |
| `projects`, `tags`, `permissions`, `aliases`, `usage_hosts` | list | 32 × 64 |
| `kind` | one of `api_key`, `token`, `password`, `private_key`, `certificate`, `connection_string`, `webhook_secret`, `client_secret`, `other` | — |
| `sensitivity` | one of `normal`, `high` | — |
| `expires_at` | RFC 3339 UTC text `YYYY-MM-DDTHH:MM:SSZ` | 20 |
| `rotate_url` | text starting `https://` | 512 |

The profile `sensitivity` is a label for whoever chooses a credential. It is not the
payload `sensitivity` (§3.2), and no grant, policy or approval reads it.
`validateProfile(profile)` refuses an unknown key, a field object with other keys, a
wrong type, an unknown `src`, `kind` or `sensitivity`, or a broken text or list rule
(`bad_request`). A receiver whose pulled profile fails it keeps the rest of the item
and drops `meta.profile` (audit `profile_invalid`).

**Provenance.** `checkProfileProvenance(prev, next, record, {selfDeviceId, prevOrigins})`
makes `by` and `at` checkable without new signatures. `prev` is the validated
profile of the item at revision `record.base_revision` as this device verified it
(an empty profile when
`base_revision` is 0 or that revision is a tombstone), or `null` when the device does
not hold that revision. For each field of `next`:

- `prev` holds the field with an equal `value` (lists compared item by item, in
  order): the field MUST be byte-identical to the one in `prev` (same `by`, `at`,
  `src`);
- otherwise (new or changed value): `by` MUST equal `record.author` and `at` MUST
  equal `record.ts`.

A field that breaks the rule is dropped and audited `profile_provenance_invalid` (item
ID and field key, never the text); the record and every other field still apply.
When `prev` is `null` the device cannot check unchanged fields and keeps every field
as claimed.

**Origins.** The check returns an origin for every kept field, and the device stores
those origins with the revision. The origin is transitive, so the own label comes
only from this device's own write history. A field is shown as its own (`src`) only
when `by` is this device's ID, `prev` was held (or the record is a create), and
either:

- the field is new or changed in this record and `record.author` is this device; or
- the field is carried unchanged and its stored origin in `prevOrigins` (the origins
  this check returned when the device accepted `prev`) is that same `src`.

Every other field is shown as `sync` and treated as untrusted text written by a vault
member. That includes every field when `prev` is `null`, even on a record this device
wrote, since such a record may carry a field forged under this device's ID. A field
kept under `prev = null` therefore stays `sync` for as long as it is carried
unchanged. A later revision checked against the held one cannot upgrade it, and
neither can this device's own later record that carries it. A device computes the
origins of its own records with the same check before storing them. Writers MUST
build `next` by the same rule. A conflict branch's profile is never applied; a
resolving record is checked against its `base_revision`.

Writers keep profile data only under `meta.profile`. A writer that carries unknown
`meta` keys forward from the previous head MUST NOT carry forward `kind`, `item_ids`
or `policy` (§8.1), and MUST NOT carry forward any key that, lowercased with `_`, `-`
and `.` removed, equals a profile key with `_` removed. A key such as `whentouse` or
`usagehosts` written by an older client is therefore dropped rather than re-signed by
the next editor. Payload `meta` keys are already `[a-z0-9_]+` (§2 canonical JSON),
so the case, `-` and `.` folds are defensive. Profile text is inert,
author-attributed data: it never creates or widens a grant and is never interpreted
as an instruction (§8).

Vectors (`profile.json`): a changed field with `by` ≠ author, or `at` ≠ record `ts`,
is dropped; an unchanged field relabelled to another device is dropped; an unknown key,
an over-length text, a list with a duplicate or a comma, a bidi mark, a zero-width
space or a byte order mark, and an unknown `kind` → `bad_request`, while text with a
zero-width non-joiner or joiner is accepted; with `prev` `null` every field is
kept and shown `sync`, also on this device's own record; a create (`base_revision` 0)
requires every field by the author. The `chains` replay consecutive revisions for one
device. A field forged in its name under `prev = null`, then carried unchanged by the
forger and by the device itself, stays `sync` at every step. Its own field carried
through other devices' edits stays its `src`.

## 6. Checkpoints (anti-rollback)

```json
{"v":1,"vault_id","membership_seq","membership_head","log_seq","state_digest","key_epoch","ts","author","sig"}
```

Signing context `akv1/checkpoint`. `state_digest` = b64 sha256 of cjson of the sorted
list `[[item_id, revision, b64 sha256(record signing input)]…]`. Clients sign a
checkpoint after verifying a pull and keep the highest one they witnessed. On every
pull a client MUST reject (rollback/fork alarm): a membership head with lower `seq`
than witnessed, the same `seq` with a different hash, a `log_seq` below the witnessed
one, or a state that no longer matches a witnessed `state_digest` at that `log_seq`.

**Server restore:** a legitimate point-in-time restore looks exactly like a rollback
and MUST raise the alarm on every device that witnessed newer state. Clients never
accept it silently. That includes a restored log that has since grown past the
witnessed `log_seq`: the change-log head at that position differs from the one the
client computed (§5) and the state there no longer matches the witnessed
`state_digest`. `checkRollback` on checkpoints alone does not catch that case: a
client that reads positions at or below its highest witnessed `log_seq` again MUST
pass the head it computed there in `keptHeads` (§5) (vectors: `checkpoints.json`
`regrown_past_witnessed_passes_checkpoint_comparison_alone`, `removal-fence.json`
`restored_regrown_*`). Every client that verifies a peer's checkpoint, which carries
no head, MUST compare the `state_digest` it computed at that checkpoint's `log_seq`. A client that resumes from its own cursor does not read those
positions again, so the log alone does not show it the restore. Comparing the
served current head with its own catches an operational restore, not a server that
serves the head the client expects. Such a client keeps the records it holds: a
re-served older revision is a replay (`applyRecord`: `conflict`), while records
current members wrote on the restored line still apply or branch by
compare-and-swap. A
device that never witnessed newer state cannot tell and accepts the restored state
(the limitation below). v1 defines no client re-seed or other
automatic re-convergence: a device that raised the alarm stops syncing and keeps
its local vault. Recovery is operational (`docs/operations/runbooks.md`): undo the
restore, or the vault owner moves to a fresh vault from a device's local state.

**Acknowledged limitation:** a malicious server can withhold updates a device has never
witnessed (freeze attack against a new or long-offline device). Detection needs a
second channel (another device's checkpoint, SAS-transferred checkpoint, or recovery
bundle). Transparency/gossip is out of scope for v1.

## 7. Encrypted audit stream

Each audit entry is an AEAD envelope under the audit key of one key epoch `e`:

```
AuditKey[e] = HKDF(ikm=VK[e], salt=b64decode(vault_id),
                   info=utf8("akv1/audit-key\n") || cjson({"key_epoch":e}), L=32)
```

with `kid` = the epoch tag `e<e>` and aad `{"ctx":"akv1/audit","vault_id","seq","prev","key_epoch"}`,
chained by `prev = b64 sha256(previous entry wire cjson)`. Key epochs never decrease
along the chain and never exceed the vault's current key epoch (`bad_request`); the
server accepts new entries only at the current key epoch. A verifier MUST hold the
key of the current epoch, and of every entry epoch at or above its minimum epoch (the
`key_epoch` of the event that added it, whose signed wrap set always delivers that
epoch's key (§4), or an older epoch from which it holds every key); a missing required key
is a refusal (`bad_request`), never an opaque result, so every entry at an epoch at
or above the minimum is decrypted. Holding the current key does not prove the chain
has an entry at that epoch: a chain that ends before the first entry at the minimum
epoch (truncated by the server, or read between a rekey and the rekeyer's audit
append) can be entirely opaque and still pass. Only a witnessed audit checkpoint
bounds that; a client MUST NOT present an all-opaque result as verified. An entry at
an older epoch it holds no key for is opaque: still
hash-chained and epoch-checked, returned as `{"seq","key_epoch","opaque":true}`, but
its content is not verified. Entries carry no
author signature, so any holder of `VK[e]` can write entries at epoch `e`; per-epoch
keys stop a removed device from writing entries at a later epoch. A colluding server can
still append epoch-`e` entries from a removed device until the first entry at a later
epoch is in the chain, so the device that rekeys MUST append an audit entry at the
new epoch, and sign an audit checkpoint over it, right after the rekey. Entries are appended in
batches and covered by audit checkpoints (context `akv1/audit-checkpoint`,
`{"vault_id","seq","head","author","ts"}`). Reordering, dropping or overwriting since a
witnessed audit checkpoint is detected by chain replay. The server's operational log
is separate and never contains item names or values.

**Attested appender.** The Worker records, beside each entry, the `device_id` of the
authenticated device that appended it (the token `did` whose proof verified), and
`GET /v1/vaults/{vid}/audit` returns it with every entry:
`{"seq","entry","device_id"}`. Entries appended before the Worker recorded it carry
`"device_id": null` (unattested). The attestation is outside the AEAD and the chain
hash: it is the server's word, not the device's. It lets a reader catch a member
device that writes in another device's name, or a `machine` device that writes
anything but its reads (§7.1, "Attestation checks"); it does not protect against a
server that lies about who appended, which can also rewrite it at will.

**Machine appends.** A `machine` device, read-only everywhere else (§9 item 4), may
append audit entries so its reads leave a trace in the owner-readable stream. Its
appends follow every rule above (current key epoch only, chain continuity, unique
nonces) and two more: the body MUST NOT carry an audit checkpoint (`403 forbidden`;
only a human writer signs one), and the device may have at most
`machine_audit_entries_per_device` (§10) attested entries in the vault over the
vault's life, so one machine identity cannot fill `audit_entries_per_vault`; past it
the append is `403 quota_exceeded`. Removing the device and enrolling a new one gives
the new device ID its own quota.

A machine client MUST NOT let a refused audit append (`quota_exceeded`, or any other
refusal or transport failure) block the read or the `run` it records: the read has
already happened, and the stream records only the reads a machine reports. It
MUST surface a `quota_exceeded` append to its operator (for example a warning on
stderr naming the quota and that the device's reads are no longer recorded) and
SHOULD suggest replacing the device, which starts a new quota. A client never retries
a `quota_exceeded` append.

**Pruning.** The stream holds at most `audit_entries_per_vault` (§10) entries at once,
counted from its base. A client SHOULD warn its user when the stored entries (head
`seq` + 1 minus the base `seq`) reach 90% of that limit, naming the limit and the
prune below; past it every append is `403 quota_exceeded` and the cloud mirror of
the audit stops for the vault (local audit and secret sync continue). The Worker
never deletes audit entries on its own. Only an owner device frees room, and only
below one of its own audit checkpoints:

```
POST /v1/vaults/{vid}/audit-prune   {"prune": prune}
prune = {"v":1,"vault_id","seq","head","prev","author","ts","sig"}
        sig = Ed25519(author device key, "akv1/audit-prune", prune without sig)
```

`seq` (at least 1) and `head` are those of the audit checkpoint the Worker stores for
`author` (the Worker keeps the latest one per device), and `prev` is the hash of entry `seq - 1`. The Worker
refuses, fail closed: a caller that is not a current human `owner` device, a session
other than `email_otp` or `api_key_device` (a `browser` or `machine` session, before its
proof is consumed), or a token without `vault:write` (`403 forbidden`); an `author`
other than the caller, no stored audit checkpoint of the caller, or one whose `seq` or
`head` differs from the prune (`403 forbidden`); a bad signature
(`invalid_signature`); a `seq` at or below the current base, another vault, or a
malformed prune (`bad_request`); a `head` or `prev` that is not the stored hash at
`seq` or `seq - 1` (`409 rollback`). It then deletes the entries below `seq`, keeps the
pair `{"checkpoint","prune"}` as the **stream base**, and answers
`201 {"base","head"}`. Entries a prune deletes still count toward their appender's
`machine_audit_entries_per_device`, which stays a lifetime quota. An audit checkpoint
below the base is `bad_request`. Nonce uniqueness is checked over the stored entries.

`GET …/audit` returns `"base"`: the stream base, or `null` when the stream was never
pruned; with a base, a `cursor` below it starts at it, and `checkpoints` holds only the
stored audit checkpoints at or above the base. A reader ignores any served audit
checkpoint below the base: it is not compared and never a reason to refuse. A reader that receives a base
verifies it before any entry (`verifyAuditBase`; vectors: `audit.json` `prune`): both
documents name this vault, the same `author`, `seq` and `head`, and verify under the
author's key with their contexts (`akv1/audit-checkpoint`, `akv1/audit-prune`); the
author MUST be a current human `owner` device, or a removed device whose latest
removal in the membership state (§4) records a human `owner`, in which case the entry
at `seq` MUST be at a key epoch no higher than the one that removal records, so a
removed owner's key can never hide history written at a later key epoch, that is,
after the rekey that follows its removal. Entries appended between its removal and
that rekey are still at the epoch it held, and a removed owner's key with a colluding
server can hide them. Anything else
is refused: a non-owner author, or a prune whose checkpoint has another author, is
`forbidden`; a prune that matches no signed checkpoint is `bad_request`. The reader
then verifies the chain from the base (`verifyAuditChain` option `base`): the first
entry served is entry `seq`, its hash MUST equal `head` (`rollback` otherwise, an
empty chain included), its AAD `prev` is the signed `prev`, and every later rule above
applies unchanged at the absolute `seq`. A witnessed audit checkpoint below the base is
covered by the owner's signed checkpoint and is not compared; one at or above it is.
The history below the base survives only in each device's local
audit. A client MUST support verifying from a base before any owner prunes: an
earlier reader that does not know the base refuses the pruned stream (its first entry
is not at `seq` 0). Demoting the account whose device authored the current base makes
readers refuse it, so an owner prunes again from another owner device first.
After a prune the pruning device SHOULD append an `audit_pruned` event (§7.1) naming the
base.

### 7.1 Event plaintext

The plaintext of an entry is the canonical JSON of one event object. Every writer
and every reader shares this envelope (the `ak` CLI defines the types below):

```json
{"v":1,"type":"<name>","device_id":"<id>","ts":<unix ms>, ...}
```

- `v` is the integer `1`; any other value, or none, is `unsupported_version`.
- `type` is 1 to 64 bytes of `[a-z0-9_]`, starting with a letter.
- `device_id` is the opaque ID (§2) of the device that acted; `ts` is a non-negative
  safe integer in unix milliseconds.
- Other fields depend on `type`. Events name items, devices and sealed operations by
  opaque ID only, and a member account as the membership log (§4) already names it;
  never a secret name, value, profile text, token, key or recovery material
  (data classification: audit).

Types defined today, each with the fields it carries besides the envelope (every
listed field is required unless marked optional):

| Type | Fields |
|---|---|
| `item_put`, `item_delete`, `conflict_settled`, `profile_invalid` | `item_id`, `revision` |
| `secret_read` | `item_id`, `revision` |
| `profile_provenance_invalid` | `item_id`, `revision`, `field` |
| `device_add`, `device_remove` | `subject_device_id` |
| `rekey`, `recover`, `recovery_rotate` | none |
| `member_add` | `account`, `role`, `subject_device_ids` (at least one) |
| `role_set` | `account`, `role`, `previous_role` |
| `member_remove` | `account`, `subject_device_ids` (possibly empty) |
| `sealed_applied` | `sealed_id`, `client_id`, `item_id` (optional: absent for a write kept local) |
| `sealed_refused` | `sealed_id`, `client_id` |
| `mcp_call` | `client_id`, `tool`, `outcome` |
| `audit_pruned` | `seq`, `head` |

Field formats: `item_id`, `subject_device_id` and `sealed_id` are opaque IDs (§2);
`revision` is a safe integer `>= 1`; `field` is one of the profile keys (§5.1);
`account` is a string of 1 to 256 UTF-16 code units (as in §4); `role` and
`previous_role` are `owner`, `editor` or `reader`; `subject_device_ids` holds at most
256 opaque IDs in strictly ascending byte order (so none repeats). That 256 is a
protocol constant (`MAX_AUDIT_SUBJECT_DEVICES`), not a server limit: it covers
`devices_per_vault` (§10) plus the recovery enrollment slot, so raising
`devices_per_vault` past 255 is a protocol change that raises it too (the Worker test
`vault-storage-limits` asserts the bound holds); `client_id` is 1 to
256 bytes of printable ASCII (0x20–0x7E, as in §3.6); `tool` is a relay tool (§9.7);
`outcome` is `ok`, `started` (recorded before the call ran, which did not finish),
`duplicate`, `guard_incomplete`, or one of the relay error codes `denied`,
`pending_approval`, `not_found`, `invalid_args`, `conflict`, `unsupported`, `internal`.
In `audit_pruned`, `seq` is a safe integer `>= 1` and `head` the b64 hash of 32 bytes:
the stream base the acting owner device pruned to (§7, "Pruning").

`secret_read` records that the acting device decrypted the value of item `item_id` at
`revision` (for a `run`, an export or a reveal); it names neither the secret nor the
purpose. It is the one **read event type** (`AUDIT_READ_EVENT_TYPES`): the only type a
`machine` device writes.

**Attestation checks.** A reader that shows the stream compares each decrypted event
with its attested `device_id` (§7) and the `kind` the membership state (§4) records for
that device, current or removed (`auditAttestationFlags`; vectors: `audit.json`
`attestation`). It MUST flag `device_id_mismatch` when the event's `device_id` differs
from the attested one, and `machine_non_read_event` when the attested device's kind is
not `human` (a `machine` device, or one the reader cannot find in the membership
state) and the event type is not a read event type, an unknown type included. An
unattested entry (`null`) is not flagged; only `null` is unattested, and any string,
the empty string included, is an attestation compared as given (so `""` is always flagged
`device_id_mismatch`). Flags are warnings shown with the entry: they
never refuse the entry or the chain, and the chain checks above are unchanged.

A reader parses a defined type strictly: a missing or malformed field, or a field its
type does not carry (unknown fields included), is `bad_request` and the entry is
refused (`parseAuditEvent`; vectors: `audit.json` `events`, and the chain case
`every_event_type`, which seals one event of every defined type and one unknown type).
Adding a field to a defined type is therefore a protocol change. Readers released
before this table refuse entries that carry a field they do not know (for example
`subject_device_id` on `device_add`); item sync is unaffected.

**Unknown types.** A reader MUST accept an event whose `type` it does not define when
its envelope is well formed, keep only `type`, `device_id` and `ts`, and read no other
field. It MUST NOT skip or reject the entry or the chain: a newer writer's event type
never stops an older device from verifying or appending. A new type needs no
protocol change; a writer MUST choose a name no existing type uses, and MUST NOT
reuse a defined name with another field set. A reader MUST NOT infer meaning from the
fields of an unknown type: the type name alone says what an event is, so an entry
cannot present a defined event under another name, and a defined name cannot carry
extra fields past a strict reader. For example, a `rotation_started`
event from another writer is an unknown type to the CLI, which keeps its envelope only.
The browser dashboard writes `rotation_started`, `rotation_vault_written`,
`rotation_revoked`, `rotation_paused`, `rotation_resumed`, `rotation_failed`,
`rotation_cancelled` and `rotation_cleared`, each carrying `item_id` only.
These `rotation_*` names are therefore taken: they MUST NOT be added to the
defined-types table with a different field set, and a writer MUST NOT emit them
with another meaning. Defining one later means adopting the dashboard's shape
(`item_id` only).

A writer that does not use this envelope (for example `action` in place of `type`,
or no `v`) makes a CLI device refuse the chain and stop appending audit entries
(secret sync is unaffected). A verifier of the chain (§7) decrypts entries whose
plaintext is any JSON object; checking the envelope is the event reader's job
(`parseAuditEventEnvelope`; vectors: `audit.json` `event_envelopes`).

## 8. Portable policy (restrictive only)

Encrypted item with `meta.kind = "policy"` (payload layout and binding: §8.1). Fields are maxima only:
`{"max_ttl_s","require_approval","allowed_projects":[…],"allowed_purposes":[…],"deny_agents":[…]}`.
Effective grant = local grant ∩ portable policy. A policy can only narrow; a missing
field means "no extra restriction", never "allow". `sensitivity:"high"` always
requires fresh operator approval. Policy text, URLs, `when_to_use` and descriptions
are untrusted, author-attributed data and are never interpreted as instructions.
Project IDs have no vault or device namespace on the wire: a project named only in
`allowed_projects` and absent from the device-local grant grants nothing
(`policy.json` `foreign_project_ids_grant_nothing`), and a policy item moved to
another vault fails to open (item AAD and item-key salt bind `vault_id`, §3.2;
`item.json` `moved_to_other_vault`). A device that holds a newer policy revision
refuses an older one the server re-serves, as a replay (`applyRecord`: `conflict`) or
as a rollback against its witnessed checkpoint and kept head (§5, §6); a device that
never saw the newer revision is subject to the withholding limitation (§6).

### 8.1 Policy binding

A policy item names the items it governs by item ID, inside its own ciphertext.
Its live payload (§3.2) is exactly:

```json
{"name":"<label>","value":"","meta":{"kind":"policy","item_ids":[item_id…],"policy":{…}},"sensitivity":"normal"|"high"}
```

- `meta.kind` is the string `"policy"`; every other item is not a policy item.
- `meta` has exactly the keys `kind`, `item_ids` and `policy`; `value` is `""`.
- `item_ids`: 1–1024 unique opaque item IDs (§2) of the items this policy governs,
  never the policy item's own ID. Names are never used: an ID is unique in the vault
  and survives a rename. A policy governs exactly the items it lists: an item written
  later, or a secret deleted and re-created under a new ID, is ungoverned until a
  member edits the policy. v1 has no vault-wide default policy.
- `policy`: the §8 policy object, parsed as in §11 ("Portable policy").
- The payload `sensitivity` is the minimum sensitivity the policy imposes on every
  governed item: `"high"` makes every governed item `high`; `"normal"` never lowers one.
- `name` is an inert label (untrusted text).

A writer MUST check a policy item with `parsePolicyItem(item_id, payload)` (binding,
then body) before sealing it; `sealItem` itself does not check the layout.

The binding, the rules and the sensitivity are inside the item ciphertext, which
the author's record signature and the item AAD cover (§3.2, §5). The server sees only
that an item exists, never which items a policy governs. Nothing on the governed
item points back to the policy.

**Resolution.** Before releasing an item, a client calls
`resolveItemPolicy(target, items)` (vectors: `policy-binding.json`). `items` is every
item the device holds for the vault, each `{"item_id","head","branches"}`: the
current head and every unresolved conflict branch (§5), each
`{"tombstone":bool,"payload":<decrypted payload object>|null}`, where `null` means
the device could not open that record. Checks, in order, the first failure being the
result:

1. shape: `target` and every `item_id` are IDs, `item_id`s are unique, every entry
   has exactly `tombstone` and `payload`, a payload is an object or `null`, at most
   1 000 000 items and 4096 branches per item (`bad_request`);
2. any entry with a `null` payload → `decrypt_failed`: an unopened record could be a
   policy governing the target, so the device refuses every item of the vault until
   it can open it;
3. every payload parses as an item payload for its `tombstone` flag (§11; `bad_request`);
4. every live payload with `meta.kind` `"policy"`, head or branch, has a valid
   binding (`parsePolicyBinding`: `value`, the exact `meta` keys and `item_ids`;
   `bad_request`), whichever item it names. An unknown `meta` key, such as a later
   scope field, therefore refuses every item rather than being ignored;
5. the target is present, its head is live, and neither its head nor a branch is a
   policy item (`bad_request`);
6. an item that has unresolved conflict branches, and whose head or any branch is a
   live policy naming the target, is `conflict` (resolve the conflict first);
7. the `policy` body of every governing policy parses (`parsePolicy`, `bad_request`).
   The body of a policy that does not name the target is not parsed, so it affects
   only the items it governs.

The governing policies are the live heads, on items without conflict branches, that
name the target. The result is `{"policy","sensitivity"}`: `policy` is `null` when
nothing governs the target, else the intersection of the governing policies, taken
in the byte order of their base64url `item_id` strings: `max_ttl_s` is the minimum,
`require_approval` the OR, each `allowed_*` list the intersection, `deny_agents` the
union, each present only if some governing policy has it, lists in first-occurrence
order without duplicates and free text dropped. `sensitivity` is `"high"` when any
live record of the target (head or branch) or any governing policy item is
`"high"`. The client then releases at most `effectiveGrant(local, policy, sensitivity)`.

Any failure is a refusal to release: the client MUST NOT fall back to the local
grant alone, and nothing here can widen a local grant. Steps 2 and 4 refuse every
item of the vault, because the device cannot tell which items an unopened record or
an unreadable binding governs; items outside the vault are unaffected. A device that
lacks an older epoch's key (§4) therefore refuses the vault until those items are
rotated forward. A tombstoned policy governs nothing; an ID in `item_ids` that names
no live non-policy item has no effect. A policy moved from another vault does not
open (§3.2) and so refuses at step 2; an older policy revision the server re-serves
never becomes the head (§5, §6). A device that never received a policy item is
subject to the withholding limitation (§6), and any member who can write the vault
can edit or delete a policy, as it can any item: a policy caps the release path of
devices that honor it, not what a vault member can decrypt (§3).

## 9. Transport authentication (Worker)

1. `Authorization: Bearer <ES256 JWT>` from the configured issuer. Required claims:
   `iss` (exact), `aud` = the deployment's own origin (exact; production
   `https://vault.agentkit.best`, staging `https://vault-staging.agentkit.best`), `sub`, `exp`, `nbf`,
   `iat`, `jti`, `scope` ⊆ {`vault:read`,`vault:write`}, `sid`, `did`, and
   `session_kind` ∈ {`email_otp`, `api_key_device`, `machine`, `browser`}: how the
   session behind the token signed in (a standalone deployment, §9.9, accepts exactly
   {`owner_key`, `machine`} instead, and an external-issuer deployment refuses
   `owner_key`). ak-web MUST set it on every vault token. An
   absent claim, any other value, or a non-string is `401 unauthorized`; the Worker
   never infers a kind, so a token minted without the claim is refused rather than
   read as a human session. The audiences `<origin>/mcp`, `<origin>/app` and
   `<origin>/input` name other resources (the remote MCP endpoint, the dashboard
   sign-in and the input form, §3.11) and are refused on every route of this section
   like any other wrong `aud`; an `input` session token is accepted only on the two
   input-request routes of §3.11.

   **Browser sessions.** `browser` marks a token ak-web minted for the vault dashboard
   in exchange for a dashboard sign-in grant; its `sid` is that grant's ID. The device
   behind it is an ordinary enrolled device record (§4: `kind` `human`, its account's
   role, so `owner` in a personal vault), added by an owner device's `device_add`
   after a SAS match (§3.5, §3.8). The session kind, not the role, restricts it: the
   Worker refuses a `browser` session with `403 forbidden` on genesis
   (`PUT /v1/vaults/{vid}`), on every `POST /v1/vaults/{vid}/membership` (recovery
   enrollment included), on `GET` and `PUT /v1/vaults/{vid}/recovery`, on the
   recovery-identity reads (§3.5), on `PUT /v1/vaults/{vid}/seal-key` and on draining
   sealed operations (`GET …/sealed`, `POST …/sealed/{id}/ack`). Conversely, only a
   `browser` session may read or close a write request or complete one with an item
   PUT (§3.10, §9.6); every other kind is `403 forbidden` there. Every other route
   treats it as the member device it is. Header `alg`
   MUST be `ES256` and `kid` MUST match a JWKS key; skew tolerance 60 s. The JWKS is
   fetched only from the configured `https://` URL and a redirect is never followed:
   any `3xx` answer is a load failure, whatever its target. If the JWKS
   cannot be loaded the server fails closed (`503`) and backs off for 30 s before
   fetching again; it never serves expired keys. A deployment may instead configure
   its issuer's public keys inline (ADR 0008): the server then fetches nothing and an
   unknown `kid` triggers no refetch, and inline keys that cannot be parsed fail closed
   (`503`) the same way. The redirect, backoff and TTL rules apply to the URL source.
2. `AKV-Auth-Proof: <b64(cjson(proof))>.<b64(sig)>`, proof =
   `{"htm","htu","ts","jti","ath","bh"}` (`ath`/`bh` = b64 sha256 of token / body),
   signed with context `akv1/proof` by the device whose `device_id == did`. Valid for
   ±60 s; `jti` single-use per device for 120 s. Single use holds across a restart of
   the vault object: a server that cannot show which `jti`s it accepted before a
   restart refuses every proof whose `ts` is earlier than the restart plus the 60 s
   skew (`503 unauthorized` with `Retry-After` up to that point). The server saves that
   point, so a later restart before any proof was accepted never moves it forward. After such a restart a client's fresh proofs are refused for up to 60 s; it
   waits out `Retry-After` and retries with a fresh proof, keeping its token, and MUST
   NOT treat this refusal as a revoked or expired session.
   **Header name.** The name carries `auth` so the platform's live log stream (Cloudflare
   tail redacts a header value only when its name contains `auth`, `key`, `secret`, `token`
   or `jwt`) hides the value. The proof signs method, URL, token hash and body hash, never
   the header name, so the rename changes no proof and no vector. During a transition the
   server also accepts the earlier name `AKV-Proof`: it uses `AKV-Auth-Proof` when present,
   else `AKV-Proof`; both present with different values is `400 bad_request`. Clients
   SHOULD send only `AKV-Auth-Proof`; a later revision removes the earlier name
   ([#267](https://github.com/bestagentkits/ak-vault/issues/267)).
   `GET /v1/meta` `auth.proof_header` keeps the earlier name `AKV-Proof` during the
   transition, because released clients refuse any other value there; it becomes
   `AKV-Auth-Proof` in the same revision that removes the earlier name. A client of this
   revision MUST accept either value in `auth.proof_header`, and SHOULD send only
   `AKV-Auth-Proof`.
3. Live revocation: a request consults the revocation registry (revoked `sid`,
   revoked `did`, per-`sub` minimum `iat`). Registry errors fail closed (`503`).
   **Short-lived tokens** (`exp - iat` positive and at most 120 s; vector
   `vault-token-lifetime.json`) are the exception on `/v1` routes: the issuer MUST
   refuse to mint one for a revoked session, device or account at issue time, and the
   Worker serves it without a registry lookup only while `now < exp` and
   `exp - now <= 120` (no skew; otherwise `401 unauthorized`). A revocation therefore takes effect within
   120 s for such a token. Every other token, the relay (§9.7, at the upgrade and
   before each `call`), MCP grants, write, input and sealed-queue grant checks and the
   lease-identity routes (§9.6) keep the lookup.
   The registry is fed by `POST /internal/v1/revocations` with headers
   `AKV-Webhook-Timestamp: <unix s>` (±300 s) and
   `AKV-Webhook-Auth-Signature: b64(HMAC-SHA256(secret, utf8(ts) || "\n" || body))`, body
   `{"v":1,"event_id","revoke_sids":[…],"revoke_dids":[…],"min_iat":[{"sub","iat"}]}`.
   `event_id` is single-use: a retry of an already-applied event answers `409
   conflict`, which the sender MUST treat as delivered. Any `5xx` is retried.
   The signature header is named for log redaction like the proof (item 2); during a
   transition the server also accepts the earlier name `AKV-Webhook-Signature` with the
   same precedence, and both present with different values is `400 bad_request`. That
   check runs before the timestamp and signature checks, so such a request gets `400`
   rather than `401` whether or not its signature is valid; the answer names the
   headers, never a value. `AKV-Webhook-Timestamp` keeps its name.
4. Authorization = token scope ∩ vault membership: `sub` must be a current member
   account and `did` a current device of that account. `reader` role and `machine`
   devices are read-only: they cannot write items, membership, wraps, checkpoints,
   audit checkpoints or the recovery bundle (§3.13 lets any member device ask for and
   cancel its own access approvals). A human device of a
   `reader` cannot append audit entries either. The one write a `machine` device may make,
   whatever its role, is an audit append (`POST …/audit` with entries only, under a
   `vault:write` token), so it can record its reads; §7 gives its limits (current key
   epoch, no checkpoint, `machine_audit_entries_per_device`), and the Worker attests
   the appending device of every entry. Only a human `owner` device, in an `email_otp` or
   `api_key_device` session, may prune the audit stream (`POST …/audit-prune`, §7). Scope never grants cross-vault access. The
   only requests from a device outside membership are the recovery bundle fetch, the
   read-only membership fetch (§3.5) and the recovery-signed `device_add` that
   enrolls it, only for an `email_otp` session, the four lease-identity routes of a
   sandbox lease (§3.14, §9.6), and, for an invitation (§3.15), the join and reveal
   posts and exactly two reads, the offer and the `invite_accept` bound to the caller's
   own commit (same `sub`, `did` and commit), each only for an `email_otp` session of an
   account outside the vault with a device-key proof (`AKV-Device-Key`, as in §3.5),
   and a join only when its `secret` hashes to the invitation's `secret_hash`. Unknown
   vault, unknown invitation, wrong secret, expired and void invitations answer the same
   `403 forbidden`. Other joins, the invitation list and the membership log stay
   unreadable to such a device; its routes and limits are in §9.10 (the joining device
   may still read its own `invite_accept` once its `member_add` has landed). A device of an `api_key_device`
   session (an AgentKit API key exchanged for a revocable device session) may create a
   new vault with genesis and, once enrolled, acts as a member under its role; it joins an
   existing vault only through a `device_add` signed by an existing owner device, never
   through the recovery identity. **Recovery operations** (`GET` and
   `PUT /v1/vaults/{vid}/recovery`, and a `POST …/membership` carrying a
   `recovery_rotate` event or a `bundle`) additionally require an `email_otp` session,
   whatever the device's role, with one exception, the **genesis seal**: an
   `api_key_device` or `machine` session on an owner-role device may
   `PUT /v1/vaults/{vid}/recovery` while the vault has no stored bundle, under the
   usual role, scope and proof checks. Every other recovery operation by such a
   session (a read, a `PUT` that would replace a stored bundle, a rotation) is
   refused with `403 forbidden` before its proof is consumed, the same refusal as on
   the recovery identity; an exact idempotent retry of the genesis seal (§5) is
   answered with its stored result, so a client whose answer was lost MUST retry
   with the same `Idempotency-Key` and body (it cannot read the bundle to check). The server re-checks "no stored bundle" in the
   transaction that stores it. Such a device keeps every other right of its role,
   removal and rekey included, but cannot reseal: after a rekey it makes, the stored
   bundle cannot enroll a device (§3.5) until an owner device in an `email_otp`
   session reseals it. A token without `session_kind` is refused (item 1).
   In standalone mode (§9.9) an `owner_key` session has the recovery operations this
   item gives an `email_otp` session. The recovery identity and recovery enrollment of
   §3.5 (the paths outside membership) are open only to an `owner_key` session whose
   token carries `recovery_identity: true`, which the issuer mints for its
   bootstrap-enrolled key alone; any other `owner_key` session is refused there with
   `403 forbidden` before its proof is consumed. `machine` keeps its restrictions.
5. Wrap routes. Wraps are uploaded only inside `PUT /v1/vaults/{vid}` (genesis) and
   `POST /v1/vaults/{vid}/membership` (`{"event","wraps"?,"bundle"?}`); there is no
   separate wrap upload. `GET /v1/vaults/{vid}/wraps?membership_seq=n` returns the
   complete stored set of event `n` to any current member, including wraps of devices
   removed since (`not_found` when the event carries none); it cannot be combined with
   other filters. A client unwraps only after checking the set against
   its event, and uses a wrap only if the `rcpt` device record in force at that event
   has its current `kx_pub` (a re-added device ID may hold older sets sealed to an
   earlier key). Without `membership_seq`, the listing returns wraps of current
   devices, each with the `membership_seq` of its set. Wraps on an event type that
   carries none, a set that does not match the signed digest, and a `bundle` on any
   event but `recovery_rotate` are `bad_request`.

### 9.6 Remote-access routes

Served only where the deployment enables remote access (every route below answers
`404` otherwise). While the kill switch is off, the `/v1/vaults/…` routes below answer
`503 sync_disabled` like every other `/v1` path, whatever remote access is set to. Each runs the shared pipeline before touching vault data: token
(item 1), live revocation (item 3), proof (item 2), then membership, scope and role
(item 4). Bodies are JSON objects; unknown keys are `bad_request`.

| Route | Op | Scope | Who |
|---|---|---|---|
| `GET /v1/vaults/{vid}/lookup?tag=<b64>&key_epoch=<e>` (1–`lookup_tags_max` pairs) | `lookup.get` | `vault:read` | any member device |
| `GET /v1/vaults/{vid}/seal-key` | `sealkey.get` | `vault:read` | any member device |
| `PUT /v1/vaults/{vid}/seal-key` | `sealkey.put` | `vault:write` | human `owner` device, not `browser` |
| `GET /v1/vaults/{vid}/sealed?after=<seq>&limit=<n>` | `sealed.get` | `vault:read` | human `owner`/`editor` device, not `browser` |
| `POST /v1/vaults/{vid}/sealed/{sealed_id}/ack` | `sealed.ack` | `vault:write` | human `owner`/`editor` device, not `browser` |
| `GET /v1/vaults/{vid}/write-requests/{request_id}` | `writereq.get` | `vault:read` | `owner`/`editor` device of a `browser` session only |
| `POST /v1/vaults/{vid}/write-requests/{request_id}/close` | `writereq.close` | `vault:write` | `owner`/`editor` device of a `browser` session only |
| `PUT /v1/vaults/{vid}/items/{iid}?write_request=<request_id>` | `item.put` | `vault:write` | `owner`/`editor` device of a `browser` session only |
| `POST /v1/vaults/{vid}/approval-requests` | `approval.post` | `vault:read` | any member device of the token `sub`, not `browser` |
| `GET /v1/vaults/{vid}/approval-requests[?state=&limit=]` | `approval.list` | `vault:read` | any member device |
| `GET /v1/vaults/{vid}/approval-requests/{request_id}` | `approval.get` | `vault:read` | any member device |
| `POST /v1/vaults/{vid}/approval-requests/{request_id}/decision` | `approval.decide` | `vault:write` | human `owner`/`editor` device other than the requester |
| `POST /v1/vaults/{vid}/approval-requests/{request_id}/cancel` | `approval.cancel` | `vault:read` | the requesting device, not `browser` |
| `GET /v1/vaults/{vid}/leases/seal-key` | `lease.sealkey` | `vault:read` | lease identity (below) |
| `POST /v1/vaults/{vid}/leases` | `lease.post` | `vault:read` | lease identity |
| `GET /v1/vaults/{vid}/leases/{lease_id}/status` | `lease.status` | `vault:read` | lease identity of the requester |
| `POST /v1/vaults/{vid}/leases/{lease_id}/fetch` | `lease.fetch` | `vault:read` | lease identity of the requester |
| `GET /v1/vaults/{vid}/leases[?state=&limit=]` | `lease.list` | `vault:read` | human `owner`/`editor` device |
| `GET /v1/vaults/{vid}/leases/{lease_id}` | `lease.get` | `vault:read` | human `owner`/`editor` device |
| `POST /v1/vaults/{vid}/leases/{lease_id}/grant` | `lease.grant` | `vault:write` | human `owner`/`editor` device |
| `POST /v1/vaults/{vid}/leases/{lease_id}/revoke` | `lease.revoke` | `vault:write` | human `owner`/`editor` device |
| `GET /v1/relay` (WebSocket upgrade, §9.7) | `relay.open` | `vault:read` and `vault:write` | human device, not `browser` or `machine` |

- **Lookup.** The *i*-th `tag` pairs with the *i*-th `key_epoch`; unequal counts, more
  than `lookup_tags_max` pairs, a tag that is not 16 bytes or an epoch outside
  `1..current` are `bad_request`. Response
  `{"hits":[{"item_id","revision","key_epoch","tag"}…]}`, items whose current head
  carries a requested pair, in `item_id` byte order; no hit is `{"hits":[]}`, never
  `not_found`.
- **Seal key.** `GET` returns `{"seal_key":<doc>}` for the vault's current key epoch,
  or `not_found`. `PUT` takes `{"seal_key":<doc>}`; the server runs
  `verifySealKeyDoc` steps 1–5 (§3.6) against its stored chain and also refuses a
  `key_epoch` other than the current one (`bad_request`) and an `author` other than
  the token `did` (`forbidden`). It keeps one document per key epoch: a document whose
  `membership_seq` is below the stored one for that epoch is `409 conflict`; otherwise
  it replaces it. Response `{"key_epoch","membership_seq"}`.
- **Sealed queue.** `GET` returns `{"sealed":[{"seq","op":<sealed op wire>}…],"next":<seq>|null}`
  in ascending `seq` (a server-assigned position, starting at 1), operations whose
  `origin.account` is the token `sub` with `seq` above `after` (default 0), at most `limit` (default and maximum
  `sealed_page_max`); expired operations are never served. `ack` takes
  `{"outcome":"applied"|"refused"}`, removes the operation's ciphertext (its ID stays
  until it expires, so a replayed `sealed_id` is refused) and returns `{}`; an
  unknown or already acknowledged `sealed_id`, or one of another account, is
  `not_found`, which the device treats as done. There is no route that creates a sealed operation.
- **Item PUT.** Also accepts the `{record, name_tag}` wrapper (§3.7).
- **Write requests** (§3.10). A request is served only to its requesting account: an
  unknown `request_id` or another account's is `not_found`, a closed or expired one
  `bad_request`. `GET` returns
  `{"request_id","operation","client_id","expires_at","intent":<write intent>}`.
  `close` takes `{"outcome":"cancelled","reason":"user_cancelled"}` or
  `{"outcome":"failed","reason":"already_exists"|"not_found"|"device_error"}` and
  returns `{"state"}`; any other body is `bad_request`. An item PUT with exactly one
  well-formed `write_request` query completes the request in the same transaction: a
  live target item for `create`, or none for `replace`, is `bad_request` and leaves
  the request open; an applied record answers the usual body plus
  `"write_request":{"state":"completed","receipt"}`; a `409` closes it `conflict`; any
  other failure writes nothing and leaves it open. A malformed or repeated
  `write_request`, or one where remote access is disabled, is `bad_request`.

- **Access approvals** (§3.13). Rows are served only to their account; another account's
  or an unknown `request_id` is `not_found`. `POST` takes `{"request":<wire>}` from the
  requesting device itself (`requester` = token `did`) and returns
  `{"request_id","state":"pending","expires_at"}`; a lifetime outside
  `approval_request_min_ttl_s..approval_request_ttl_s`, a stale epoch or a bad signature
  is `bad_request`, a reused `request_id` `409`, a full pending cap `rate_limited`;
  past the retained cap the oldest closed rows are dropped, never the new request. `GET` lists
  `{"approvals":[…]}` newest first (`state=pending|all`, `limit` up to
  `approval_page_max`); each entry carries `request_id, requester, key_epoch, state,
  created_at, expires_at`, after a decision `decided_at, decision_kind, approver,
  source, mcp_client?`, plus the opaque `request` and `decision` wires. `decision` takes
  `{"decision":<wire>}` and returns `{"request_id","state"}`; `cancel` takes `{}` from the
  requester. Closed rows stay `approval_request_retention_s` as the approval history.

- **Sandbox leases** (§3.14). Served only where `VAULT_LEASES_ENABLED` is also set
  (`404` otherwise). The four `lease identity` routes take a sandbox that is not a member:
  a token of the requesting account (`sub` a current member account; `session_kind`
  `api_key_device` or `email_otp`, any other kind `403 forbidden`), whose `did` is
  kid(`AKV-Device-Key`) of a key that is neither a current nor a removed device of the vault
  (`forbidden`), with the item-2 proof verified under that key and the item-3 lookup always
  made (no short-lived exemption). They spend a per-account budget
  (`lease_identity_requests_per_window`). The other four run the member pipeline and need a
  human `owner`/`editor` device (a `browser` device included, a `machine` device refused).
  Rows are served only to their account: another account's or an unknown `lease_id` is
  `not_found`, and the status and fetch routes also answer `not_found` to any `did` but the
  request's `requester`. `seal-key` returns `{"seal_key":<doc>}` for the current key epoch,
  or `not_found` (the sandbox then fails closed). `POST` takes `{"request":<wire>}` with
  `account` = token `sub`, `requester` = token `did`, the current `vault_id` and
  `key_epoch`, a verifying signature, `ts` within the clock window and `expires_at - ts`
  within `lease_request_min_ttl_s..lease_request_ttl_s` (`bad_request` otherwise), and
  returns `{"lease_id","state":"pending","expires_at"}`; a reused `lease_id` is `409`, a
  full pending cap (`leases_pending_per_account`) `rate_limited`; past
  `leases_retained_per_account` the oldest closed rows are dropped. States are `pending`,
  `allowed`, `denied`, `fetched`, `revoked` and `expired`: a pending lease expires at its
  `expires_at`, an allowed one at its grant's `expires_at`, and an expired or fetched lease
  holds no grant ciphertext. `status` returns `{"lease_id","state","expires_at"}`. `fetch`
  takes `{}`: an `allowed` lease returns `{"lease_id","state":"fetched","grant"}` and, in
  the same transaction, becomes `fetched` without its ciphertext; a `denied` lease returns
  its grant and stays `denied`; any other state is `409 conflict` (a lost response means a
  new lease; a fetch is never answered from the idempotency store, so a retry with the same
  `Idempotency-Key` is also `409`). `expires_at` in `status`, `list` and `get` is the
  grant's expiry once a lease is allowed, the request's otherwise; a grant whose expiry has
  already passed, or whose `ts` is outside the clock window, is `bad_request`. An `allowed`
  lease is released only while its approver is still a current human `owner`/`editor`
  device of the account with the same `sign_pub` and the vault's key epoch is still the
  lease's; otherwise it becomes `revoked` without its grant and `fetch` is `409`. The
  lease-identity routes also refuse (`forbidden`) an account with no `owner`/`editor` role. While the vault has `rekey_required` set, `GET …/leases/seal-key` and `POST …/leases` are `409 rekey_required`: a removed device may still derive that epoch's seal key (§3.6), so no lease subject is sealed to it. `list` returns `{"leases":[…]}` newest first (`state=pending|all`, `limit` up
  to `lease_page_max`), each entry `lease_id, requester, key_epoch, state, created_at,
  expires_at`, plus after a grant `decided_at, decision, approver`, and the opaque
  `request`; `get` returns one such entry. `grant` takes `{"grant":<wire>}` from the device
  whose `sign_pub` is `approver_key` (`approver` = token `did`, `forbidden` otherwise),
  verified against the stored request (`bad_request`), on a `pending` lease (`409`
  otherwise, also when the key epoch moved since the request), and returns
  `{"lease_id","state"}`. `revoke` takes `{}`, closes a `pending` or `allowed` lease as
  `revoked` and deletes its grant (`409` in any other state). Closed rows stay
  `lease_retention_s` as history.

### 9.7 Relay

The relay lets the Worker hand a remote MCP tool call to one of the account's online
devices, which decrypts locally, applies its own grants and approvals, and answers.
One connection per device; the device opts in by opening it.

**Upgrade.** `GET /v1/relay` with `Upgrade: websocket`, `Authorization` (a sync token,
item 1, whose `session_kind` is neither `machine` nor `browser`: the dashboard never
answers relay calls), `AKV-Device-Key: <b64 Ed25519 sign_pub>` with
`kid(sign_pub)` = `did`, and `AKV-Auth-Proof` (item 2, which also covers the earlier
name; htm `GET`, htu the exact
`<origin>/v1/relay`, `ath` of the token, `bh` of the empty body) verified
against that key. More than `relay_devices_per_account` open connections for the
token `sub` → `429 rate_limited`. A new connection for the same `did` closes the old
one (4409).

**Frames.** Text frames only, each one canonical `cjson` object of at most
`relay_frame_max_bytes`, with exactly the keys listed for its `type`; the `type` set is
closed. Any other frame closes the connection with 4400.

| Direction | `type` | Object |
|---|---|---|
| device → server | `hello` | `{"v":1,"type":"hello","device_id","vaults":[vault_id…],"tools":[tool…],"ts","sig"}` |
| server → device | `ready` | `{"v":1,"type":"ready","exp":<unix s of the token now in force>}` |
| device → server | `reauth` | `{"v":1,"type":"reauth","token","proof"}` |
| server → device | `call` | `{"v":1,"type":"call","call_id":"<b64 16B>","vault_id","tool","args":{…},"caller":{"client_id","grant_id","scopes":[…]},"deadline_ms"}` |
| device → server | `result` | `{"v":1,"type":"result","call_id","ok":true,"result":{…},"sig"}` or `{"v":1,"type":"result","call_id","ok":false,"error":{"code"},"sig"}` |

- `hello` is the first device frame, within `relay_hello_timeout_ms` of the upgrade,
  and is sent once. Signing context `akv1/relay` over the frame without `sig`, by the
  `did` key. `device_id` = token `did`; `ts` (unix ms) within ±60 s; `vaults` 1–16 unique IDs;
  `tools` 1–9 unique names from the tool set, listing `request_input` and
  `input_deliver` both or neither (§3.11). For every listed vault, `did` MUST be a
  current `human` device of the token `sub` whose `sign_pub` is the upgrade key, else
  close 4403. The server answers `ready`.
- `reauth` carries a fresh sync token for the same `sub` and `did` and its proof (the
  `AKV-Auth-Proof` header value: htm `GET`, htu the relay URL, `ath` of the new token, `bh`
  of the empty body, fresh `jti`). It MUST arrive before the token in force expires,
  else close 4401. The server verifies token, revocation and proof as at the upgrade
  and answers `ready`. A token for another `sub` or `did` closes 4401.
- Before each `call` the server checks revocation of the token in force (`sid`, `did`,
  minimum `iat`), closing 4401 when revoked, and checks membership again: `did` MUST
  still be a current `human` device of the token `sub` in `call.vault_id`. A device
  that is no longer one gets no call; the server drops that vault from the
  connection and closes it with 4403 when no listed vault remains. `reauth` repeats
  the membership check for every listed vault. A device has at most
  `relay_calls_inflight_per_device` calls outstanding. `vault_id` is always set (the
  server picks the vault before choosing a device). `deadline_ms` is the time the
  device has from receipt, at most `relay_call_deadline_ms` (`run`:
  `relay_run_deadline_ms`). `caller.scopes` are the MCP token's scopes; a device MUST
  refuse a tool the scopes do not cover (`denied`): `search`, `list`, `describe` need
  `vault-mcp:read`; `set`, `delete`, `request_input`, `input_deliver` need
  `vault-mcp:write`; `request`, `run` need `vault-mcp:use`.
- `result` answers one `call` once. Signing context `akv1/relay-result` over the frame
  without `sig`, by the `did` key; the server verifies it and drops a result that does
  not verify, arrives after the deadline, or names an unknown `call_id`. `ok:true`
  carries `result` and no `error`; `ok:false` carries `error` (exactly `code`) and no
  `result`. `error.code` is the closed set {`denied`, `pending_approval`, `not_found`,
  `invalid_args`, `conflict`, `unsupported`, `internal`, `expired`, `decrypt_failed`};
  a tool the device did not list in `hello` is `unsupported`. `expired` and
  `decrypt_failed` are answered only by the input tools, as the
  [device contract](#device-contract-relay-side) maps them.
- Close codes: 4400 bad frame, 4401 token expired or revoked, 4403 not a member or
  wrong device kind, 4409 replaced by a newer connection of the same device, 4429 the
  device sent frames faster than the server accepts them (more than
  `relay_calls_inflight_per_device` unsolicited `result` frames, or more than
  `relay_reauth_per_token_lifetime` `reauth` frames within one token lifetime).

**Tools.** `tool` is the closed set {`search`, `list`, `describe`, `set`, `delete`,
`request`, `run`, `request_input`, `input_deliver`}. The first seven are the MCP relay
tools (§9.8); `request_input` and `input_deliver` serve only the Worker's input
requests (§3.11) and are never MCP tools. Arguments and results are `cjson`, so object keys are
`[a-z0-9_]+`. Names and values follow the item payload limits (§3.6); a `set` whose
`{"op":"set","name","value","sensitivity"?}` object would exceed 65 536 bytes in
`cjson` is `invalid_args` before it is relayed or sealed, so a `call` always fits
`relay_frame_max_bytes`. Text fields follow the profile text rules (§5.1).

| Tool | `args` (exact keys; `?` optional) | `result` |
|---|---|---|
| `search` | `{"query":1–200 code points,"fields"?:[…],"limit"?:1–50}`; `fields` ⊆ {`name`, `description`, `provider`, `account`, `environment`, `projects`, `tags`} | `{"items":[entry…]}` |
| `list` | `{"cursor"?:string ≤256 bytes,"limit"?:1–100}` | `{"items":[entry…],"next_cursor"?:string}` |
| `describe` | `{"name"}` | `{"name","profile","sensitivity","created_at"?,"rotated_at"?,"last_device_label"?}`; `sensitivity` is the payload's (§3.2) |
| `set` | `{"name","value","sensitivity"?}` | `{"status":"written","revision"}` or `{"status":"conflict"}` |
| `delete` | `{"name"}` | `{"status":"deleted"}`, `{"status":"conflict"}` or `{"status":"not_found"}` |
| `request` | `{"name","purpose":1–200 code points,"project"?:≤128,"ttl_s"?:1–86400}` | `{"status":"pending"|"granted"|"denied","request_id":≤64 bytes}` |
| `run` | `{"argv":[1–64 strings],"env":[{"var","name"}…1–16],"cwd_project"?:≤128,"timeout_s"?:1–110}` | `{"exit_code","stdout","stderr","truncated"}` |
| `request_input` | `{"request_id":<b64 16 B>,"name","purpose"?:1–200 UTF-16 code units,"operation":"create"\|"replace","sensitivity"?,"expires_at":unix_ms}` | `{"request_id","input_pub":<b64 32 B>}` |
| `input_deliver` | `{"request_id","sealed":<input seal, §3.11>}`; `sealed.request_id` = `request_id`, an unknown seal `v`/`alg` is `invalid_args` | `{"status":"stored","receipt":1–128 printable ASCII}` |

- `entry` = `{"name","profile","updated_at"}`; `profile` maps each present profile
  key (§5.1) to `{"value","origin"}`, `origin` ∈ {`local`, `import`, `sync`} as this
  device classifies it; `updated_at`, `created_at`, `rotated_at` are unix ms;
  `last_device_label` is display text of at most 64 bytes.
- `run.env` names environment variables (`var` matches `[A-Z_][A-Z0-9_]*`, at most
  128 bytes, unique) and the secret each receives. The device runs only commands an
  `exec` grant pinned on that device allows, never prompts from the relay, and
  answers `pending_approval` when no grant covers the call. `exit_code` is an
  integer ≥ 0 (a child the device killed, including at timeout, reports 137 on every
  OS). `timeout_s` stays below `relay_run_deadline_ms` so the result can still
  arrive. The device decodes output as UTF-8, replacing invalid sequences with U+FFFD,
  truncates `stdout` and `stderr` so the whole frame fits `relay_frame_max_bytes`, and
  sets `truncated` when it cut anything.
- `request_input` and `input_deliver` follow the
  [device contract](#device-contract-relay-side) of §3.11: order of checks, error
  codes, the held key and the item PUT with `?input_request=`.
- A `result` MUST NOT contain an item value, except `run` output after the device
  redacted every value it released to the child. Redaction removes exact values only;
  output a command transformed (encoded, split, partial) is not caught. A `set` call carries the value from
  the server to the device, and an `input_deliver` call carries one sealed to the
  device's input key; nothing carries one back.

Vectors (`relay-frames.json`): each frame type valid; an unknown `type`, an extra or
missing key, a binary-only or oversize frame, a bad `hello` or `result` signature, a
`result` signed by another device, `ok:true` with `error`, an unknown error code, and a
`hello` listing only one input tool are refused; each tool's `args` and `result` are
checked against the table, valid and invalid.

### 9.8 MCP endpoint

`POST /mcp` is the Worker's remote MCP endpoint, served only where remote access is
enabled. It is not a `/v1` route and runs no proof check; its credential is an
MCP access token. It obeys the sync kill switch: while the switch is off, `/mcp`
answers `503 sync_disabled` (§10 error body) before any token check.

- **Token.** ES256 JWT, header `typ` `at+jwt`, exactly the claims `iss`, `aud` =
  `<origin>/mcp`, `sub`, `client_id`, `grant_id`, `sid` (= `grant_id`), `scope`, `jti`,
  `iat`, `nbf`, `exp`, with `exp` ≤ `iat` + 600 s. `scope` is a space-separated subset
  of {`vault-mcp:read`, `vault-mcp:write`, `vault-mcp:use`}. There is no `did` and no
  `session_kind`. The Worker checks issuer, audience, algorithm, key, times, and live
  revocation of `sid` and `sub` per request (item 3), then that `sub` is a member of
  the selected vault; a vault that does not exist and a vault `sub` is not a member
  of both answer the tool error `invalid_args`, alike, so the answer never says
  whether the vault exists. The `/v1` routes refuse this token (item 1) and `/mcp`
  refuses every other audience.
- **Discovery.** RFC 9728 protected-resource metadata at
  `GET /.well-known/oauth-protected-resource/mcp` names the resource `<origin>/mcp`,
  the authorization server (the token issuer) and the scopes above; no other
  metadata path is served. A missing or invalid token answers `401` with a
  `WWW-Authenticate: Bearer` header carrying `resource_metadata`, plus
  `error="invalid_token"` when a bearer token was presented and refused.
  Tool descriptors advertise their required OAuth scope in `securitySchemes` and its
  `_meta` mirror. A 401 for a recognized mirrored tool call hints `vault-mcp:read`
  plus that tool's scope. For `initialize`, `server/discover`, `tools/list` and
  requests without `Mcp-Method`, the hint is `vault-mcp:read vault-mcp:use` so
  restarting authorization at discovery can request use consent. All other
  unrecognized methods and mirrored tool names hint read alone. The Worker does
  not inspect the body before authentication. The hint grants no access.
- **Insufficient scope.** A valid token missing the tool scope receives 403
  `forbidden` with `error.required_scope` (§10) and a Bearer challenge covering the
  token's existing scopes plus the required scope. One compatibility exception
  applies when the verified `client_id` is exactly `https://chatgpt.com/oauth/client.json`
  and the missing permission is `vault-mcp:use`. This client can interpret 403
  as an expired session and repeatedly reconnect. Return HTTP 200 with an MCP
  tool error (`isError: true`), `code: "insufficient_scope"`,
  `required_scope: "vault-mcp:use"`, `retryable: false` and recovery guidance in
  both structured content and JSON text. Omit the HTTP and tool-level OAuth
  challenges. Both refusals spend the non-tool rate budget and stop before
  dispatch. The device still checks its own exec grants after valid consent.
- **Protocol.** MCP revision 2026-07-28, stateless: POST only (other methods `405`),
  `server/discover`, no `Mcp-Session-Id`. A 2026-07-28 request names its version in
  `MCP-Protocol-Version`; an unsupported value answers `400` `-32022` with the
  request's `id`. A request without the header is served as 2025-11-25, statelessly:
  a 2025-11-25 client's `initialize` is answered without a session ID.
- **Origin and browsers.** A request without `Origin` is served. One with an `Origin` must be a well-formed `https:` origin; `null`, `http:` and `file:` origins answer `403` `forbidden`. This is a coarse filter, not an allowlist: any `https:` site passes it, because server-side connectors and desktop clients do not announce a fixed origin. The guard against a hostile web page is that the endpoint accepts only an `Authorization: Bearer` token (the scheme is case-insensitive; no cookie, no query token) and sends no CORS headers, so a page cannot attach a credential or read a reply.
- **Rate limits.** Every JSON-RPC request that passes transport validation (method,
  `Origin`, kill switch, token and revocation, headers and protocol version, body and
  JSON-RPC parsing) spends one call from the `mcp_calls_per_minute_per_client` and
  `mcp_calls_per_minute_per_account` budgets (§10), and a `run` call also from
  `mcp_run_calls_per_minute_per_client`; a request refused before that point, and a
  notification, spends nothing. A refused `tools/call` of a known tool within the
  token's scopes whose `arguments` is absent, `null` (treated as absent) or an object
  is the tool error `rate_limited` with `retry_after_s`; any other refused request, including such a call whose `arguments`
  is any other value, is HTTP `429 rate_limited` with `Retry-After` and the §10 error
  body. A call refused as `rate_limited` writes no audit row.
- **Tools** are the relay tools (§9.7), named `secrets_<tool>`, plus two the Worker
  answers itself (below). A relay tool maps one to one onto §9.7 with the same scope. Each
  takes the relay `args` plus an optional `vault_id`. Without it the Worker uses the
  one vault the account's online relay connections list. When they list more than
  one, the call needs `vault_id` (`invalid_args`). When none is online, a read or
  `use` tool answers `no_device_online` with the relay hint, and `set` or `delete`
  needs `vault_id` (`invalid_args`), so a sealed write always names its vault. The
  Worker relays the call to
  one online opted-in device of `sub` that listed that vault and tool in `hello`.
- **Sealed fallback.** With no such device, `set` and `delete` are sealed (§3.6) and
  answer `{"status":"queued","sealed_id"}`; every other tool answers
  `no_device_online`. A `set` puts the value in the MCP client's own tool call, and so
  in the AI's context; a secret the AI must not see goes through a write request.
- **Write requests** (§3.10), scope `vault-mcp:write`, answered by the Worker with no
  device online:
  - `secrets_prepare_write` takes exactly `{"name","operation"?:"create"|"replace","purpose"?,"sensitivity"?,"ttl_s"?,"vault_id"?}`
    (`operation` default `create`; `ttl_s` from `write_request_min_ttl_s` to
    `write_request_ttl_s`, default the maximum). It takes no value: any other key, a
    `value` included, is `invalid_args` and is not echoed. It seals the intent and
    answers `{"status":"pending_user","request_id","vault_id","form_url","expires_at","next"}`,
    `form_url` being the §3.10 link. Besides the general budgets it spends one call
    from `mcp_prepare_write_per_minute_per_client`.
  - `secrets_write_status` takes `{"request_id","vault_id"?}` and answers
    `{"state","reason"?,"receipt"?,"expires_at"}` (§3.10 states), only to the account,
    `client_id` and `grant_id` that asked; any other caller gets `not_found`, as for
    an unknown ID.
  - `secrets_request_input` takes exactly the `secrets_prepare_write` arguments and
    never a value. While input requests are off (§3.11) it is `secrets_prepare_write`
    and adds `"flow":"dashboard"`. While they are on, for an `owner` or `editor`
    account with room under the write-request caps, it asks one online device of
    `sub` that lists the input tools for an input key (relay `request_input`) and
    answers `{"status":"pending_user","request_id","vault_id","flow":"device","form_url","expires_at","next"}`,
    `form_url` = `<origin>/input#r=<request_id>&v=<vault_id>&k=<input_pub>&n=<name>[&p=<purpose>]`
    (IDs and key b64url, name and purpose percent-encoded). With no such device online
    it falls back to the dashboard flow for an `owner` (`"flow":"dashboard"`) and
    otherwise, or with no seal-key document, answers `device_offline`; it never asks
    for the value. A device refusal answers its `error.code`. It spends the same rate
    budget as `secrets_prepare_write`. The relay tools `request_input` and
    `input_deliver` are never MCP tools.
  - Vault selection follows the relay tools: without `vault_id` the Worker uses the
    one vault the account's online devices list, else `invalid_args`. A vault the
    account cannot write is `invalid_args`.
- **Access approvals** (§3.13), answered by the Worker with no device online, only while
  remote access is enabled (otherwise `[]` and `not_found`); each takes an optional
  `vault_id` and answers only the token `sub`'s rows:
  - `secrets_approvals_list` (`vault-mcp:read`) takes `{"vault_id"?}` and answers
    `{"vault_id","approvals":[…]}`, pending requests as metadata only (no subject, which
    is sealed).
  - `secrets_approvals_allow` (`vault-mcp:read`) takes `{"request_id","vault_id"?}` and
    signs nothing: it answers `{"status":"pending","request_id","vault_id","approve_url","next"}`,
    `approve_url` = `<origin>/app#approval=<request_id>&vault=<vault_id>`, where an
    enrolled browser device signs the answer.
  - `secrets_approvals_deny` (`vault-mcp:write`) takes `{"request_id","vault_id"?}`,
    closes a pending request `denied` with `source:"mcp"` and the client ID, and
    answers `{"status":"denied"}`.
  An unknown, closed or other account's request is `not_found`.
- **Errors.** A device `error.code`, `no_device_online`, `device_offline`, `device_timeout`,
  `sealed_queue_full`, `no_seal_key`, `too_many_requests` and `rate_limited` are MCP tool errors (`isError` true) carrying
  `{"code"}`. Token and scope failures use HTTP `401` or `403` except for the
  insufficient-scope tool error above. Other rate-limited requests receive
  HTTP `429 rate_limited` (see rate limits). The kill switch returns HTTP
  `503 sync_disabled`. These HTTP errors use the §10 error body. Messages never
  echo arguments.

### 9.9 Standalone issuer (self-hosted)

A self-hosted deployment with no token issuer of its own may issue its own vault
tokens ([ADR 0008](../../adr/0008-self-hosted-vault.md) D3). The mode is the
configuration value `VAULT_ISSUER_MODE`: exactly `standalone` selects it; anything else,
or unset, is external-issuer mode, where every route of this section answers `404`
and nothing below applies. The vault routes, documents and checks of §3 to §9.5 are
unchanged in both modes; a standalone token only authenticates a device to them and
never adds a member, device or recipient.

**Configuration (fail closed).** In standalone mode:

- `VAULT_ISSUER` MUST equal `VAULT_AUDIENCE`; otherwise every token verification, every
  mint and the JWKS answer `503`.
- The signing key is a P-256 private JWK (`kty` `EC`, `crv` `P-256`, `x`, `y`, `d`, each
  coordinate 32 bytes) held as a deployment secret. Its `kid` is its RFC 7638
  thumbprint, `b64(SHA-256(cjson({"crv":"P-256","kty":"EC","x","y"})))`. During a
  rotation the previous key is a second secret, trusted for verification only. A
  missing, malformed or mismatched key (the private half does not sign for the public
  half), or a malformed previous key, is `503` on every verification, mint and JWKS
  request. Tokens are verified in process against these keys only: `VAULT_JWKS_URL`
  and `VAULT_JWKS_JSON` are ignored.
- Remote access (§9.6 to §9.8) is off whatever its flag says: those routes need an OAuth
  authorization server, which a standalone deployment is not.
- §9 item 1 accepts exactly the session kinds `owner_key` and `machine`; any other is
  `401 unauthorized`. External-issuer deployments refuse `owner_key`. An `owner_key`
  token MUST carry the boolean claim `recovery_identity`; a missing or non-boolean
  value is `401 unauthorized`. Other kinds ignore the claim.
- `GET /v1/meta` adds `auth.issuer_mode: "standalone"`. External-issuer deployments
  omit the field, so their answer is unchanged.

**One account.** A standalone deployment serves one account. Its `sub` is a random
16-byte ID (b64) chosen at the first bootstrap and kept across bootstrap resets. Shared
vaults with other accounts are out of scope.

**Key registry.** The issuer keeps the device signing keys (`sign_pub`, Ed25519) allowed
to mint, each `human` or `machine`. A key's **enrolment ID is its device ID**
`kid(sign_pub)` (§2). A device ID is enrolled at most once: once revoked, a key never
comes back by any path. At most 64 keys are active and 1024 stored; past either,
enrolment and bootstrap answer `413 quota_exceeded`. Keys enter the registry only
through the two documents below; the issuer never enrols a key on its own. The
registry remembers how each key entered (`bootstrap` or `enroll`) and, for an enrolled
key, which key enrolled it.

**Documents.** Canonical JSON objects with exact keys; `v` other than `1` is
`unsupported_version`; any other shape fault, an `aud` other than `VAULT_AUDIENCE`
and a `type` other than the one named are `bad_request`. Vectors: `issuer.json`.

- **Bootstrap** (`akv1/issuer-bootstrap`):
  `{"v":1,"type":"issuer_bootstrap","aud","sign_pub","ts","mac","sig"}`. Let
  `input = utf8("akv1/issuer-bootstrap") || 0x0A || cjson(doc minus sig and mac)`.
  `mac = b64(HMAC-SHA256(utf8(bootstrap secret), input))` proves the operator's
  one-time secret; `sig = Ed25519(sign_pub's key, input)` proves the key. `ts` (unix
  seconds) within ±60 s, else `unauthorized`; a wrong MAC is `unauthorized`, checked in
  constant time before the signature; a wrong signature is `invalid_signature`. The
  bootstrap secret is a deployment secret of at least 43 characters (the b64 of 32
  random bytes).
- **Enrolment** (`akv1/issuer-enroll`):
  `{"v":1,"type":"issuer_enroll","aud","by","sign_pub","kind","iat","exp","sig"}`,
  `kind` ∈ {`human`, `machine`}, `by` the device ID of the enrolling key, `sig` by that
  key. A key cannot enrol itself (`kid(sign_pub) = by` is `bad_request`).
- **Revocation** (`akv1/issuer-revoke`):
  `{"v":1,"type":"issuer_revoke","aud","by","did","iat","exp","sig"}`, `did` the device
  ID to revoke, `sig` by the key `by`. A key may revoke itself. Revocation
  **cascades**: revoking a key also revokes, in the same transaction, every still
  active key it enrolled, transitively, so a key enrolled from a stolen device goes
  with it. Revoking the bootstrap key therefore revokes every key.
- For both: `iat < exp <= iat + 600`, else `bad_request`; served only while
  `iat - 60 <= now < exp`, else `unauthorized`. The verifier looks up `by`, requires
  `kid(signer sign_pub) = by` (`bad_request`) and then the signature
  (`invalid_signature`). Because these documents name their signer by device ID, the
  lookup precedes the signature check; the routes answer an unknown, revoked or
  `machine` signer and a signature that does not verify alike (`403 forbidden`), so
  they do not reveal which device IDs are enrolled.
- **Key list** (`akv1/issuer-list`):
  `{"v":1,"type":"issuer_list","aud","sign_pub","ts","sig"}`,
  `sig = Ed25519(sign_pub's key)` over
  `utf8("akv1/issuer-list") || 0x0A || cjson(doc minus sig)`, `ts` within ±60 s
  (`unauthorized`). The signer names itself by public key, so the signature
  (`invalid_signature`) is checked before any registry lookup; the signer's device ID
  `kid(sign_pub)` must then be an active `human` key.
- **Token request** (`akv1/vault-token-request`), the body the CLI sends ak-web:
  `{"sign_pub","scope","ts","sig"}`, `scope` a non-empty array of distinct values from
  {`vault:read`, `vault:write`}, `ts` within ±60 s (`unauthorized`), and
  `sig = Ed25519(sign_pub's key)` over
  `utf8("akv1/vault-token-request") || 0x0A || cjson({"aud","scope","sid","sign_pub","ts"})`
  with `aud = VAULT_AUDIENCE`, `scope` as sent, and `sid` the key's enrolment ID (its
  device ID).

**Routes.** None takes a bearer token: each document authenticates itself. Bodies are
at most 4096 bytes (`413 quota_exceeded`); a body that is not JSON is `bad_request`.
Any other method, or an unknown name under `/v1/issuer/`, is `404`. The kill switch
(`VAULT_SYNC_ENABLED`) refuses bootstrap, enrolment and mint with
`503 sync_disabled`, and is checked before anything else, so with sync off the
bootstrap route does not tell whether a secret is set; revocation, the key list and
the JWKS stay available, as the revocation webhook does (§9 item 3). A registry that
cannot answer is `503`. The routes carry no per-client request budget: a deployment
limits request rates at its platform (an availability concern only; see the threat
model).

| Route | Authenticated by | Effect and answer |
|---|---|---|
| `POST /v1/issuer/bootstrap` | MAC under the bootstrap secret and the key's signature | `404` unless the bootstrap secret is set. A secret already used, or a key already enrolled or revoked, is `409 conflict`. The first use creates the account; a later, new secret **revokes every enrolment** (a reset). Either way the key becomes a `human` key. `200 {"sub","did","enrolment_id","kind":"human","reset"}`. |
| `POST /v1/issuer/enrolments` | signature of an active `human` key `by` | `by` unknown, revoked or `machine`, or a bad signature: `403 forbidden`; key already enrolled or revoked: `409 conflict`. `200 {"sub","did","enrolment_id","kind"}`. |
| `POST /v1/issuer/revocations` | signature of an active `human` key `by` | `by` unknown, revoked or `machine`, or a bad signature: `403 forbidden`; `did` never enrolled: `404 not_found`. Revoking a revoked key changes nothing. `200 {"did","revoked","cascaded"}`: `revoked` whether `did` itself changed, `cascaded` how many other keys this request revoked. |
| `POST /v1/issuer/keys` | signature of an active `human` key, over the key-list request | A bad signature: `invalid_signature`; the signer unknown, revoked or `machine`: `403 forbidden`. `200 {"keys":[{"did","sign_pub","kind","via","enrolled_by","created_at","revoked_at"}]}`, every stored key oldest first, revoked ones included; `via` is `bootstrap` or `enroll`, `enrolled_by` the enrolling key's device ID or `null`, times in unix seconds, `revoked_at` `null` while active. |
| `POST /v1/issuer/token` | the key's signature over the token request | An unknown or revoked key is `403 forbidden` (one answer for both). `200 {"access_token","token_type":"Bearer","expires_in":120,"did","scope"}`. |
| `GET /.well-known/jwks.json` | public | `{"keys":[…]}`: the current key, then the previous one during a rotation, each `{"kty","crv","x","y","kid","alg":"ES256","use":"sig"}`; never a private member. |

**Minted tokens.** Header `{"alg":"ES256","typ":"JWT","kid"}` under the current signing
key. Claims `iss` = `aud` = `VAULT_AUDIENCE`, `sub` the account, `sid` = `did` = the key's
device ID, a random `jti`, `scope` the requested scopes sorted and space-joined,
`session_kind` `owner_key` for a `human` key and `machine` for a `machine` key,
`recovery_identity` on `owner_key` tokens only (`true` for the bootstrap-enrolled key,
`false` for an owner-enrolled one; vectors: `issuer.json` `session_claims`), and
`iat` = `nbf` = now, `exp = iat + 120`. Every standalone token is therefore short-lived
(§9 item 3): revocation is enforced when it is minted, so a revoked key loses access
within 120 s, and the revocation webhook is not used. A token request can be replayed
within its ±60 s window to mint another token for the same key; the token is useless
without that key, because every request also needs its proof (§9 item 2).

**Recovery.** A person who has lost every device sets a new bootstrap secret, which
revokes every key and enrols a fresh one, then runs the recovery flow of §3.5 with
the recovery kit and password as an `owner_key` session of that bootstrap key: only
the bootstrap-enrolled key may take the recovery identity (§9 item 4). The same reset
is the remedy after a suspected compromise of any human key, because it revokes every
key at once, including keys the owner does not know about.

### 9.10 Invitation routes

Served only where the deployment sets `VAULT_INVITATIONS_ENABLED` to exactly `true` (every
route below answers `404` otherwise), independent of remote access; while the kill switch is
off they answer `503 sync_disabled` like every other `/v1` path. The flag is also independent
of the issuer mode: a standalone issuer deployment (§9.9) serves these routes the same way
when it sets the flag. A standalone issuer mints only `owner_key` and `machine` sessions,
though, and serves one account, so no device there passes the invitee identity below (it
needs an `email_otp` session) and an invitation cannot be completed in that mode. Bodies are JSON objects;
unknown keys are `bad_request`. `{iid}` is an `invite_id`, `{commit}` a join `commit` (b64 of
32 bytes). The owner routes run the shared pipeline (items 1 to 4) and need a human `owner`
device; editors, readers and `machine` devices are `403 forbidden`. The invitee routes take
the invitee identity below.

| Route | Op | Scope | Who |
|---|---|---|---|
| `POST /v1/vaults/{vid}/invitations` | `invite.create` | `vault:write` | human `owner` device, not `browser` |
| `GET /v1/vaults/{vid}/invitations[?state=open\|all]` | `invite.list` | `vault:read` | human `owner` device (`browser` included) |
| `GET /v1/vaults/{vid}/invitations/{iid}` | `invite.get` | `vault:read` | human `owner` device (`browser` included) |
| `POST /v1/vaults/{vid}/invitations/{iid}/cancel` | `invite.cancel` | `vault:write` | human `owner` device, not `browser` |
| `POST /v1/vaults/{vid}/invitations/{iid}/joins/{commit}/offer` | `invite.offer` | `vault:write` | the inviter device, not `browser` |
| `POST /v1/vaults/{vid}/invitations/{iid}/joins/{commit}/accept` | `invite.accept` | `vault:write` | the inviter device, not `browser` |
| `POST /v1/vaults/{vid}/invitations/{iid}/joins` | `invite.join` | `vault:write` | invitee identity with the invite `secret` |
| `GET /v1/vaults/{vid}/invitations/{iid}/joins/{commit}/offer` | `invite.offer_get` | `vault:read` | invitee identity of that join |
| `POST /v1/vaults/{vid}/invitations/{iid}/joins/{commit}/reveal` | `invite.reveal` | `vault:write` | invitee identity of that join |
| `GET /v1/vaults/{vid}/invitations/{iid}/joins/{commit}/accept` | `invite.accept_get` | `vault:read` | invitee identity of that join, or its device once added |

- **Invitee identity** (item 4, ADR 0003 D4). An `email_otp` session (any other kind
  `403 forbidden`), `AKV-Device-Key` = the device's `sign_pub` with token `did` =
  `kid(sign_pub)` (`401 unauthorized` otherwise), the item-2 proof under that key, the
  item-3 lookup always made (no short-lived exemption), a device that is neither a current
  nor a removed device of the vault, of an account that is not a member. A join also needs
  an open invitation whose `secret_hash` is `sha256(secret)`; the other three need a live
  join of the caller's `sub` and `did` (and the same key) under `{commit}`, of an open
  invitation, or for `invite.accept_get` an accepted one, whose joining device may then also
  be a current device of the vault. Unknown vault, unknown invitation, wrong secret, an
  expired, void, cancelled or accepted invitation and another caller's join answer the same
  `403 forbidden`; a vault that does not exist runs the same lookups and stores nothing.
  Requests whose proof verifies spend a per-account budget
  (`invite_identity_requests_per_window`) and refusals a per-account refused budget
  (`rate_requests_per_window`), never a per-device one. A wrong secret spends nothing of the
  invitation.
- **Create.** `{"invitation":<doc>}`; the server runs `verifyInvitation` (§3.15) against its
  stored chain at its own clock and refuses an `inviter` other than the token `did`
  (`forbidden`), a used `invite_id` (`409 conflict`) and more than
  `invitations_open_per_vault` open invitations (`403 quota_exceeded`); past
  `invitations_retained_per_vault` the oldest closed ones are dropped. Response `201`
  `{"invite_id","state":"open","expires_at"}`.
- **List and get.** `{"invitations":[…]}` newest first (`state=open`, the default, or
  `all`), or one entry: `invite_id, state, created_at, expires_at, closed_at?`, the signed
  `invitation`, the signed `cancellations` and `joins`, each `commit, account, device_id,
  sign_pub, created_at, expires_at` (null once its `invite_accept` is stored) and, once
  posted, `offer`, `reveal` and `invite_accept`. `state` is Worker availability state:
  `open`; `accepted` once the chain holds the device record an `invite_accept` binds;
  `cancelled`; `expired` (`now >= exp`); `void` (its inviter is no longer a current human
  owner device with the key it signed with). A reader still verifies every document and
  derives its own state (§3.15); the account and the label are the only invitee identity
  shown.
- **Cancel.** `{"cancel":<doc>}` signed by the calling owner device (`verifyInviteCancel`;
  `author` = token `did`). Scope `invitation` closes an open invitation and is always
  accepted while it is open. Scope `join` deletes the unaccepted join whose device record
  hashes to `joiner_record_hash`, if it is still stored, and leaves the invitation open; the
  cancellation is recorded even when a newer join of the same account already replaced that
  join, so the wrong-SAS outcome (ADR 0003 D6) stays beside the chain. A join cancellation
  for a join holding an `invite_accept`, or a second one for the same `joiner_record_hash`, is
  `409`. An invitation stores at most `invitation_cancellations_max` cancellations: join
  cancellations stop at one fewer (`409`), so the last slot is always free for scope
  `invitation`. A closed invitation is `409`. Response `200` `{"invite_id","state"}`.
- **Join.** `{"join":<join>}` (§3.15) with `vault_id` and `invite_id` of the path
  (`bad_request` otherwise). The server stores the commit with the token `sub`, `did` and
  `AKV-Device-Key` and returns `201` `{"invite_id","commit","expires_at"}`; the join expires
  `invite_join_ttl_s` after it unless its `invite_accept` is stored. A join never ends or
  uses up the invitation and there is no per-invitation cap; an account holds one live join
  per invitation, and a newer join replaces it unless it holds an `invite_accept` (`409`).
  A reused commit is `409`.
- **Offer.** `{"offer":<offer>}` from the inviter device only (`forbidden` for any other
  device, `initiator` or checkpoint author): `vault_id`, `invite_id` and `commit` of the
  path (`bad_request`), the embedded invitation byte-identical to the stored one
  (`bad_request`), the offer and checkpoint signatures under the inviter's key
  (`invalid_signature`), a live join (`not_found`). One offer per join, none while another
  join's offer has no `invite_accept`, and `attempt` above every earlier offer of the
  invitation (`409` for each). Response `201` `{"invite_id","commit","attempt"}`.
- **Reveal.** `{"reveal":<reveal>}` naming the path's commit (`bad_request`), after its offer
  and once (`409`); it must recompute to the commit and carry the attested device ID,
  account and `sign_pub` and the invited role (`forbidden`). Response `201`.
- **Accept.** `{"invite_accept":<doc>}` from the inviter device after the reveal (`409`
  before it or for a second one per invitation): signature under its key
  (`invalid_signature`), `joiner_record_hash` of the revealed record and `transcript_hash`
  of this offer and reveal (`forbidden`). Response `201`.
- **Invitee reads.** `{"offer":<offer>}` and `{"invite_accept":<doc>}`, or `not_found`
  before it is posted.
- **Expiry and purge.** A closed invitation keeps only an accepted join; it, its
  cancellations and that join are purged `invitation_retention_s` after it closed. Lapsed
  rows are unreadable at once (every read checks expiry) and are deleted by the vault's
  Durable Object alarm, which is set for the next join expiry, invitation `exp` or end of
  retention, and by any invitation request in the meantime. An invitation voided by a
  membership change is closed at the next such sweep, at the latest at its `exp`.

## 10. Errors and limits

Errors are `{"error":{"code","message"}}` with stable codes: `unauthorized`,
`forbidden`, `not_found`, `conflict`, `tombstoned`, `rekey_required`,
`unsupported_version`, `invalid_signature`, `rollback`, `rate_limited`,
`quota_exceeded`, `idempotency_mismatch`, `sync_disabled`, `bad_request`, and the
server-only `internal` (HTTP 500, fail closed, generic message; a retry may succeed).
Messages never echo request bodies, item IDs beyond the path, tokens or names.
Messages are not stable. Where this spec names one, an error also carries a scalar
`error.reason` (`^[a-z0-9_]{1,64}$`) that is stable like the code and refines it;
clients branch on `code` and `reason`, never on `message`, and ignore a `reason` they
do not know. The removal and role fences (§5) return `bad_request` with `reason`
`log_fence_ahead` (the signed `log_fence` is above the current head) or
`log_head_mismatch` (the signed `log_head` is not the stored head at the fence); other
`bad_request` refusals carry no `reason`.
Limits are published by `GET /v1/meta` and owned by `worker/src/limits.ts`; the
member invitation limits (§9.10) appear there only where invitations are enabled.
Request budgets are fixed windows of `rate_window_seconds`: per device, per vault,
`rate_requests_per_window` for requests that pass authorization and as many again for
requests the vault refuses at authorization; and per account, per vault,
`recovery_identity_requests_per_window` for the recovery identity (§3.5). A spent budget
answers `429 rate_limited` with `Retry-After`; a failure to read or update a budget is
`internal` and serves nothing.
They include per-vault totals for stored records (`records_per_vault`) and record
bytes (`record_bytes_per_vault`), conflict branches included; exceeding either
returns `quota_exceeded`. A request for a vault that has no genesis returns
`not_found` and writes nothing; a rejected genesis also writes nothing, because the
server checks the event, author, scope and proof signature before creating storage.

A membership quota never blocks the rekey a removal requires. Owner
`device_add`/`member_add` may not grow the vault past `devices_per_vault`, and a
recovery `device_add` may add one more, so a rekey of every device fits
`wraps_per_request`. That one slot is the only room recovery has: while the vault
holds `devices_per_vault` + 1 devices (a recovery enrollment into a full vault), a
second recovery `device_add` is refused with `403 quota_exceeded`, so the lost
device must be removed (and the vault rekeyed) before recovering again. Owner-authored wrap uploads and voluntary rekeys are refused past
`wraps_per_vault`; a `rekey` that clears `rekey_required` and a recovery `device_add`
are exempt (still bounded by `membership_events_per_vault` x `wraps_per_request`).
The last `membership_events_per_vault` slot is kept for a `rekey` that clears
`rekey_required`.

Audit appends are bounded by `audit_entries_per_vault` entries stored per vault,
counted from the stream base (§7, "Pruning"), and, for a `machine`
device, by `machine_audit_entries_per_device` attested entries over the vault's life,
pruned ones included (§7); exceeding either is `403 quota_exceeded`. Only an owner's
prune frees room in the vault count.

An account may create at most `vaults_per_account` vaults: a genesis (`PUT
/v1/vaults/{vid}`) whose `owner_account` already owns that many is refused with
`403 quota_exceeded` and stores nothing. The cap is checked only on the genesis of a
new vault, never on a rekey, a recovery enrollment or any other request, and it
counts the vaults whose genesis the Worker accepted after the cap was introduced;
an account that already owned more keeps every one of them. There is no vault
deletion, so a created vault holds its place for its life. If the Worker cannot
consult the account's count, the genesis is refused (`503`), never admitted. The
cap is set per deployment (default 3); `/v1/meta` publishes the value in force as
`limits.vaults_per_account`, and a client reads it there rather than assuming the
default.

The MCP endpoint's `403 forbidden` for a valid token that lacks a tool's scope also
carries `error.required_scope`, the public scope name the tool needs (one of the PRM
`scopes_supported`, §9.8). The ChatGPT compatibility refusal (§9.8) carries
`required_scope` in the MCP tool result instead.

Remote access adds three codes, returned by the MCP endpoint as tool errors (§9.8)
and, except `device_timeout` on the input-request `POST`, never as the HTTP status of
a `/v1` route: `no_device_online` (no opted-in
device of the account holds the vault, or none is online for a read or `use` call
without `vault_id`, and the call cannot be sealed),
`device_timeout` (the device missed `deadline_ms`) and `sealed_queue_full` (the vault
already holds `sealed_queue_max` operations, acknowledged ones kept for replay refusal
included). Write requests (§3.10) add two more MCP tool errors: `no_seal_key` (the vault
has no seal-key document for its current epoch) and `too_many_requests` (the account
already has `write_requests_pending_per_account` open requests in the vault, the requesting
client already has `write_requests_pending_per_client` of them, or the account
holds `write_requests_retained_per_account` rows in the vault, closed ones kept until their retention
ends included). Input requests (§3.11) add `device_offline` (an MCP tool error, and
`503` with `Retry-After` on the input-request `POST`: the issuing device is not
online), `410 expired` (the input request or its device key expired) and
`504 device_timeout` on that `POST`; the full outcome table is in §3.11.
`worker/src/limits.ts` owns the relay and MCP limits and `GET /v1/meta`
publishes them where remote access is enabled; the table lists them for orientation,
and `limits.ts` wins on any difference:

| Limit | Value |
|---|---|
| `relay_frame_max_bytes` | 131072 |
| `relay_hello_timeout_ms` | 10000 |
| `relay_calls_inflight_per_device` | 4 |
| `relay_devices_per_account` | 8 |
| `relay_reauth_per_token_lifetime` (per connection) | 3 |
| `relay_call_deadline_ms` | 60000 |
| `relay_run_deadline_ms` | 120000 |
| `sealed_queue_max` (per vault) | 256 |
| `sealed_ttl_s` | 604800 |
| `sealed_page_max` | 50 |
| `lookup_tags_max` | 8 |
| `mcp_calls_per_minute_per_client` | 60 |
| `mcp_run_calls_per_minute_per_client` | 10 |
| `mcp_calls_per_minute_per_account` | 300 |
| `mcp_prepare_write_per_minute_per_client` | 6 |
| `write_request_ttl_s` (default and maximum) | 600 |
| `write_request_min_ttl_s` | 60 |
| `write_request_retention_s` | 86400 |
| `write_requests_pending_per_account` (per vault) | 8 |
| `write_requests_pending_per_client` (per account and vault) | 4 |
| `write_requests_retained_per_account` (open and retained, per vault) | 64 |

## 11. Clarifications fixed by the reference implementation (normative)

These resolve points the sections above leave open; the vectors in
`protocol/v1/vectors/` encode them and every `expect_error` uses these codes.

- **Client-side error code:** an AEAD authentication failure (wrong key, wrong AAD,
  tampered ciphertext, reordered audit entry) is `decrypt_failed`. It never appears in
  a server response.
- **Envelope `kid`:** envelopes under a vault-key-derived key use the epoch tag
  `e<key_epoch>` (e.g. `e1`). A record whose `env.kid` differs from `e<record.key_epoch>`
  is `bad_request`.
- **Item payload:** `name` and `value` are strings, `meta` is an object; a tombstone
  plaintext is exactly `{"deleted":true}`.
- **Argon2id bounds:** in addition to §3.4, verifiers MUST reject `t>10` and `p>16`
  before any KDF work (bounded client work against a malicious server).
- **Recovery key display:** MSB-first Crockford base32, uppercase, 52 symbols in 13
  groups of 4 joined by `-`. Decoders accept ASCII input only: any non-ASCII character
  (including look-alikes such as `ı` U+0131, `ſ` U+017F, fullwidth digits and non-ASCII
  spaces) is `bad_request`. They are ASCII case-insensitive (only `a`–`z` fold), ignore
  `-` and ASCII whitespace (tab, LF, VT, FF, CR, space), map `I`/`L`→`1` and `O`→`0`,
  and reject other symbols, wrong length or non-zero padding bits
  (vectors: `wrap-recovery.json`, `edge-cases.json`).
- **Passwords:** implementations normalize the raw password to Unicode NFC before
  Argon2id (§3.4); APIs take the raw user input. An empty password is `bad_request`.
  Passwords are pinned to the code points assigned (General_Category not `Cn`) in
  **Unicode 15.0.0**. NFC is stable for assigned code points across Unicode versions,
  while a code point unassigned in 15.0 may gain a combining class or decomposition
  later and normalize differently in a client with newer tables (Go
  `golang.org/x/text` v0.34 links 15.0 tables below go1.27 and 17.0 from go1.27;
  JavaScript uses its ICU version), which would lock the user out on the other client.
  The portable-password check (`checkPortablePassword` / `CheckPortablePassword`)
  refuses with `bad_request` a password that is not well formed (a lone surrogate,
  invalid UTF-8) or holds a code point unassigned in 15.0, noncharacters included. It
  also refuses any password when its own normalization tables predate 15.0 (probe: NFC
  of `a` U+1E08F U+0316 is `a` U+0316 U+1E08F). A client MUST run it when the user
  **chooses** a password: the first password of a vault, a password change, and a new
  backup passphrase (§3.12). It MUST NOT be a precondition of sealing with a password
  already in use: a recovery bundle reseal after a rekey or removal (§3.5), a
  parameter-upgrade re-wrap (§3.4) or a kit reseal. Those passwords were accepted
  before the check existed, and refusing them would stop a removal halfway. So the
  sealing APIs (`wrapWithPassword`, `sealRecoveryBundle`, `sealKitBackup`) and the
  opening APIs do not run the check. A wrap or bundle sealed with an unpinned code
  point opens and reseals wherever it did before. The guarantee that a password
  normalizes identically everywhere therefore holds for passwords chosen through a
  client that runs the check, not for every password a seal accepts. The
  assigned-code-point table is generated from `DerivedGeneralCategory-15.0.0.txt` by
  `packages/protocol/scripts/unicode-assigned.ts` (vectors: `edge-cases.json`
  `password_unicode`: NFC and NFD spellings, a 15.0 mark that reorders, the table size,
  16.0, 17.0, unassigned, noncharacter and lone-surrogate refusals, and
  `legacy_wrap_opens`, a password wrap and a recovery bundle sealed with a Unicode 16.0
  code point that open and reseal byte for byte).
- **Key lengths:** an X25519 secret or public key, or an Ed25519 seed, that is not
  exactly 32 bytes is `bad_request` (key derivation, X25519, wrap and unwrap), never an
  untyped library error (vectors: `edge-cases.json`).
- **Ed25519 verification** is strict RFC 8032 and identical everywhere: `S < L`;
  `A` and `R` MUST be canonical encodings (`y < p`, and no sign bit when `x = 0`);
  `A` MUST NOT be of small order (the eight torsion points); `R` MUST NOT be of small
  order either, as libsodium refuses it (an honest signer's `R = [r]B` never is, so no
  valid signature changes; with a small-order `R` the cofactorless equation can hold for
  `S = k·a`, and with a mixed-order `A` for a non-identity torsion `R`); and the cofactorless
  equation MUST hold byte-exactly: `encode([S]B − [k]A) = R` with
  `k = SHA-512(R ‖ A ‖ M) mod L`. A signature that only satisfies the cofactored
  equation (torsion component in `R` or `A`) is invalid. Every failure is
  `invalid_signature` (vectors: `edge-cases.json`).
- **Membership roles:** a role belongs to an account; every device record's `role`
  MUST equal its account's role (`role_set` updates all of the account's devices).
  Genesis devices are owner devices of `owner_account`. Only human owner devices (or
  the recovery key, §3.5) author events; `machine` devices never author. `device_add`
  requires the device's account to be a member. A removed device ID may only return
  through `device_add`. Removing or demoting the last owner account, or the last human
  owner device, is `forbidden`. `member_add`/`member_remove` outside `shared` vaults is
  `forbidden`.
- **Membership error codes:** malformed fields, non-sequential `seq`, wrong `prev`,
  `membership_epoch != seq`, `key_epoch` change without `rekey` → `bad_request`; bad
  signature → `invalid_signature`; unauthorized author, removed device reappearing,
  untrusted anchor, injected wrap recipient → `forbidden`; `key_epoch` decrease, chain
  behind or forked from a witnessed checkpoint → `rollback`; unknown `v`/`type`/`alg`
  → `unsupported_version`.
- **Heads and digests:** `membership_head` is the hash of the event at
  `membership_seq` (the same value the next event carries as `prev`). `wraps_digest`
  is `b64 sha256(utf8("akv1/wraps") || 0x0A || cjson(wraps))` with the wraps sorted by
  `rcpt` byte order, then by `key_epoch`; the domain tag keeps it distinct from every
  other cjson hash. `state_digest` omits items at revision 0; the
  third element is `b64 sha256(record signing input)` of the record at that revision.
- **Records:** checks run in order: record already seen for the item (replay) →
  `conflict`, not preserved; `base_revision` below the highest tombstone revision →
  `tombstoned`; CAS mismatch → preserved branch (`409 conflict`); deleting a missing or
  deleted item, or `resolves` naming an unknown branch → `bad_request`. Writers are human
  `owner`/`editor` devices (`forbidden` otherwise); `rekey_required` set →
  `rekey_required`; `key_epoch` ≠ current → `bad_request`.
- **Audit:** the first entry has `seq` 0 and `prev` `""`. Audit checkpoints carry
  `"v":1` and a `sig`; `head` is the hash of entry `seq`. Reused nonces within a chain
  are `bad_request`. `verifyAuditChain(entries, {vaultKeys, vaultId, keyEpoch, minKeyEpoch?, witnessed?})`
  takes a vault-key lookup by epoch, the verified state's key epoch and the lowest
  epoch whose key the caller must hold (default: `keyEpoch`; Go takes it explicitly).
  It returns one entry per chain entry: `{"seq","key_epoch","opaque":false,"event"}`
  when decrypted, `{"seq","key_epoch","opaque":true}` otherwise (§7). `minKeyEpoch`
  outside `1..keyEpoch`, a missing key for `keyEpoch` or for an entry epoch at or
  above `minKeyEpoch`, and a `kid` that is not an epoch tag are `bad_request`; a substituted, reordered or relabelled decryptable entry is
  `decrypt_failed` (vectors: `audit.json`). `parseAuditEventEnvelope(event)` checks the
  event envelope of a decrypted entry (§7.1) and returns `{type, device_id, ts}`.
  `parseAuditEvent(event)` also checks the fields of a defined type and returns
  `{type, device_id, ts, known, fields}`: `known` is false and `fields` empty for a type
  §7.1 does not define.
- **Transport proof:** `ts` is unix milliseconds, `jti` is b64 of 16 random bytes,
  `htm` is an uppercase method and `htu` is compared exactly. The proof blob MUST be
  canonical. Bad signature → `invalid_signature`; every other proof failure →
  `unauthorized`.
- **Portable policy:** unknown fields or wrong types are `bad_request` (the caller
  denies). `description`, `when_to_use` and `urls` are carried as inert text.
  A policy item's layout and the binding rules are in §8.1; `parsePolicyBinding`,
  `parsePolicyItem` and `resolveItemPolicy` reject a payload whose `meta.kind` is
  `"policy"` in any other layout (`bad_request`). `openItem` and `sealItem` do not
  check the layout.
- **Recovery bundle** (vectors: `recovery-bundle.json`).
  - Plaintext `P = cjson({"v":1,"vault_id","bundle_seq","vk":{"<epoch>":b64 32B},"owner_sign_pub":b64 32B,"recovery_sign_sk":b64 32B seed,"checkpoint":<signed checkpoint>})`.
    `bundle_seq` ≥ 1 and MUST increase each time the bundle is replaced. `vk` keys are
    decimal epochs ≥ 1 without leading zeros (1–10 000 entries) and MUST include
    `checkpoint.key_epoch`.
  - `BK` = 32 random bytes. `env = XC20P(BK, n_env, P, aad={"ctx":"akv1/recovery-bundle","vault_id","bundle_seq"})`
    as an AEAD envelope with `kid:"bk"`.
  - `pw = {"v":1,"alg":"argon2id-xc20p","s","t","m","p","n","ct"}`, `ct = XC20P(KEK_pw, n, BK,
    aad={"ctx":"akv1/bundle-pw-wrap","vault_id","bundle_seq","t","m","p"})`, KEK_pw and
    parameter bounds as §3.4 (no `key_epoch` field).
  - `rk = {"v":1,"alg":"rk-xc20p","n","ct"}`, `ct = XC20P(KEK_rk, n, BK, aad={"ctx":"akv1/bundle-rk-wrap","vault_id","bundle_seq"})`.
  - Wire: `{"v":1,"vault_id","bundle_seq","pw","rk","env"}`; unknown fields are `bad_request`.
  - Every bundle an owner device uploads (`PUT /recovery` or with `recovery_rotate`)
    MUST hold the chain's current recovery signing key; a device that has not
    replayed the latest `recovery_rotate` MUST NOT reseal.
  - `PUT /v1/vaults/{vid}/recovery` takes `{"bundle":<wire>,"membership_seq":n}`, where
    `n` is the membership position the sealing device had verified. The server cannot
    open the bundle, so it enforces freshness by position: `n` above the current
    membership seq is `bad_request`; `n` below the seq of the latest `recovery_rotate`
    is `409 conflict` (replay the chain and reseal with the current key). A bundle sent
    with `recovery_rotate` is sealed at that event by definition.
  - Opening, in order: parse the wire (`unsupported_version` / `bad_request`, including
    Argon2id bounds); `vault_id` ≠ expected → `bad_request`; `bundle_seq` lower than the
    highest one the client knows → `rollback` (before any KDF work); unwrap BK with the
    password or recovery key (exactly one; `decrypt_failed`); open `env`
    (`decrypt_failed`); the plaintext MUST be canonical and repeat the wire `vault_id`
    and `bundle_seq` (`bad_request`); `checkpoint.vault_id` MUST match (`bad_request`),
    `checkpoint.author` MUST equal `kid(owner_sign_pub)` (`forbidden`) and its
    `akv1/checkpoint` signature MUST verify against `owner_sign_pub` (`invalid_signature`);
    when the caller passes the chain's current `recovery_sign_pub`, the public key of
    `recovery_sign_sk` MUST equal it (`forbidden`). Sealers apply the same plaintext
    checks.
- **Rekey wrap sets** (vectors: `rekey-wraps.json`). `verifyRekeyWraps(event, wraps, state?)`,
  where `event` comes from a verified chain. In order: `event.type` ≠ `rekey` →
  `bad_request`; each wrap parses (§3.3), has `key_epoch = body.new_key_epoch` and a unique
  `rcpt` (`bad_request`). If a membership state is supplied, it MUST be the state
  immediately after the event (`seq` and `head` equal, else `bad_request`), every `rcpt`
  MUST be a current device (`forbidden`) and every current device MUST have a wrap
  (`bad_request`). Finally the `wraps_digest` of the wraps (§11, "Heads and digests") MUST equal
  `body.wraps_digest` (`bad_request`). Input order of the wraps does not matter.
- **Device-adding wrap sets** (vectors: `device-add-wraps.json`). `verifyDeviceWraps(event, wraps)`,
  where `event` comes from a verified chain. In order: the event adds devices
  (`genesis`, `device_add`, `member_add`; else `bad_request`); each wrap parses (§3.3);
  every `rcpt` is a device the event adds (`forbidden`); key epochs lie in
  `1..event.key_epoch` and (`rcpt`, `key_epoch`) pairs are unique (`bad_request`);
  completeness (`bad_request`): every event, a recovery-authored `device_add` (`sas` `""`)
  included, carries a wrap at `event.key_epoch` for every added device;
  finally `wraps_digest(wraps)` MUST equal `body.wraps_digest` (`bad_request`). Input
  order does not matter.

## Revisions

The protocol version stays `1`; these revisions change wire bodies, so data written
under an earlier revision does not verify and is reset rather than migrated.

- **2026-10 (issue #20):** signed wrap sets (`wraps_digest` on `genesis`, `device_add`,
  `member_add`; full sets served per event; no separate wrap upload); recovery identity
  may read membership; per-epoch audit keys; signed removal fence (`log_fence`) and
  contiguous change-log positions; recovery key restricted to `device_add`;
  `recovery_rotate` with an atomically resealed bundle; `PUT /recovery` carries the
  sealer's membership position; a domain-tagged `wraps_digest`; audit verification
  requires the current epoch's key and marks opaque entries explicitly; membership
  quotas leave room for the rekey a removal requires and for recovery.
- **2026-10 (issues #21, #36):** removals also sign `log_head`, the change-log head at
  `log_fence`, and clients replay the head chain against it (`verifyChangeLog`); the
  change feed publishes per-entry and current heads; a recovery-authored `device_add`
  MUST deliver the current key epoch like every other device-adding event.
- **2026-10 (issue #22):** `role_set` signs `log_fence` and `log_head` like a removal,
  and the Worker enforces them the same way; the membership state lists
  `role_changes` and each removal's `role` and `kind`; `verifyLoggedRecord` refuses a
  record whose author was not a writer at its log position (a `reader`, a `machine`
  device, or an editor demoted at or below it) or whose `key_epoch` is above the
  state's, and `verifyChangeLog` checks role fences like removal fences. A legacy
  `role_set` without a fence, written under an earlier revision, still verifies and is
  listed with `null` fences; around one a record is accepted if the author was a writer
  under any role it held between the neighbouring fenced changes, and a legacy
  `role_set` after a fenced one is `bad_request`. During a transition the Worker still
  accepts a new `role_set` without a fence, so clients of an earlier revision keep
  working until an operator setting turns that off. A client of an earlier revision
  refuses any chain that holds a fenced `role_set`.
- **2026-10 (issue #7):** policy binding (§8.1): a policy item's payload layout,
  `meta.item_ids` naming the governed items, the payload `sensitivity` as a minimum,
  and `resolveItemPolicy`. Earlier revisions defined no policy-item layout and no
  client applied policy items, so no existing data changes meaning.
- **2026-10 (issue #101, bestagentkits/ak-web#628):** remote access, all additive: the
  seal key and sealed operations (§3.6), name tags and the `{record, name_tag}` item
  PUT wrapper (§3.7), enrollment code formats (§3.8, §3.9), the profile layout and its
  provenance check (§5.1), the `browser` session kind (§9 item 1), the remote-access
  routes (§9.6), the relay (§9.7) and their errors and limits (§10). A bare record
  PUT, every existing route and every existing body keep their meaning, so clients
  that ignore these additions keep verifying and syncing and no data is reset. One
  limitation: a writer that predates §5.1 does not carry `meta.profile` forward, so
  its edit of an item drops that item's synced profile.
- **2026-10 (issue #119):** human write requests, additive: the write intent (§3.10),
  the write-request routes and the `write_request` item-PUT query (§9.6), the
  `secrets_prepare_write` and `secrets_write_status` MCP tools (§9.8) and their errors
  and limits (§10). Nothing existing changes meaning.
- **2026-10 (issue #203, ADR 0004):** device-sealed input requests, additive and off
  unless `VAULT_INPUT_REQUESTS_ENABLED` is set: the input seal and device contract
  (§3.11), the relay tools `request_input` and `input_deliver` and the error codes
  `expired` and `decrypt_failed` (§9.7), the `input` session token, the input-request
  routes and the `input_request` item-PUT query (§3.11), the write-request state
  `submitted` and device-flow reasons (§3.10), the `secrets_request_input` MCP tool
  (§9.8) and its errors (§10). A device that lists neither input tool is unaffected;
  every existing route, frame and body keeps its meaning. The input form (§3.11):
  `GET /input` redirects to the dashboard bundle, which signs in with the dashboard
  client, takes an `input` token from ak-web and seals the value in the browser.
- **2026-11 (issue #209):** the recovery kit backup file (§3.12), additive and client-side;
  no existing wire body, route, error or vector changes.
- **2026-11 (access approvals):** additive: approval requests and signed decisions
  (§3.13), the `approval-requests` routes (§9.6) and three MCP tools
  (`secrets_approvals_list`, `secrets_approvals_allow`, `secrets_approvals_deny`, §9.8).
  No existing wire changes.
- **2026-11 (issue #63):** conditional pull, additive: the optional `if_head` query of
  `GET …/changes` and `changesHeadTag` (§5). A client that never sends `if_head` gets
  exactly the answers it got before; no existing body or vector changes.
- **2026-11 (issue #242, ADR 0007 Proposed):** sandbox secret leases, additive: lease
  requests and grants (§3.14), the `leases` routes and the lease identity (§9.6, §9 item
  4), behind `VAULT_LEASES_ENABLED`. No existing wire body, route or vector changes.
- **2026-12 (issue #250):** stable `error.reason` on fence refusals, additive: a
  removal or role fence refused as `bad_request` now also carries `reason`
  `log_fence_ahead` or `log_head_mismatch` (§5, §10). Codes, statuses and messages are
  unchanged; a client that ignores `reason` sees the answers it saw before. No vector
  changes.
- **2026-12 (issue #38):** audit event fields (§7.1): the field set and formats of every
  defined event type, including the `member_add`, `role_set` and `member_remove` audit
  events the `ak` CLI writes, and the reference parser `parseAuditEvent` with vectors
  for each type and its rejections. It records what the CLI already writes and reads;
  no envelope, chain or existing vector changes.
- **2026-12 (issue #11):** Ed25519 verification refuses a small-order `R` (§11). Clients
  run a portable-password check when the user chooses a password or backup passphrase.
  The check refuses a code point unassigned in Unicode 15.0, or any password on a client
  whose NFC tables predate 15.0 (§11, "Passwords"). Sealing and opening do not run it, so
  reseals with an existing password are unchanged. No existing vector changes;
  `edge-cases.json` gains the small-order `R` and `password_unicode` vectors.
- **2026-12 (issue #251):** exec-scope approval requests, additive: the optional `exec`
  object `{path, hash, env}` of the approval subject (§3.13), so a request for
  `ak secrets run`'s exec scope can be answered from another device. Existing subjects,
  wires and vectors are unchanged; a device that predates `exec` refuses such a subject
  as `bad_request` (fail closed) and never shows or answers it. Vectors: `approval.json`
  cases `exec`, `exec_windows`, the `allow_once_exec` decision and the `exec_*` invalid
  cases. Each `decisions` entry names the case it answers in `request_case`.
- **2026-12 (issue #14):** machine audit appends and attested appenders, additive: a
  `machine` device may append audit entries (current epoch, no checkpoint, at most
  `machine_audit_entries_per_device`, §7, §9 item 4, §10), and a machine client never
  lets a refused append block the read it records (§7); `GET …/audit` returns the
  server-attested appending `device_id` with each entry (`null` for entries appended
  before); the `secret_read` event type and the read event types; and the attestation
  checks `auditAttestationFlags` with `audit.json` `attestation` vectors (§7.1). The
  `every_event_type` chain gains a `secret_read` entry. A client that ignores the new
  `device_id` field reads the same entries as before; readers released before treat
  `secret_read` as an unknown type, which they accept on its envelope.
- **2026-12 (issue #61):** credential headers renamed so platform log tail redacts their
  values: `AKV-Proof` is now `AKV-Auth-Proof` (§9 item 2, §3.5, §9.7) and
  `AKV-Webhook-Signature` is now `AKV-Webhook-Auth-Signature` (§9 item 3);
  `AKV-Webhook-Timestamp` is unchanged. The server accepts the earlier names during a
  transition (new name first; both with different values is `400 bad_request`).
  `/v1/meta` `auth.proof_header` stays `AKV-Proof` until the earlier names are removed
  ([#267](https://github.com/bestagentkits/ak-vault/issues/267)), because released
  clients accept only that value. Proof and HMAC inputs do not
  include header names, so no body, signature or vector changes.
- **2026-12 (issue #25):** per-account vault cap, additive: a genesis past
  `vaults_per_account` (§10) is refused with `403 quota_exceeded`; no other request
  changes. The cap is set per deployment (default 3) and `/v1/meta` publishes the
  value in force. §10 now states that a second recovery `device_add` into a vault holding
  `devices_per_vault` + 1 devices is refused until the lost device is removed. No wire
  body or vector changes.
- **2026-12 (issue #271):** approval subject text, narrowing: `secret`, `project`,
  `purpose` and `reason` refuse the §5.1 forbidden code points, as `exec.path` already
  does (§3.13). A subject sealed before this rule that holds one (a `reason` with a
  newline, say) is now refused by an updated approver; requests live at most
  `approval_request_ttl_s`, so only new requests are affected. Item names are not
  narrowed: a secret whose name holds such a code point can no longer be requested
  remotely until it is renamed. Vectors: `approval.json`
  case `text_joiners` and the `secret_*`, `project_*`, `purpose_*`, `reason_*`
  invalid cases, and `profile.json` `text_rules`, a table of every forbidden code point
  and the allowed code points beside each range that both suites run through the
  profile and approval subject validators; existing cases are unchanged.
- **2026-12 (issue #37):** owner audit prune, a wire change for readers. A human `owner`
  device in an `email_otp` or `api_key_device` session may prune the audit stream below
  its own stored audit checkpoint with a prune document signed under the new context
  `akv1/audit-prune` (`POST /v1/vaults/{vid}/audit-prune`); the Worker deletes the
  entries below it and `GET …/audit` serves the stream base `{checkpoint, prune}`
  (`null` until a prune) and only the audit checkpoints at or above it. Readers verify the base and then the chain from it (§7,
  "Pruning"); a reader released before this revision refuses a pruned stream, so
  clients support the base before any owner prunes. `audit_entries_per_vault` counts
  from the base; `machine_audit_entries_per_device` stays a lifetime count. New
  defined event type `audit_pruned` (`seq`, `head`) in §7.1. Clients SHOULD warn at
  90% of `audit_entries_per_vault`. Vectors: `audit.json` `prune` (valid and invalid
  bases, chains verified from a base, refusals) and the `audit_pruned` cases under
  `events`; existing cases are unchanged.
- **2026-12 (issue #127):** member invitations, additive: owner-signed invitation,
  offer, `invite_accept` and cancellation documents beside the chain, the `aki1-` code,
  the committed join and its reveal, and the inviter's attempt and wrong-SAS counts
  (§3.15, [ADR 0003](../../adr/0003-owner-signed-member-invitations.md)); §9 item 4
  names the invitee's join, reveal and two reads as the only new outsider requests,
  served once the Worker routes land. A new member's wrap set holds the current epoch
  by default. No existing document, event or vector changes; old verifiers accept the
  same chains. Vectors: `invite.json`.
- **2026-12 (issue #236):** §9 item 1 now says a deployment may configure its issuer's
  public keys inline instead of fetching them from a URL (ADR 0008, self-hosting); the
  redirect, backoff and TTL rules apply to the URL source. No wire body or vector
  changes.
- **2026-12 (issue #236):** standalone issuer mode for self-hosted deployments, additive
  and off unless `VAULT_ISSUER_MODE` is `standalone` (§9.9): bootstrap, enrolment,
  revocation and token-request documents under the contexts `akv1/issuer-bootstrap`,
  `akv1/issuer-enroll`, `akv1/issuer-revoke` and `akv1/vault-token-request`; routes
  `/v1/issuer/{bootstrap,enrolments,revocations,keys,token}` and `/.well-known/jwks.json`;
  the key-list request under `akv1/issuer-list`; cascading revocation; the session
  kind `owner_key` (standalone only, with `email_otp`'s recovery operations, §9 item 4,
  and the recovery identity only for the bootstrap-enrolled key, marked by the token
  claim `recovery_identity`); `auth.issuer_mode` in `/v1/meta` in standalone mode only.
  External-issuer deployments change nothing except that they now refuse `owner_key`,
  which no issuer minted before. Vectors: new `issuer.json` (including `list_requests`,
  `list_invalid`, `session_claims`); existing files are unchanged.
- **2026-12 (issue #128):** the member invitation routes, additive: §9.10 defines the
  owner routes, the invitee identity and its four routes, and the invitation limits,
  behind `VAULT_INVITATIONS_ENABLED`; §9 item 4 lets the joining device read its own
  `invite_accept` after its `member_add`. No existing wire body, route or vector changes.
