# API and Key Records

All public methods accept one object argument. `init(server)` returns a stable API object for that server context. Every managed operation requires a trusted `organization_id` and `host`, supplied at the top level or in `scopes`.

## Methods

| Method | Responsibility |
|---|---|
| `generate({ organization_id, host, name?, description?, tags?, rotation?, expires? })` | Generate and create version 1 in CRUD, cache its material, and return public metadata. |
| `encrypt({ organization_id, host, _id, data, context? })` | Resolve the newest eligible version and return ciphertext plus metadata. |
| `decrypt({ organization_id, host, data, metadata, allowExpired?, allowRevoked? })` | Read the exact referenced version and decrypt. |
| `get({ organization_id, host, _id })` | Resolve an exact version from the tenant-scoped cache or CRUD. |
| `set({ organization_id, host, key })` | Add a trusted server-side key record to the tenant-scoped local cache. |
| `invalidate({ organization_id, host, _id? })` | Remove a key or lineage from this process's cache after an external lifecycle change. |
| `rotate({ organization_id, host, _id, delay?, verify? })` | Read a lineage, create a new version in CRUD, and preserve historical versions. |
| `revoke({ organization_id, host, _id, by? })` | Update the version's revocation metadata in CRUD. |
| `setExpiration({ organization_id, host, _id, on })` | Set or clear expiration in CRUD; pass `on: null` to clear it. |
| `delete({ organization_id, host, _id, by? })` | Mark the version logically deleted in CRUD. |
| `destroy({ organization_id, host, _id, confirm, dependenciesCleared })` | Clear local key material and update the record after explicit confirmation. |

`close()` releases local timers and cached key records. It also clears the singleton registration for that server object so it can be initialized again.

## WebAuthn ceremony APIs

The browser entry exports `createWebAuthn()` and a default `webauthn` instance. `register({ publicKey, prf?, signal? })` and `authenticate({ publicKey, prf?, signal?, requirePRF? })` accept the server-produced WebAuthn options, force user verification to `required`, and return `{ credential, prf }`. `credential` is a JSON-safe registration/assertion payload with all extension outputs omitted. `prf` contains browser-local result bytes and support status; callers must not include these bytes in requests to the server. Registration can report PRF support before any PRF result exists; an authentication ceremony can evaluate it later. `deriveLocalPRF({ rpID, credentialID, prfInput, signal? })` runs a user-verified local assertion with a fresh client-generated challenge and returns only `{ credentialID, prfOutput }`. It is for local unlock and does not provide a server-verified authentication assertion.

The Node entry exports `createWebAuthnServer({ resolveRP, challengeStore, timeout? })`. The RP resolver receives trusted `{ organization_id, host }` context and returns `{ rpID, rpName, expectedOrigin }`. Registration and authentication option methods generate challenges and call `challengeStore.issue({ ceremony, challenge, scope, expiresAt, rpID, expectedOrigin, challengeContext })`. Verification methods call `challengeStore.consume({ ceremony, challenge, scope, challengeContext, now })`. `consume` must atomically claim and remove the exact unexpired challenge and return its stored entry, or return a falsy value. This contract prevents challenge replay, cross-tenant reuse, and cross-purpose reuse across workers when backed by shared storage.

`createClientKeyAccessServer({ webauthn, credentials, keys, authorize })` adds server-authorized acquisition for PRF-protected client keys. `authenticationOptions({ organization_id, host, user_id, keyId, credentialID })` checks authorization and association, then returns WebAuthn options plus the public PRF input for the current version. Its challenge is bound to the acquisition action, key, credential, and user. `acquire()` verifies the resulting assertion with that exact purpose context, atomically advances the stored credential counter, and returns only that credential's wrappers for all non-revoked versions. `credentials` must implement scoped `get()` and compare-and-set `compareAndSetCounter()`; `keys.get()` must enforce tenant scope; `authorize()` must throw on denial. KMS does not persist either adapter's records.

Registration verification returns the verified credential material for the caller to store. Authentication verification requires the stored credential public key, ID, and counter and returns the new counter for the caller to update atomically. KMS does not store credentials or challenges. The server API uses `@simplewebauthn/server` for ceremony parsing and cryptographic verification; RP configuration and challenge persistence remain host responsibilities.

## Client key manager

The browser and `@cocreate/kms/client` entries export `createClientKeyManager({ storage?, webcrypto?, defaultAccessDuration?, defaultInactivityTimeout? })`. Storage is an injected adapter with `get(id)` and `set(id, record)`; `delete(id)` is needed for `deleteProtected()`. Atomic `create(id, record)` is recommended to prevent duplicate creation races. `compareAndSet(id, expectedRevision, nextRecord)` is required for rotation, credential changes, and version revocation; it must treat a legacy record with no revision as revision 0 and atomically save only when the revision matches. The manager does not import IndexedDB, OPFS, or another storage implementation.

`createPRFInput()` generates a 32-byte public input to evaluate in a WebAuthn PRF ceremony. `createProtected({ id, credentialID, prfInput, prfOutput, accessDuration?, inactivityTimeout? })` generates version 1 of a random AES-256 key lineage and stores only its PRF-wrapped key and metadata. `getPRFInput({ id, credentialID })` retrieves the saved input for a later assertion. `unlock({ id, credentialID, prfOutput, accessDuration?, inactivityTimeout? })` restores usable versions as non-extractable `CryptoKey` objects. `encrypt()` includes the exact key ID and version in authenticated envelope metadata; `decrypt()` selects that version and never substitutes the current key. `rotate({ id, credentials: [{ credentialID, prfOutput }] })` creates a new current key version and requires one fresh PRF output for every credential authorized on the current version. Older versions remain decryptable unless their policy expires or they are revoked/retired. `setVersionExpiration({ id, version, encryptUntil?, decryptUntil? })` writes ISO date deadlines or null using storage compare-and-set. `encryptUntil` applies only to the current version and stops new encryption while allowing decryption during the grace period; `decryptUntil` ends access to that version. `retireVersion({ id, version })` marks a historical version retired only after its decrypt deadline passes. Use `revokeVersion()` for immediate blocking. `authorizeCredential()` adds a wrapper across usable versions after authenticating with an existing credential; `revokeCredential()` cannot remove the last wrapper for an active version. `createMemory()` creates an ephemeral memory-only key. All cryptographic operations enforce both an absolute access deadline and a sliding inactivity deadline. `lock()` and `close()` drop the manager's references to usable keys.

PRF results must be 32-byte values returned by a WebAuthn assertion and remain in the browser. The storage adapter must protect its records against unauthorized modification and deletion; AES-GCM detects modification to wrapped keys. JavaScript cannot guarantee erasure of copies already retained elsewhere, so the manager does not expose key references and callers should pass keys directly to its operations.

Version 2 records contain `{ format: 2, id, algorithm, currentVersion, revision, versions }`. Each version has its own wrapper set, status (`active`, `historical`, `retired`, or `revoked`), and optional `encryptUntil` / `decryptUntil` dates. Deadlines default to null. Version 1 records and ciphertexts remain readable; the next successful update migrates the record to version 2 without rewriting old ciphertext.

## CRUD contract

Managed records are stored in `database: "app"`, `array: "keys"`, with `type: "cryptographic"`. KMS uses `db.object.read` for exact versions and lineages, `db.object.create` for newly generated versions, and `db.object.update` for lifecycle changes. Each envelope carries the request's `organization_id` and `host`.

KMS treats a CRUD response containing `error` or `success: false` as failure. A response without either is success; KMS does not wait for CRUD's subsequent distribution or persistence work. CRUD-generated `created` and `updated` metadata is left to CRUD.

Key material is included in the managed CRUD record and is never included in KMS's public key metadata result. Protect access to the shared `keys` array using the host application's authorization policies.

## Key record

Each version is a separate document with a unique ObjectId:

```js
{
  _id: "24-hex-object-id-for-this-version",
  type: "cryptographic",
  organization_id: "tenant-object-id",
  key: "24-hex-object-id-for-lineage-root",
  version: 1,
  algorithm: "AES-256-GCM",
  keyMaterial: "base64url-encoded-32-byte-key",
  status: "active",
  rotation: { interval: null, delay: 60000 },
  activates: { on: "ISO-8601 timestamp" },
  expires: { on: null },
  revoked: { on: null, by: null },
  deleted: { on: null, by: null }
}
```

The lineage root has `key` equal to its own `_id`; later versions point to that root. `metadata.key` in ciphertext identifies the exact version document. `name`, `description`, and `tags` are optional descriptions, never identifiers. Public methods return metadata without `keyMaterial`.
