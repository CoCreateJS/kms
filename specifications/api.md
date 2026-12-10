# API and Key Records

Managed methods accept one flat object with trusted `organizationId` and `host`. `init(server)` returns the managed API. `kms.security` exposes standalone helpers for callers that manage their own material.

| Method | Behavior |
|---|---|
| `create({ organizationId, host, type?, identifier?, purpose?, algorithm?, name?, description?, rotation?, activates?, expires? })` | Generate and persist the first version. Defaults to `cryptographic` and `AES-256-GCM`. Use `ES256` for P-256. |
| `read({ organizationId, host, uuid?, identifier?, type?, purpose?, material? })` | Return an exact version by UUID, the current eligible version by identifier, or an array containing one eligible version per lineage by type and purpose. Exact and identifier reads return `null` for no match. |
| `update({ organizationId, host, uuid, name?, description?, rotation?, activates?, expires? })` | Patch mutable metadata. Rotation options merge by field. Pass `null` to remove optional fields. |
| `delete({ organizationId, host, uuid, by? })` | Logically delete the version. |
| `rotate({ organizationId, host, uuid, delay?, verify? })` | Create the next version while retaining earlier versions. |
| `revoke({ organizationId, host, uuid, by? })` | Revoke the selected version. |
| `setExpiration({ organizationId, host, uuid, expires })` | Set or clear expiration. |
| `destroy({ organizationId, host, uuid, confirm, dependenciesCleared })` | Remove usable material from the selected record after confirmation. |
| `encrypt({ organizationId, host, identifier?, uuid?, data, context? })` | Encrypt using the current eligible AES version of the selected lineage. |
| `decrypt({ organizationId, host, data, metadata, allowExpired?, allowRevoked? })` | Decrypt using the exact version named by the ciphertext. |

`read()` returns metadata and any public key by default. `material: true` is a server capability. For calls carrying a user or API key identity, KMS requests authorization for `kms.readMaterial` before reading. Server code supplies trusted context and must keep this capability behind its authorization boundary. `close()` cancels the instance's lifecycle timers.

## WebAuthn ceremony APIs

The browser entry exports `createWebAuthn()` and a default `webauthn` instance. `register({ publicKey, prf?, signal?, requirePRF? })` and `authenticate({ publicKey, prf?, signal?, requirePRF? })` accept the server-produced WebAuthn options, force user verification to `required`, and return `{ credential, prf }`. `credential` is a JSON-safe registration/assertion payload with all extension outputs omitted. `prf` contains browser-local result bytes and support status; callers must not include these bytes in requests to the server. `requirePRF: true` rejects either ceremony if no PRF result is returned. Native JSON options parsers are feature-detected; older browsers use KMS’s shared base64url encoding utilities. Registration can report PRF support before any PRF result exists; an authentication ceremony can evaluate it later. `deriveLocalPRF({ rpID, credentialID, prfInput, signal? })` runs a user-verified local assertion with a fresh client-generated challenge and returns only `{ credentialID, prfOutput }`. It is for local unlock and does not provide a server-verified authentication assertion.

The Node entry exports `createWebAuthnServer({ resolveRP, challengeStore, timeout? })`. The RP resolver receives trusted `{ organizationId, host }` context and returns `{ rpID, rpName, expectedOrigin }`. Registration and authentication option methods generate challenges and call `challengeStore.issue({ ceremony, challenge, scope, userId, expiresAt, rpID, expectedOrigin, challengeContext })`. Verification methods call `challengeStore.consume({ ceremony, challenge, scope, userId, challengeContext, now })`. `consume` must atomically match the ceremony, tenant, host, user and purpose, then claim and remove the exact unexpired challenge and return its stored entry, or return a falsy value. This contract prevents challenge replay, cross-tenant reuse, and cross-purpose reuse across workers when backed by shared storage.

`createClientKeyAccessServer({ webauthn, credentials, keys, authorize })` adds server-authorized acquisition for PRF-protected client keys. `authenticationOptions({ organizationId, host, userId, keyId, credentialID })` checks authorization and association, then returns WebAuthn options plus the public PRF input for the current version. Its challenge is bound to the acquisition action, key, credential, and user. `acquire()` verifies the resulting assertion with that exact purpose context, atomically advances the stored credential counter, and returns only that credential's wrappers for all non-revoked versions. `credentials` must implement scoped `get()` and compare-and-set `compareAndSetCounter()`; the atomic counter update must also reject inactive/reassigned credentials and must not reactivate revoked records; `keys.get()` must enforce tenant scope; `authorize()` must throw on denial. KMS does not persist either adapter's records.

Registration verification returns the verified credential material for the caller to store. Authentication verification requires the stored credential public key, ID, and counter and returns the new counter for the caller to update atomically. KMS does not store credentials or challenges. The server API uses native Node cryptography and an internal bounded WebAuthn CBOR/COSE reader, with zero package dependencies. It requests and verifies only `none` attestation and supports ES256/P-256, RS256/RSA ≥2048 bits, and Ed25519. Unsupported attestation requests and algorithms fail before a challenge is issued; signed/certificate attestation responses fail rather than being treated as none. Cross-origin ceremonies are rejected. PRF support must be established independently on the client. See [WebAuthn compliance and integration](webauthn-compliance.md) for the supported profile and deployment requirements.

The challenge adapter must preserve the complete issued entry, including the trusted `userId` (or null), `algorithms`, `userID`, `excludedCredentialIDs` on registration and `credentialIDs` on authentication. Registration accepts `userName`, optional stable opaque `userID` bytes (1–64 bytes; defaults to 32 random bytes), `userDisplayName`, `excludeCredentials`, `authenticatorSelection`, `extensions`, and `supportedAlgorithmIDs`. Its default algorithms are `[-7, -257, -8]`; subsets are allowed. The response’s algorithm must have been offered for that challenge. User verification and user presence are required for both ceremonies.

Persist `registrationInfo.credential` with its `id`, COSE `publicKey` bytes, `counter`, `transports`, `userID`, `rpID`, and `credentialDeviceType` under the trusted account and tenant. Create the credential atomically without reassigning any previously registered credential ID. `verifyAuthentication()` accepts that stored credential, optionally including `userID` (base64url or bytes) and `credentialDeviceType` (`singleDevice` or `multiDevice`). A supplied assertion user handle must match a stored handle. The verifier checks the stored RP ID and backup eligibility whenever the corresponding metadata is present. Scope old records by their original RP in the trusted adapter and populate missing metadata from trustworthy records. A zero counter is accepted when both stored and returned counters are zero; otherwise it must advance. Returned `credentialBackedUp` reports current backup state. A supplied trusted `userId` is bound to issuance and verification in addition to tenant and purpose. When no trusted user was supplied, authentication requires the stored WebAuthn `userID` and a non-null matching response `userHandle`. Account/tenant association and counter persistence remain server adapter responsibilities; never use an unverified response’s user handle as trusted identity.

KMS returns application objects for CoCreate COSON transport and storage. It does not import standalone CBOR or COSE packages. WebAuthn’s required JSON and binary wire formats stay protocol-specific; existing key-wrapper authenticated-data formats remain compatible.

## Client key manager

The browser and `@cocreate/kms/client` entries export `createClientKeyManager({ storage?, webcrypto?, defaultAccessDuration?, defaultInactivityTimeout? })`. Storage is an injected adapter with `get(id)` and `set(id, record)`; `delete(id)` is needed for `deleteProtected()`. Protected-key creation requires atomic `create(id, record)` or `compareAndSet(id, null, record)` (null means the record must not exist) to prevent duplicate creation races. A get-then-set fallback is not supported; a get/set-only adapter can still load and unlock existing records. `compareAndSet(id, expectedRevision, nextRecord)` is required for rotation, credential changes, and version revocation; it must treat a legacy record with no revision as revision 0 and atomically save only when the revision matches. The manager does not import IndexedDB, OPFS, or another storage implementation.

`createPRFInput()` generates a 32-byte public input to evaluate in a WebAuthn PRF ceremony. `createProtected({ id, credentialID, prfInput, prfOutput, accessDuration?, inactivityTimeout? })` generates version 1 of a random AES-256 key lineage and stores only its PRF-wrapped key and metadata. `getPRFInput({ id, credentialID })` retrieves the saved input for a later assertion. `unlock({ id, credentialID, prfOutput, accessDuration?, inactivityTimeout? })` restores usable versions as non-extractable `CryptoKey` objects. `encrypt()` includes the exact key ID and version in authenticated envelope metadata; `decrypt()` selects that version and never substitutes the current key. `rotate({ id, credentials: [{ credentialID, prfOutput }] })` creates a new current key version and requires one fresh PRF output for every credential authorized on the current version. Each supplied PRF result must successfully unwrap its current wrapper before any mutation; incorrect results cannot silently save an inaccessible new key. Expired current versions cannot be rotated, and retired/revoked versions retain their status across later rotations. Older versions remain decryptable unless their policy expires or they are revoked/retired. `setVersionExpiration({ id, version, encryptUntil?, decryptUntil? })` writes ISO date deadlines or null using storage compare-and-set. `encryptUntil` applies only to the current version and stops new encryption while allowing decryption during the grace period; `decryptUntil` ends access to that version. `retireVersion({ id, version })` marks a historical version retired only after its decrypt deadline passes. Use `revokeVersion()` for immediate blocking. `authorizeCredential()` adds a wrapper across usable versions after authenticating with an existing credential; expired, retired and revoked versions receive no new wrappers; `revokeCredential()` cannot remove the last wrapper for an active version. `createMemory()` creates an ephemeral memory-only key. All cryptographic operations enforce both an absolute access deadline and a sliding inactivity deadline. `lock()` and `close()` drop the manager's references to usable keys and cancel pending activation for the affected keys. A pending create/unlock rejects if superseded by a lock, policy update, close, or newer activation. `status()` only observes state and does not cancel pending work. If protected creation has already committed its wrapped record, canceling activation leaves that record stored and locked; it can be unlocked later. Successful storage responses update in-memory policies only in increasing revision order. Timers schedule future live-key deadlines and skip already expired versions.

PRF results must be 32-byte values returned by a WebAuthn assertion and remain in the browser. The storage adapter must protect its records against unauthorized modification and deletion; AES-GCM detects modification to wrapped keys. JavaScript cannot guarantee erasure of copies already retained elsewhere, so the manager does not expose key references and callers should pass keys directly to its operations.

Version 2 records contain `{ format: 2, id, algorithm, currentVersion, revision, versions }`. Each version has its own wrapper set, status (`active`, `historical`, `retired`, or `revoked`), and optional `encryptUntil` / `decryptUntil` dates. Deadlines default to null. Version 1 records and ciphertexts remain readable; the next successful update migrates the record to version 2 without rewriting old ciphertext.

## Managed record

KMS awaits the response from `server.db.execute()` for managed records in `app.keys`. `organizationId` and `host` are envelope fields. CoCreateDB owns persistence and replication.

```js
{
  uuid,
  type: "cryptographic",
  identifier: "notification.vapid",
  purpose: "vapid",
  name: "Push Notifications",
  description: "Application push notification signing key",
  algorithm: "ES256",
  root: uuid,
  version: 1,
  key: { publicKey, privateKey },
  status: "active"
}
```

`uuid` identifies a version. `root` references the original record UUID. The original record has `root === uuid`, and each rotation keeps that same `root`. `key` contains the cryptographic material. `identifier` identifies the lineage in its tenant scope and remains stable across rotation. `purpose` classifies the key. `name` and `description` are editable. AES material is a base64url string. Optional lifecycle fields are written when applicable. Protect direct access to the key array with database authorization.

CoCreateDB reserves its top-level `root` field for record routing. KMS stores the lineage reference in `keyRoot` and exposes it as `root` in its API. Persisted `key` holds the material. KMS can still read records that stored the lineage in `key` and the material in `keyMaterial`.

## Native passkey validation

Run `npm test` for the unit and synthetic integration suite. Tests include real native ES256, RS256 and Ed25519 signatures, malformed binary data and ceremony bindings, and client wrapping/unlocking. The managed-server authorization fixture follows `authorize.request(request)` and returns the mutated authorized request.

For Chromium integration, install Playwright separately from KMS and run:

```sh
KMS_PLAYWRIGHT_MODULE=/absolute/path/to/playwright node scripts/webauthn-browser.mjs
```

If Playwright is already resolvable from the repository, `node scripts/webauthn-browser.mjs` is sufficient. The script uses an ephemeral localhost server and a Chromium CTAP2 virtual authenticator with PRF enabled. It exercises native browser option parsers, registration, server signature verification, PRF-protected encryption, authorized wrapper acquisition, and offline unlock/decryption. It does not contact a third-party API. Virtual-authenticator success does not establish physical-device, provider synchronization, or cross-browser PRF compatibility; those still require device testing.
