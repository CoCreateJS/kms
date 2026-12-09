# CoCreateKMS

**Tenant-scoped key management and portable cryptography for CoCreate.**

CoCreate KMS provides a managed server API for generating cryptographic keys, encrypting and decrypting application data, rotating key versions, and enforcing key lifecycle state. It also provides standalone Web Crypto and JOSE utilities for browser and Node applications.

Managed key records use `root` as the lineage UUID (the original key UUID for every version). Older `keyRoot` records remain readable and are normalized to `root`; new writes use `root`. CoCreateDB stores its internal tree selector separately as `_tree`, so `root` remains an ordinary application property.

## Install

```sh
npm install @cocreate/kms
```

## Managed server API

Initialize KMS once on a CoCreate server after CRUD is available. The server owns attaching the returned API:

```js
import KMS from "@cocreate/kms";

this.kms = KMS.init(this);
```

Pass the trusted `organizationId` and `host` on each managed call. KMS generates and persists the material in CoCreateDB's `app.keys` array. Reads and cryptographic operations use the current database records.

```js
const tenant = { organizationId, host };
const key = await server.kms.create({
  ...tenant,
  type: "cryptographic",
  identifier: "app.data",
  purpose: "envelope-encryption",
  algorithm: "AES-256-GCM",
  name: "Application data"
});

const encrypted = await server.kms.encrypt({
  ...tenant, identifier: "app.data", data: "private message"
});
const { data } = await server.kms.decrypt({ ...tenant, ...encrypted });

// An exact version and the current version of a lineage are separate lookups.
await server.kms.read({ ...tenant, uuid: key.uuid });
await server.kms.read({ ...tenant, identifier: "app.data" });
```

Use `create`, `read`, `update`, and `delete` to manage records. Use `rotate`, `revoke`, `setExpiration`, and `destroy` for lifecycle operations. Encryption records the version UUID in the ciphertext metadata. KMS also reads legacy ciphertexts that reference an ObjectId.

For temporary or caller-managed material, use `server.kms.security` directly. For example, `server.kms.security.generateVapidKeys()` returns a P-256 pair without writing a record.

### Web Push VAPID keys

Notification uses `kms.read({ ...tenant, identifier: "notification.vapid" })` to fetch the shared public key and `kms.create()` with `algorithm: "ES256"` and `purpose: "vapid"` to provision it. A subscription stores the exact key UUID. A trusted server caller can use `kms.read({ ...tenant, uuid, material: true })` to obtain the matching pair and sign with `kms.security.createVapidToken()`.

VAPID keys have no automatic rotation by default. A push subscription is bound to the public key used to create it. Keep historical versions available for their existing subscriptions or have clients subscribe again when replacing the key.

### Server cryptography namespace

The Node server entry also exports `kms`, a synchronous namespace for cryptographic primitives, token, signature, encoding, and certificate-request helpers used by CoCreate server modules:

```js
import { kms } from "@cocreate/kms/server";

const pair = kms.generateKeyPair("rsa", { modulusLength: 2048 });
const token = kms.generateJWT({ header: { alg: "RS256" }, payload: { sub: "service" } }, pair.privateKey);
```

This namespace is separate from managed tenant key records and the portable Web Crypto API. Server integrations use `kms.*` helpers without initializing a managed KMS instance. Browser applications should use the portable `crypto`, `aes`, `jwt`, and related namespaces.

## Portable cryptography and JOSE

Portable utilities accept caller-supplied key bytes or Web Crypto `CryptoKey` objects. They are independent of managed key records and can be imported from the package root or the environment-specific subpaths.

```js
import KMS from "@cocreate/kms";

const key = await KMS.aes.generateKey();
const envelope = await KMS.aes.encrypt("private message", key, {
  aad: "record:123"
});
const plaintext = await KMS.aes.decrypt(envelope, key, {
  aad: "record:123"
});
```

`plaintext` is a `Uint8Array`. The portable AES-GCM envelope is `{ algorithm, iv, ciphertext, tag }`, which is distinct from the managed API’s `{ data, metadata }` result. Encryption creates a random 96-bit nonce internally and rejects a caller-supplied nonce. Use the same additional authenticated data (`aad`) when decrypting. Random nonce collisions remain probabilistically possible; deployments should set key-usage and rotation limits appropriate for AES-GCM.

The portable namespaces are `crypto`, `aes`, `hkdf`, `wrapping`, `envelope`, `sha256`, `ed25519`, `rsa.pss`, `encoding`, `jws`, `jwt`, and `jwk`. Supported algorithms are AES-128/256-GCM, HKDF-SHA-256/384/512, SHA-256/384/512, HMAC, Ed25519, RSA-PSS/SHA-256, and JOSE HS256, PS256, and EdDSA. AES operations accept raw key bytes or compatible native `CryptoKey` objects. HS256 requires a key of at least 32 bytes. JWS verification requires an explicit expected algorithm and a trusted verification key.

Portable key derivation and envelope encryption compose without KMS-managed storage:

```js
const wrappingKey = await KMS.hkdf.deriveKey(masterSecret, {
  salt: tenantSalt,
  info: "cocreate:example:data-wrap:v1",
  algorithm: "aes-256-gcm",
  extractable: false,
  usages: ["encrypt", "decrypt"]
});
const sealed = await KMS.envelope.encrypt("private data", wrappingKey, {
  aad: "record:123"
});
const plaintext = await KMS.envelope.decrypt(sealed, wrappingKey, {
  aad: "record:123"
});
```

`KMS.wrapping` encrypts raw key bytes into an authenticated AES-GCM envelope. Non-extractable `CryptoKey` values cannot be exported into this wrapping format. The portable envelope helper returns cryptographic values only; the caller supplies persistence and any application-specific metadata binding. See the [cryptography specification](specifications/cryptography.md) for exact formats and boundaries.

JWT verification supports issuer, audience, subject, clock tolerance, and an optional required-expiration policy:

```js
const pair = await KMS.ed25519.generateKeyPair();
const now = Math.floor(Date.now() / 1000);
const token = await KMS.jwt.generate({
  iss: "my-service",
  aud: "my-app",
  exp: now + 300
}, pair.privateKey, { alg: "EdDSA" });

const claims = await KMS.jwt.verify(token, pair.publicKey, {
  alg: "EdDSA",
  issuer: "my-service",
  audience: "my-app",
  requireExp: true
});
```

Without `requireExp: true`, JWT verification validates `exp` when present but does not require the claim. Applications should select an expiration policy that fits their use case.

The package root resolves to a Node entry on Node and a browser entry in browser-aware bundlers. Explicit `@cocreate/kms/server`, `@cocreate/kms/client`, `@cocreate/kms/browser`, `@cocreate/kms/core`, and compatibility `@cocreate/kms/portable` imports are available. Browser use requires Web Crypto in a secure context; Node requires version 20 or newer.

### Browser WebAuthn ceremonies

The browser entry also exposes `webauthn` and `createWebAuthn`. These helpers accept relying-party options from the application/server, call the browser's WebAuthn API, and return a server-serializable credential response separately from PRF output:

```js
import { webauthn } from "@cocreate/kms/browser";

const { credential, prf } = await webauthn.authenticate({
  publicKey: optionsFromServer,
  prf: { eval: { first: purposeSalt } },
  requirePRF: true
});
// Send credential for server verification; retain prf.first in the client.
```

The helpers use native `PublicKeyCredential.parseCreationOptionsFromJSON()` and `parseRequestOptionsFromJSON()` when available, with the existing byte conversion fallback for older browsers. They force `userVerification: "required"`. PRF output is returned separately and omitted from serialized credential JSON so it is not accidentally included in the assertion sent to the server. `register()` and `authenticate()` accept `requirePRF: true` to require a result before key creation or unlock. Registration reports whether PRF is enabled; an authenticator may require a later assertion before it returns a PRF result. These client helpers do not issue challenges or verify credentials; those relying-party operations remain server responsibilities.

### Server WebAuthn verification

The Node entry exports `createWebAuthnServer()`. It verifies ceremonies internally using Node’s built-in cryptography, with no third-party package or service. KMS requires the host to supply RP configuration and an atomic challenge store:

```js
import { createWebAuthnServer } from "@cocreate/kms/server";

const webauthn = createWebAuthnServer({
  resolveRP: async ({ organizationId, host }) => ({
    rpID: "example.com",
    rpName: "Example",
    expectedOrigin: `https://${host}`
  }),
  challengeStore // issue() stores; consume() atomically claims one unexpired challenge
});
```

`registrationOptions()` / `authenticationOptions()` create and store tenant-scoped, expiring challenges. `verifyRegistration()` / `verifyAuthentication()` consume the exact challenge before verifying it. The adapter must use shared storage and atomic one-time consumption in multi-worker deployments. KMS does not persist credentials or challenges: the application stores verified registration material and updates the stored authenticator counter returned by successful authentication. See the [API specification](specifications/api.md) for the adapter contract.

Registration uses `attestation: "none"` and supports ES256 (P-256), RS256 (RSA ≥2048 bits), and Ed25519 credentials. These algorithms also work with previously stored COSE public keys. Certificate attestation, enterprise attestation, other curves/algorithms, and cross-origin embedded ceremonies are outside this implementation’s policy and fail explicitly. This is a passkey verifier, not a certificate/provenance verifier; applications previously requesting direct or enterprise attestation must account for this policy change before adopting it. Native browser key-extraction helpers cannot replace server validation of authenticator data or signed assertions.

Supply trusted `userId` context for account-bound ceremonies; KMS binds it independently of tenant and purpose. For discoverable authentication without a known user or allowlist, the stored WebAuthn user handle and the returned `userHandle` must both be present and match. Keep all fields issued to `challengeStore.issue()` and return them unchanged from `consume()`. The stored entry now also binds offered algorithms, the registration user handle and excluded credentials, or the authentication allowlist. Persist the returned credential’s `userID` and `credentialDeviceType` with its existing ID, public key and counter. These let authentication enforce user-handle matching and immutable backup eligibility; older credentials without those fields still verify. Registration storage must atomically prevent an existing credential ID from being reassigned and must associate it with the authenticated account and tenant. Authentication callers must resolve and authorize that association on the server, including for discoverable credentials.

COSON remains CoCreate’s application serialization format. KMS returns ordinary objects and bytes for the host’s COSON transport/storage; it adds no application CBOR serializer. The bounded CBOR/COSE reader lives privately inside KMS solely for WebAuthn protocol data. `clientDataJSON` is JSON because WebAuthn requires it. Existing authenticated-data strings and wrapped-key formats remain unchanged so stored keys and ciphertext remain readable.

For online acquisition of a client-owned key wrapper, `createClientKeyAccessServer()` composes that verifier with credential, key-record, and authorization adapters. Its options method returns the one credential's current-version PRF input with a challenge purpose bound to the key, user, and credential. Its acquire method verifies the matching assertion, advances the stored credential counter with compare-and-set, then returns only that credential's wrappers across non-revoked versions. The wrappers contain no plaintext key or PRF output:

```js
import { encoding } from "@cocreate/kms/browser";

const { publicKey, prfInput } = await keyAccess.authenticationOptions({ ...trustedUser, keyId, credentialID });
const { credential, prf } = await webauthn.authenticate({
  publicKey,
  prf: { eval: { first: encoding.base64urlDecode(prfInput) } },
  requirePRF: true
});
const wrapped = await keyAccess.acquire({
  ...trustedUser, keyId, credentialID, challenge: publicKey.challenge, response: credential
});
await keyStore.set(wrapped.id, wrapped);
await clientKeys.unlock({ id: wrapped.id, credentialID, prfOutput: prf.first });
```

The `trustedUser` values must come from the server's authenticated request context. Once the client receives and stores a wrapper, it can unlock offline; server revocation cannot erase wrappers or plaintext keys already held by a client.

### Credential-protected client keys

`createClientKeyManager()` composes the WebAuthn PRF result with portable HKDF and wrapping primitives. It takes an optional caller-owned storage adapter and never opens a database itself:

```js
import { createClientKeyManager, webauthn } from "@cocreate/kms/browser";

const clientKeys = createClientKeyManager({ storage: keyStore }); // get/set plus atomic create (or compareAndSet); compareAndSet for updates
const prfInput = clientKeys.createPRFInput(); // persist this with the protected key record
const { credential, prf } = await webauthn.authenticate({
  publicKey: optionsFromServer,
  prf: { eval: { first: prfInput } },
  requirePRF: true
});
await clientKeys.createProtected({ id: "document-key", credentialID: credential.id, prfInput, prfOutput: prf.first });
```

A passkey’s private signing key stays inside the authenticator. PRF supplies separate secret material; HKDF derives an AES wrapping key that protects an independently generated KMS encryption key. Only the encrypted wrapper, public PRF input, salt and metadata are persisted. The client never exports the passkey’s private key, and the server never receives the PRF output or unwrapped client key.

PRF availability depends on the browser and authenticator, independently of WebAuthn login support. Do not create a PRF-protected key without an actual result. When registration only reports support, run a server-verified authentication ceremony with the same PRF input before creating the protected key. Provision another authorized passkey using `authorizeCredential()` while the current credential still works; otherwise loss of the only credential can make encrypted data unrecoverable. Passkey synchronization alone is not a KMS recovery policy. Verify PRF behavior for each supported browser/authenticator combination.

To unlock later, read the saved PRF input with `getPRFInput({ id, credentialID })`, evaluate it during a WebAuthn assertion, then call `unlock()` with its local PRF result. The manager also provides `rotate`, `setVersionExpiration`, `retireVersion`, `revokeVersion`, `authorizeCredential`, `revokeCredential`, `createMemory`, `encrypt`, `decrypt`, `lock`, and `close`. Each encrypted value records the exact key version it uses; rotation keeps earlier versions available for decryption until their optional decrypt deadline or immediate revocation. `encryptUntil` can stop new encryption while preserving a decryption grace period; retired versions require the grace deadline to pass. Protected-key creation requires atomic storage `create` or `compareAndSet(id, null, record)`; a get-then-set fallback is not safe across tabs. Rotation and lifecycle changes require atomic storage `compareAndSet`. Rotation validates every supplied PRF result against its current wrapper before saving, and never reactivates retired versions. Recovery adds wrappers only for versions still usable for decryption. Protected records contain wrapped key bytes, per-credential PRF inputs, and wrapping salts; records remain in the application's chosen storage. Access has separate absolute and inactivity limits and is checked on each cryptographic operation. `lock()` and `close()` also cancel in-flight activations; committed wrapped records remain stored. In-memory policies follow storage revision order, so delayed responses cannot restore older access. See the [API specification](specifications/api.md) for method contracts and limits.

For offline unlock, use `webauthn.deriveLocalPRF({ rpID, credentialID, prfInput })`. It generates a random local challenge, requires user verification, and returns only PRF output; the assertion is not exposed or sent to a server. This mode proves possession of the local credential for key unwrapping, not a server-verified login.

## Scope and compatibility

The portable API does not implement OAuth, access-token issuance or rotation, PKCE, JWE, ES256, or certificate validation. The Node `kms` namespace carries the existing CoCreate server helper contracts, while the portable API is a smaller Web Crypto surface. The client key manager reads its legacy single-version records and envelopes but does not rewrite existing ciphertext. Review the [cryptography specification](specifications/cryptography.md) before integrating persisted formats or choosing key-retention policies.

See the [KMS specifications](specifications/README.md) for architecture, API, lifecycle, and cryptography contracts.
