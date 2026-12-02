# CoCreateKMS

**Tenant-scoped key management and portable cryptography for CoCreate.**

CoCreate KMS provides a managed server API for generating cryptographic keys, encrypting and decrypting application data, rotating key versions, and enforcing key lifecycle state. It also provides standalone Web Crypto and JOSE utilities for browser and Node applications.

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

Pass the trusted tenant context resolved for the request. The same KMS service instance serves every tenant; key records and cache entries are scoped by organization and hostname.

```js
const key = await server.kms.generate({
  organization_id,
  host,
  name: "Application data"
});

const encrypted = await server.kms.encrypt({
  organization_id,
  host,
  _id: key._id,
  data: { message: "private" }
});

const result = await server.kms.decrypt({
  organization_id,
  host,
  data: encrypted.data,
  metadata: encrypted.metadata
});
```

KMS returns public key metadata without exposing key material. Encrypted values include metadata identifying the exact key version used, so decryption does not silently switch to a newer key.

### Managed key lifecycle

| Method | Purpose |
|---|---|
| `generate()` | Create the first key version for the current tenant. |
| `encrypt()` / `decrypt()` | Encrypt application data and decrypt it with its original key version. |
| `get()` / `set()` | Retrieve a key or place one in the local process cache. |
| `rotate()` | Create a new version in an existing key lineage. |
| `setExpiration()` | Set or clear a version’s expiration. |
| `revoke()` | Revoke a specific key version. |
| `delete()` | Mark a key version logically deleted. |
| `destroy()` | Clear local key material after explicit dependency confirmation. |
| `invalidate()` / `close()` | Clear cached keys or release KMS resources. |

Managed encryption uses AES-256-GCM envelope encryption. Key versions use unique identifiers and retain historical versions for decryption unless their lifecycle state prevents access. Rotation does not re-encrypt existing application data.

Managed key records are read and written through `server.crud.send()` in the `app` database's `keys` array, using `type: "cryptographic"`. Each request includes its `organization_id` and `host`. CRUD owns its in-memory data path, peer distribution, retries, and configured persistence. KMS treats a CRUD response without `error` (and without `success: false`) as success and does not wait for later persistence work. CRUD also owns `created` and `updated` metadata; KMS owns key-specific lifecycle fields.

The server context supplies tools such as CRUD and authorization. KMS does not resolve hostnames or infer a tenant from server-wide state. The HTTP/Cluster layer resolves hostname to organization before dispatch and supplies that tenant context to each managed KMS call.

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

The helpers force `userVerification: "required"`. PRF output is returned separately and omitted from serialized credential JSON so it is not accidentally included in the assertion sent to the server. Registration reports whether PRF is enabled; an authenticator may require a later assertion before it returns a PRF result. These client helpers do not issue challenges or verify credentials; those relying-party operations remain server responsibilities.

### Server WebAuthn verification

The Node entry exports `createWebAuthnServer()`. It delegates registration and assertion parsing and verification to `@simplewebauthn/server`, while KMS requires the host to supply RP configuration and an atomic challenge store:

```js
import { createWebAuthnServer } from "@cocreate/kms/server";

const webauthn = createWebAuthnServer({
  resolveRP: async ({ organization_id, host }) => ({
    rpID: "example.com",
    rpName: "Example",
    expectedOrigin: `https://${host}`
  }),
  challengeStore // issue() stores; consume() atomically claims one unexpired challenge
});
```

`registrationOptions()` / `authenticationOptions()` create and store tenant-scoped, expiring challenges. `verifyRegistration()` / `verifyAuthentication()` consume the exact challenge before verifying it. The adapter must use shared storage and atomic one-time consumption in multi-worker deployments. KMS does not persist credentials or challenges: the application stores verified registration material and updates the stored authenticator counter returned by successful authentication. See the [API specification](specifications/api.md) for the adapter contract.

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

const clientKeys = createClientKeyManager({ storage: keyStore }); // get/set; create and compareAndSet enable atomic updates
const prfInput = clientKeys.createPRFInput(); // persist this with the protected key record
const { credential, prf } = await webauthn.authenticate({
  publicKey: optionsFromServer,
  prf: { eval: { first: prfInput } },
  requirePRF: true
});
await clientKeys.createProtected({ id: "document-key", credentialID: credential.id, prfInput, prfOutput: prf.first });
```

To unlock later, read the saved PRF input with `getPRFInput({ id, credentialID })`, evaluate it during a WebAuthn assertion, then call `unlock()` with its local PRF result. The manager also provides `rotate`, `setVersionExpiration`, `retireVersion`, `revokeVersion`, `authorizeCredential`, `revokeCredential`, `createMemory`, `encrypt`, `decrypt`, `lock`, and `close`. Each encrypted value records the exact key version it uses; rotation keeps earlier versions available for decryption until their optional decrypt deadline or immediate revocation. `encryptUntil` can stop new encryption while preserving a decryption grace period; retired versions require the grace deadline to pass. Rotation and lifecycle changes require atomic storage `compareAndSet`. Protected records contain wrapped key bytes, per-credential PRF inputs, and wrapping salts; records remain in the application's chosen storage. Access has separate absolute and inactivity limits and is checked on each cryptographic operation. See the [API specification](specifications/api.md) for method contracts and limits.

For offline unlock, use `webauthn.deriveLocalPRF({ rpID, credentialID, prfInput })`. It generates a random local challenge, requires user verification, and returns only PRF output; the assertion is not exposed or sent to a server. This mode proves possession of the local credential for key unwrapping, not a server-verified login.

## Scope and compatibility

The portable API does not implement OAuth, access-token issuance or rotation, PKCE, JWE, ES256, or certificate validation. The Node `kms` namespace carries the existing CoCreate server helper contracts, while the portable API is a smaller Web Crypto surface. The client key manager reads its legacy single-version records and envelopes but does not rewrite existing ciphertext. Review the [cryptography specification](specifications/cryptography.md) before integrating persisted formats or choosing key-retention policies.

See the [KMS specifications](specifications/README.md) for architecture, API, lifecycle, and cryptography contracts.
