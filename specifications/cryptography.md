# Cryptography and Key Material

## Key generation and envelope encryption

The initial algorithm is AES-256-GCM. Each KMS key version contains a random 32-byte KEK. Each encrypted value receives an independent random 32-byte DEK. KMS encrypts the value with the DEK and wraps the DEK with the selected KEK.

KMS generates key material and uses it in process. Managed key records, including their material, are sent through the tenant-scoped CRUD API. CRUD and CoCreateDB own the configured data and persistence lifecycle; KMS does not implement a separate storage adapter.

## Ciphertext format

`encrypt()` returns `{ data, metadata }`. `data` is base64url ciphertext. Metadata includes:

```js
{
  format: 1,
  key: "exact-version-object-id",
  version: 1,
  algorithm: "AES-256-GCM",
  encoding: "string | json | buffer",
  context: null,
  iv: "...",
  tag: "...",
  wrappedDEK: "base64url-encoded JSON AES-GCM envelope"
}
```

The data AES-GCM additional authenticated data binds `format`, `key`, `version`, `algorithm`, `encoding`, and `context`. The wrapped-DEK additional authenticated data binds it to the exact KMS key version and the `wrap-DEK` operation. Tampering with ciphertext, tags, version identity, or authenticated metadata causes decryption to fail.

`decrypt()` resolves only the exact version in `metadata.key`; it never substitutes another version. Missing or destroyed historical keys are errors.

## Secret handling

Key material is held in KMS process memory and is not returned from public methods. Managed key records carry material in CRUD requests and responses; protect the shared keys array using host authorization policy. JavaScript strings and garbage-collected copies cannot be reliably zeroized; temporary buffers are cleared where practical.

## Portable Web Crypto API

The portable API in `src/portable/` is separate from the managed key-record API. It accepts raw bytes or `CryptoKey` values supplied by the caller and performs no organization lookup, CRUD access, persistence, or key rotation.

The exported namespaces are `crypto`, `aes`, `hkdf`, `wrapping`, `envelope`, `sha256`, `ed25519`, `rsa.pss`, `encoding`, `jws`, `jwt`, and `jwk`. Supported primitives are AES-128-GCM and AES-256-GCM; HKDF with SHA-256/384/512; SHA-256/384/512; HMAC; Ed25519; and RSA-PSS with SHA-256. JOSE supports only HS256, PS256, and EdDSA. JWS verification requires an explicit expected algorithm matching the protected header and a trusted key supplied by the caller. CryptoKey type, permitted usage, and hash are checked against that algorithm. HS256 keys must be at least 256 bits. Empty JWS payloads are supported.

`hkdf.deriveBits(material, { salt, info, length, hash })` and `hkdf.deriveKey(material, { salt, info, hash, algorithm, extractable, usages })` derive key material using Web Crypto HKDF. Give each purpose and protocol a distinct, documented `info` value. The default output hash is SHA-256; `length` is in bits and defaults to 256 for `deriveBits`.

`aes.generateKey()` retains its existing behavior and returns random raw bytes for compatibility. `aes.generateCryptoKey({ algorithm, extractable, usages })` generates a native AES-GCM `CryptoKey`; it defaults to non-extractable and encrypt/decrypt usage.

`wrapping.wrap(rawKeyBytes, wrappingKey, { algorithm, aad })` protects raw key bytes in an authenticated AES-GCM envelope. `wrapping.unwrap(envelope, wrappingKey, { aad, format, algorithm, usages, extractable })` returns bytes by default or imports the plaintext as an AES-GCM `CryptoKey` when `format: "cryptoKey"` is selected. This is authenticated encryption of key bytes, not Web Crypto's AES-KW `wrapKey()` operation. Non-extractable CryptoKeys cannot be exported into this wrapping format; storage-specific structured cloning is a separate concern.

`envelope.encrypt(data, wrappingKey, { algorithm, aad })` generates a fresh random data-encryption key (DEK), encrypts the data, and wraps the DEK. `envelope.decrypt(value, wrappingKey, { aad })` unwraps the DEK and decrypts. The portable envelope shape is `{ format: 1, algorithm, encrypted, wrappedKey }`; callers own persistence and metadata binding. This helper does not provide managed tenant authorization or key lifecycle policy.

## Client key manager versions

The client key manager stores a separate version 2 record shape: `{ format: 2, id, algorithm, currentVersion, revision, versions }`. Each version contains per-credential wrappers, status and optional `encryptUntil` / `decryptUntil` dates. Both deadlines default to null. `encryptUntil` stops encryption at its deadline but leaves decryption available through the grace period; `decryptUntil` then blocks decryption and removes that key from the active session. Rotation changes `currentVersion` and retains historical wrappers. `retireVersion()` can mark a historical version retired only after its decrypt deadline passes; `revokeVersion()` blocks a historical version immediately. These policies require atomic storage `compareAndSet` updates. They constrain this manager's future use, but cannot erase wrappers, plaintext, or keys already copied by another client.

For compatibility, the client manager reads legacy single-version records (`format: 1`) and their version 1 envelopes. The next successful record update writes version 2 metadata; existing ciphertext is never rewritten.

The Node server entry also exports a synchronous `kms` namespace for existing server contracts such as RSA/EC PEM key pairs, JWTs, VAPID, JWK, CSR, certificate parsing, HMAC, and encoding helpers. These utilities operate on keys passed by their callers; they are not themselves tenant-managed key record operations.

Portable AES encryption returns `{ algorithm, iv, ciphertext, tag }`, with Base64URL-encoded fields. The nonce is 12 random bytes and the tag is 16 bytes. Encryption generates the nonce internally and rejects caller-supplied nonces. Random nonce collisions remain probabilistically possible, so deployments must set key-usage and rotation limits appropriate for AES-GCM. The same AAD must be supplied for decryption. Decryption returns plaintext bytes. Keys and ciphertext are not managed or stored by these functions.

Base64URL decoding rejects noncanonical encodings. JWT verification checks expiration when an `exp` claim is present; set `requireExp: true` to reject tokens without that claim. Issuer, audience, and subject are checked when configured in the verification call. OAuth, access-token issuance or rotation, PKCE, JWE, ES256, and certificate validation are outside this API.

Browser builds use `globalThis.crypto` and require a secure context with Web Crypto. The Node entry uses `node:crypto` Web Crypto. These APIs are asynchronous except for encoding operations. The supplied tests exercise Web Crypto under Node; browser entry import was smoke-checked in Node, but a real browser run remains outstanding.
