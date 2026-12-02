# Architecture and Tenancy

## Service initialization

KMS is a server service, not a tenant-specific object factory. Cluster initializes it after CRUD is available and attaches the returned API:

```js
server.kms = KMS.init(server);
```

Calling `init()` again with the same server object returns the same API instance. The instance owns process-local caches and timers. Each worker or server process has its own instance and cache.

The server object supplies tools such as `server.crud` and authorization. It is not the tenant identity and KMS does not attach itself to the server; the caller performs that assignment.

## Tenant context

The HTTP/Cluster layer resolves the request hostname to an organization and passes trusted `organization_id` and `host` values to KMS. Every managed operation requires both values, either at the top level or within the accepted `scopes` context. KMS does not resolve hostnames, infer an organization from server-wide defaults, or select a tenant at initialization.

Every CRUD envelope includes the operation's `organization_id` and `host`. Key cache entries are isolated by that same pair, so a key cached for one tenant cannot satisfy a request for another tenant. Callers must only pass trusted tenant context established by the host application.

## Data operations

KMS uses `server.crud.send()` directly for managed key records in the `app` database and `keys` array. Records are distinguished by `type: "cryptographic"` and include a tenant's organization identity. KMS performs reads, creates, and updates needed by its API. It does not implement a database, provider adapter, replication process, or separate persistence path.

CRUD handles its in-memory data path, peer distribution, retries, and configured persistence. KMS considers the request successful when CRUD returns without `error` and without `success: false`; it does not wait for later persistence or peer work.

CRUD owns database-managed `created` / `updated` metadata. KMS owns cryptographic material, key versions, activation, expiration, revocation, and logical deletion metadata.

## Portable cryptography

Portable Web Crypto and JOSE utilities accept caller-supplied key material and do not use the managed key store. They can be used independently of a CoCreate server.

## Client key custody and server authorization

The client key manager owns only in-memory usable keys and cryptographic policy. Persistent records are read and written through an injected `get` / `set` / optional `delete` adapter. Atomic `compareAndSet` is required for version rotation, credential changes, and version lifecycle changes; atomic `create` is recommended. No database, IndexedDB, OPFS, or filesystem implementation is bundled into KMS. Persisted client key records contain random key bytes wrapped under a key derived from that credential's WebAuthn PRF result; the PRF input is public and stored with each credential wrapper so the client can evaluate it again. Each encrypted value carries the exact key ID and version in authenticated metadata. Rotation makes a fresh version current and retains earlier versions for decryption until a configured deadline, retirement, or immediate revocation.

The server-side client key access service composes three injected responsibilities: trusted authorization, credential lookup/counter compare-and-set, and tenant-scoped wrapped-key lookup. It verifies a purpose-bound WebAuthn assertion before returning only the matching credential wrapper. It never receives the PRF result or usable client key. The challenge store and adapters must provide shared, tenant-scoped, atomic behavior when deployed across workers.

Acquisition is an authorization decision at the time of delivery. After a client receives and persists a wrapper, the client may unlock offline; server-side revocation cannot erase a wrapper or plaintext already retained by that client. Applications needing immediate revocation must keep key use online or rotate the protected key and control delivery of its new wrapper.
