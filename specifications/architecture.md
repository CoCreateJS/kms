# Architecture and Tenancy

## Service initialization

KMS is a server service, not a tenant-specific object factory. Cluster initializes it after CRUD is available and attaches the returned API:

```js
server.kms = KMS.init(server);
```

Calling `init()` again with the same server object returns the same API. Each instance keeps lifecycle timers that reference UUIDs. Managed keys live in CoCreateDB.

## Tenant context

The host application resolves the tenant and passes trusted `organizationId` and `host` on each call. KMS forwards those values in the CRUD envelope. The database stores managed cryptographic records in `app.keys`.

## Data operations

KMS generates key material using its security capabilities, manages lineage versions, and evaluates lifecycle state on each managed use. It awaits CRUD responses. CoCreateDB owns caching, indexing, persistence, replication, and database metadata. Private and symmetric material is available through authorized server calls to `kms.read()`.

## Portable cryptography

Portable Web Crypto and JOSE utilities accept caller-supplied key material and do not use the managed key store. They can be used independently of a CoCreate server.

## Client key custody and server authorization

The client key manager owns only in-memory usable keys and cryptographic policy. Persistent records are read and written through an injected `get` / `set` / optional `delete` adapter. Atomic `compareAndSet` is required for version rotation, credential changes, and version lifecycle changes; atomic `create` is recommended. No database, IndexedDB, OPFS, or filesystem implementation is bundled into KMS. Persisted client key records contain random key bytes wrapped under a key derived from that credential's WebAuthn PRF result; the PRF input is public and stored with each credential wrapper so the client can evaluate it again. Each encrypted value carries the exact key ID and version in authenticated metadata. Rotation makes a fresh version current and retains earlier versions for decryption until a configured deadline, retirement, or immediate revocation.

The server-side client key access service composes three injected responsibilities: trusted authorization, credential lookup/counter compare-and-set, and tenant-scoped wrapped-key lookup. It verifies a purpose-bound WebAuthn assertion before returning only the matching credential wrapper. It never receives the PRF result or usable client key. The challenge store and adapters must provide shared, tenant-scoped, atomic behavior when deployed across workers.

Acquisition is an authorization decision at the time of delivery. After a client receives and persists a wrapper, the client may unlock offline; server-side revocation cannot erase a wrapper or plaintext already retained by that client. Applications needing immediate revocation must keep key use online or rotate the protected key and control delivery of its new wrapper.
