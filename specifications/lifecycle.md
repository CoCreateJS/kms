# Lifecycle, Rotation, and Recovery

## Lifecycle metadata

KMS writes lifecycle fields only when they apply. `activates` and `expires` are date values, rather than `{ on }` wrappers. A key that is active immediately has no `activates` field, and a key without an expiry has no `expires` field. On revocation or deletion, KMS adds the corresponding `revoked` or `deleted` attribution (the acting user or system); those fields are absent beforehand. It does not generate or manage database-owned `created` and `updated` metadata. CRUD manages those fields.

`setExpiration({ organizationId, host, uuid, expires })` sets or clears the `expires` date (`null` clears it). Expiration affects use of that key version but does not delete its record or material.

By default, encryption requires an active, non-expired, non-revoked, non-deleted version whose activation time has arrived and whose optional verification succeeded. Decryption resolves the exact referenced version; expired or revoked versions require `allowExpired: true` / `allowRevoked: true`. Deleted and destroyed versions cannot decrypt.

## Versioning and rotation

Rotation reads the lineage through CRUD, creates the next version, and keeps the lineage root UUID in `root`. Existing versions remain available for historical decryption unless policy revokes, deletes, or destroys them. Rotation does not re-encrypt consumer data.

Set `rotation.interval` in milliseconds to enable automatic rotation. A rotation uses its explicit delay, the configured `rotation.delay`, or 60 seconds. The new version becomes eligible at `activates`. Until then, reads can resolve the preceding eligible version.

Timers re-read the version and lineage before rotating. Workers targeting the same next version use the same UUID and rely on database create uniqueness to resolve a race. A managed lineage read re-arms scheduling after restart. Availability verification can use a per-call callback or `server.kmsConfig.verify`. It checks candidate metadata before the candidate is committed and must return `true` or `{ verified: true }`.

## Revocation, deletion, and destruction

Revocation blocks new encryption by default and updates the record in CRUD. Historical decryption can be explicitly allowed. Logical deletion blocks use of the version and retains its stored material until destruction. Neither action automatically cascades across a lineage.

`destroy()` requires `confirm` to equal that version's UUID and `dependenciesCleared: true`. The latter is a caller attestation, not an automated dependency scan. KMS updates the record with `key: null` and `status: "destroyed"`. Physical erasure from provider backups or media is outside KMS.

## Recovery

Managed key recovery reads the tenant's record through CRUD. CRUD and CoCreateDB own the configured data and persistence lifecycle. Ciphertext alone cannot recreate a lost key. KMS does not implement a separate database, provider, replication mechanism, or backup policy.
