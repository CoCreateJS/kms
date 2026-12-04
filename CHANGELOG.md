# [2.0.0](https://github.com/CoCreateJS/kms/compare/v1.1.0...v2.0.0) (2026-12-04)


* feat!: use camelCase identity fields ([23b921f](https://github.com/CoCreateJS/kms/commit/23b921fe8bbe88a7d8ce672d12bcb13a0b50710d))


### Bug Fixes

* align CRUD methods with DB namespace ([4fd6c4f](https://github.com/CoCreateJS/kms/commit/4fd6c4f087b473e65d451a23ba2150b39cc3c713))
* standardize execute database payloads ([59ba47c](https://github.com/CoCreateJS/kms/commit/59ba47c46f752453ff5349f7511e08d85da5fb3e))


### Features

* add client and WebAuthn key management ([e17f698](https://github.com/CoCreateJS/kms/commit/e17f698246c7ade4103211f628808876f95087b0))
* expose KMS primitives and lifecycle API ([5131952](https://github.com/CoCreateJS/kms/commit/5131952cc0d9f600debf99a9b73fe454b005adcb))
* **kms:** manage versioned keys through CoCreateDB ([64c03c7](https://github.com/CoCreateJS/kms/commit/64c03c707480630dc571d4f3777f806c008703be))


### BREAKING CHANGES

* Replace organization_id and user_id contracts with organizationId and userId.

# [1.1.0](https://github.com/CoCreateJS/kms/compare/v1.0.0...v1.1.0) (2026-11-17)


### Features

* add portable cryptography APIs ([2316d92](https://github.com/CoCreateJS/kms/commit/2316d9273542e606e7932d7c7ad32bbab2c317e5))

# 1.0.0 (2026-11-15)


### Features

* initial CoCreate KMS release ([9a0b397](https://github.com/CoCreateJS/kms/commit/9a0b3973b7b5be165969e4547858405abe535bf5))

# Changelog

## Unreleased

- Add the CoCreateKMS server API for key generation, AES-256-GCM envelope encryption, decryption, in-memory caching, rotation, verification, and lifecycle management.
- Route managed key reads, writes, and lifecycle updates through tenant-scoped CoCreate CRUD envelopes.
- Reuse one KMS API per server context while isolating managed cache entries by organization and hostname.
- Document the normative KMS architecture, API, cryptography, and lifecycle contracts in `specifications/`.
- Add Cluster initialization for CoCreateKMS.
