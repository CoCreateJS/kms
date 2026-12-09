import { createKMS } from '../core/index.js';

const fail = message => new Error(`[CoCreateKMS:Client] ${message}`);
const bytes = value => value instanceof Uint8Array ? new Uint8Array(value) : value instanceof ArrayBuffer ? new Uint8Array(value.slice(0)) : null;
const identity = id => {
    if (typeof id !== 'string' || !id.trim()) throw fail('A non-empty key id is required.');
    return id;
};
const secretBytes = (value, label) => {
    const result = bytes(value);
    if (!result || result.length !== 32) throw fail(`${label} must be 32 bytes.`);
    return result;
};
const dateValue = (value, label) => {
    if (value == null) return null;
    const time = Date.parse(value);
    if (!Number.isFinite(time)) throw fail(`${label} must be a valid date or null.`);
    return new Date(time).toISOString();
};
const publicMetadata = record => Object.freeze({
    id: record.id,
    algorithm: record.algorithm,
    currentVersion: record.currentVersion,
    versions: record.versions.map(({ version, createdAt, status, encryptUntil, decryptUntil }) => ({
        version, createdAt, status: status ?? 'active', encryptUntil: encryptUntil ?? null, decryptUntil: decryptUntil ?? null
    })),
    credentialIDs: [...new Set(record.versions.filter(item => item.status !== 'revoked').flatMap(item => item.wrappings.map(wrapper => wrapper.credentialID)))]
});

export function createClientKeyManager({
    storage,
    webcrypto = globalThis.crypto,
    defaultAccessDuration = 5 * 60_000,
    defaultInactivityTimeout = 60_000,
    now = Date.now,
    schedule = setTimeout,
    cancel = clearTimeout
} = {}) {
    const kms = createKMS(webcrypto);
    const active = new Map();
    const pendingActivations = new Map();
    const persistent = !!(storage && typeof storage.get === 'function' && typeof storage.set === 'function');

    function duration(value, fallback, label) {
        const ms = value ?? fallback;
        if (!Number.isSafeInteger(ms) || ms < 1 || ms > 30 * 24 * 60 * 60_000)
            throw fail(`${label} must be between 1 millisecond and 30 days.`);
        return ms;
    }

    function lock(id) {
        const pending = pendingActivations.delete(id);
        const state = active.get(id);
        if (!state) return pending;
        cancel(state.timer);
        active.delete(id);
        return true;
    }

    async function withActivation(id, operation) {
        const token = Symbol();
        pendingActivations.set(id, token);
        try { return await operation(token); }
        finally { if (pendingActivations.get(id) === token) pendingActivations.delete(id); }
    }

    function scheduleExpiration(id, state) {
        pruneVersionKeys(state);
        const deadlines = [state.accessExpiresAt, state.inactivityExpiresAt];
        for (const [number, version] of state.versionPolicies) {
            const deadline = Date.parse(version.decryptUntil);
            if (state.keys.has(number) && deadline > now()) deadlines.push(deadline);
        }
        const expiresAt = Math.min(...deadlines);
        state.timer = schedule(() => {
            if (active.get(id) !== state) return;
            if (now() >= Math.min(state.accessExpiresAt, state.inactivityExpiresAt)) lock(id);
            else scheduleExpiration(id, state);
        }, Math.max(1, Math.min(expiresAt - now(), 2_147_000_000)));
    }

    function pruneVersionKeys(state) {
        for (const [version, policy] of state.versionPolicies) {
            if (policy.status === 'revoked' || policy.status === 'retired' ||
                (policy.decryptUntil && Date.parse(policy.decryptUntil) <= now()))
                state.keys.delete(version);
        }
    }

    function requireVersion(state, version, action) {
        const policy = state.versionPolicies.get(version);
        if (!policy || policy.status === 'revoked' || policy.status === 'retired' ||
            (policy.decryptUntil && Date.parse(policy.decryptUntil) <= now()))
            throw fail(`Key version ${version} is expired, retired, revoked, or unavailable.`);
        if (action === 'encrypt' && (policy.status !== 'active' ||
            (policy.encryptUntil && Date.parse(policy.encryptUntil) <= now())))
            throw fail(`Key version ${version} is no longer allowed for encryption.`);
        const key = state.keys.get(version);
        if (!key) throw fail(`Key version ${version} is locked or unavailable.`);
        return key;
    }

    function activate(id, keys, currentVersion, credentialID, accessDuration, inactivityTimeout, versionPolicies, token, revision = 0) {
        if (pendingActivations.get(id) !== token) throw fail('Key activation was canceled by a lock, policy change, or newer operation.');
        lock(id);
        const state = {
            keys,
            revision,
            currentVersion,
            versionPolicies,
            credentialID,
            accessExpiresAt: now() + accessDuration,
            inactivityTimeout,
            inactivityExpiresAt: now() + inactivityTimeout,
            timer: null
        };
        active.set(id, state);
        scheduleExpiration(id, state);
    }

    function usable(id) {
        const state = active.get(id);
        if (!state) throw fail(`Key "${id}" is locked or its access period expired.`);
        if (now() >= Math.min(state.accessExpiresAt, state.inactivityExpiresAt)) {
            lock(id);
            throw fail(`Key "${id}" is locked or its access period expired.`);
        }
        pruneVersionKeys(state);
        state.inactivityExpiresAt = now() + state.inactivityTimeout;
        cancel(state.timer);
        scheduleExpiration(id, state);
        return state;
    }

    const legacyAAD = (id, credentialID) => `cocreate:kms:client-key:v1:${JSON.stringify([id, credentialID])}`;
    const versionAAD = (id, credentialID, version) => `cocreate:kms:client-key:v2:${JSON.stringify([id, version, credentialID])}`;
    const wrapInfo = (id, version) => `cocreate:kms:client-key-wrap:v2:${id}:${version}`;
    const legacyInfo = id => `cocreate:kms:client-key-wrap:v1:${id}`;
    const dataAAD = (id, version, callerAAD) => `cocreate:kms:client-data:v2:${JSON.stringify([id, version, callerAAD === undefined ? null : kms.encoding.base64urlEncode(callerAAD)])}`;

    function deriveWrappingKey(output, salt, id, version, legacy = false) {
        return kms.hkdf.deriveKey(output, {
            salt,
            info: legacy ? legacyInfo(id) : wrapInfo(id, version),
            algorithm: 'aes-256-gcm',
            extractable: false,
            usages: ['encrypt', 'decrypt']
        });
    }

    function normalizeRecord(record, id) {
        if (!record || record.id !== id || record.algorithm !== 'AES-256-GCM')
            throw fail(`No supported protected key record exists for "${id}".`);
        if (record.format === 1 && Array.isArray(record.wrappings)) {
            return {
                format: 2,
                id,
                algorithm: record.algorithm,
                currentVersion: 1,
                revision: 0,
                createdAt: record.createdAt,
                versions: [{ version: 1, format: 1, createdAt: record.createdAt, wrappings: record.wrappings }]
            };
        }
        if (record.format !== 2 || !Number.isSafeInteger(record.currentVersion) || !Array.isArray(record.versions) ||
            !Number.isSafeInteger(record.revision) || record.revision < 0)
            throw fail(`No supported protected key record exists for "${id}".`);
        const seen = new Set();
        for (const version of record.versions) {
            if (!Number.isSafeInteger(version.version) || version.version < 1 || seen.has(version.version) || !Array.isArray(version.wrappings))
                throw fail(`Key "${id}" has invalid version metadata.`);
            if (version.format !== 1 && version.format !== 2) throw fail(`Key "${id}" has an unsupported version format.`);
            if (version.status != null && !['active', 'historical', 'retired', 'revoked'].includes(version.status))
                throw fail(`Key "${id}" has an unsupported version status.`);
            dateValue(version.encryptUntil, 'encryptUntil');
            dateValue(version.decryptUntil, 'decryptUntil');
            seen.add(version.version);
        }
        if (!seen.has(record.currentVersion)) throw fail(`Key "${id}" has no current version.`);
        const current = record.versions.find(item => item.version === record.currentVersion);
        if (current.status != null && current.status !== 'active') throw fail(`Key "${id}" current version is not active.`);
        return record;
    }

    async function loadRecord(id) {
        if (!persistent) throw fail('Persistent client keys require storage.get() and storage.set().');
        return normalizeRecord(await storage.get(id), id);
    }

    async function saveRecord(id, previous, next, newKey) {
        if (typeof storage.compareAndSet !== 'function')
            throw fail('storage.compareAndSet(id, expectedRevision, nextRecord) is required for key rotation and credential changes.');
        const saved = await storage.compareAndSet(id, previous.revision, next);
        if (!saved) throw fail('Key record changed during the operation; reload it and retry.');
        pendingActivations.delete(id);
        const state = active.get(id);
        // Storage responses may arrive out of commit order. Never let an older
        // successful write undo a newer policy already applied in this manager.
        if (state && next.revision > state.revision) {
            if (state.credentialID && !next.versions.find(version => version.version === next.currentVersion)
                .wrappings.some(wrapper => wrapper.credentialID === state.credentialID)) {
                lock(id);
                return;
            }
            state.revision = next.revision;
            state.currentVersion = next.currentVersion;
            state.versionPolicies = new Map(next.versions.map(version => [version.version, version]));
            if (newKey) state.keys.set(next.currentVersion, newKey);
            cancel(state.timer);
            scheduleExpiration(id, state);
        }
    }

    function requireCAS(operation) {
        if (typeof storage?.compareAndSet !== 'function')
            throw fail(`storage.compareAndSet(id, expectedRevision, nextRecord) is required for ${operation}.`);
    }

    const availableVersion = version => !['revoked', 'retired'].includes(version.status) &&
        (!version.decryptUntil || Date.parse(version.decryptUntil) > now());

    function findWrapping(version, credentialID) {
        const wrapper = version.wrappings.find(item => item.credentialID === credentialID);
        if (!wrapper) throw fail(`Credential "${credentialID}" is not authorized for key version ${version.version}.`);
        return wrapper;
    }

    function createPRFInput() {
        return kms.crypto.randomBytes(32);
    }

    async function getPRFInput({ id: rawId, credentialID } = {}) {
        const id = identity(rawId);
        const record = await loadRecord(id);
        const version = record.versions.find(item => item.version === record.currentVersion);
        return kms.encoding.base64urlDecode(findWrapping(version, credentialID).prfInput);
    }

    async function unwrapVersion(record, version, credentialID, prfOutput, format = 'cryptoKey') {
        const wrapper = findWrapping(version, credentialID);
        const prf = secretBytes(prfOutput, 'WebAuthn PRF result');
        try {
            const salt = kms.encoding.base64urlDecode(wrapper.salt);
            const legacy = version.format === 1;
            const wrappingKey = await deriveWrappingKey(prf, salt, record.id, version.version, legacy);
            return await kms.wrapping.unwrap(wrapper.envelope, wrappingKey, {
                aad: legacy ? legacyAAD(record.id, credentialID) : versionAAD(record.id, credentialID, version.version),
                format,
                extractable: false,
                usages: ['encrypt', 'decrypt']
            });
        } finally {
            prf.fill(0);
        }
    }

    async function wrapVersion(rawKey, id, version, credentialID, prfInputValue, prfOutputValue, format = 2) {
        const prfInput = secretBytes(prfInputValue, 'PRF input');
        const prf = secretBytes(prfOutputValue, 'WebAuthn PRF result');
        const salt = kms.crypto.randomBytes(32);
        try {
            const legacy = format === 1;
            const wrappingKey = await deriveWrappingKey(prf, salt, id, version, legacy);
            const envelope = await kms.wrapping.wrap(rawKey, wrappingKey, {
                aad: legacy ? legacyAAD(id, credentialID) : versionAAD(id, credentialID, version)
            });
            return {
                credentialID,
                prfInput: kms.encoding.base64urlEncode(prfInput),
                salt: kms.encoding.base64urlEncode(salt),
                envelope
            };
        } finally {
            prfInput.fill(0);
            prf.fill(0);
            salt.fill(0);
        }
    }

    async function createProtected({ id: rawId, credentialID, prfInput, prfOutput, accessDuration, inactivityTimeout } = {}) {
        const keyId = identity(rawId);
        if (!persistent) throw fail('A storage adapter is required to create a persistent protected key.');
        if (typeof storage.create !== 'function' && typeof storage.compareAndSet !== 'function')
            throw fail('Atomic storage.create() or storage.compareAndSet() is required to create a protected key.');
        if (typeof credentialID !== 'string' || !credentialID) throw fail('credentialID is required.');
        const access = duration(accessDuration, defaultAccessDuration, 'accessDuration');
        const idle = duration(inactivityTimeout, defaultInactivityTimeout, 'inactivityTimeout');
        const input = secretBytes(prfInput, 'PRF input');
        const output = secretBytes(prfOutput, 'WebAuthn PRF result');
        return withActivation(keyId, async token => {
            const rawKey = await kms.crypto.generateKey({ algorithm: 'aes-256-gcm' });
            try {
                if (await storage.get(keyId)) throw fail(`A protected key record already exists for "${keyId}".`);
                const wrapper = await wrapVersion(rawKey, keyId, 1, credentialID, input, output);
                const key = await kms.crypto.importKey(rawKey, {
                    algorithm: 'aes-256-gcm', format: 'raw', extractable: false, usage: ['encrypt', 'decrypt']
                });
                const createdAt = new Date(now()).toISOString();
                const record = {
                    format: 2,
                    id: keyId,
                    algorithm: 'AES-256-GCM',
                    currentVersion: 1,
                    revision: 0,
                    createdAt,
                    versions: [{ version: 1, format: 2, createdAt, status: 'active', wrappings: [wrapper] }]
                };
                if (typeof storage.create === 'function') {
                    if (!await storage.create(keyId, record)) throw fail(`A protected key record already exists for "${keyId}".`);
                } else {
                    if (!await storage.compareAndSet(keyId, null, record)) throw fail(`A protected key record already exists for "${keyId}".`);
                }
                activate(keyId, new Map([[1, key]]), 1, credentialID, access, idle, new Map(record.versions.map(version => [version.version, version])), token, record.revision);
                return publicMetadata(record);
            } finally {
                rawKey.fill(0);
                input.fill(0);
                output.fill(0);
            }
        });
    }

    async function unlock({ id: rawId, credentialID, prfOutput, accessDuration, inactivityTimeout } = {}) {
        const id = identity(rawId);
        if (typeof credentialID !== 'string' || !credentialID) throw fail('credentialID is required.');
        return withActivation(id, async token => {
            const record = await loadRecord(id);
            const keys = new Map();
            for (const version of record.versions) {
                if (version.status === 'revoked' || version.status === 'retired' ||
                    (version.decryptUntil && Date.parse(version.decryptUntil) <= now())) continue;
                const raw = await unwrapVersion(record, version, credentialID, prfOutput, 'bytes');
                try {
                    const key = await kms.crypto.importKey(raw, {
                        algorithm: 'aes-256-gcm', format: 'raw', extractable: false, usage: ['encrypt', 'decrypt']
                    });
                    keys.set(version.version, key);
                } finally {
                    raw.fill(0);
                }
            }
            if (!keys.has(record.currentVersion)) throw fail('The current key version has expired for decryption or is unavailable.');
            const access = duration(accessDuration, defaultAccessDuration, 'accessDuration');
            const idle = duration(inactivityTimeout, defaultInactivityTimeout, 'inactivityTimeout');
            activate(id, keys, record.currentVersion, credentialID, access, idle, new Map(record.versions.map(version => [version.version, version])), token, record.revision);
            return Object.freeze({ ...publicMetadata(record), expiresAt: new Date(now() + access).toISOString() });
        });
    }

    async function rotate({ id: rawId, credentials: credentialOutputs, accessDuration, inactivityTimeout } = {}) {
        const id = identity(rawId);
        requireCAS('key rotation');
        const record = await loadRecord(id);
        if (!Array.isArray(credentialOutputs) || !credentialOutputs.length)
            throw fail('PRF outputs for all currently authorized credentials are required to rotate a key.');
        const current = record.versions.find(item => item.version === record.currentVersion);
        const authorized = [...new Set(current.wrappings.map(item => item.credentialID))].sort();
        const supplied = credentialOutputs.map(item => item?.credentialID).sort();
        if (new Set(supplied).size !== supplied.length || JSON.stringify(supplied) !== JSON.stringify(authorized))
            throw fail('Rotation requires exactly one PRF output for every authorized credential.');
        if (!availableVersion(current)) throw fail('The current key version is no longer available for rotation.');
        const byCredential = new Map(credentialOutputs.map(item => [item.credentialID, item]));
        // Prove each PRF result opens its existing wrapper before committing a
        // new version. Otherwise a typo/stale result could permanently lock out
        // that credential after the current in-memory key expires.
        for (const credentialID of authorized) {
            const raw = await unwrapVersion(record, current, credentialID, byCredential.get(credentialID).prfOutput, 'bytes');
            raw.fill(0);
        }
        const nextVersion = record.currentVersion + 1;
        const rawKey = await kms.crypto.generateKey({ algorithm: 'aes-256-gcm' });
        try {
            const wrappings = [];
            for (const credentialID of authorized) {
                const existing = findWrapping(current, credentialID);
                const suppliedOutput = byCredential.get(credentialID);
                wrappings.push(await wrapVersion(rawKey, id, nextVersion, credentialID, kms.encoding.base64urlDecode(existing.prfInput), suppliedOutput.prfOutput));
            }
            const createdAt = new Date(now()).toISOString();
            const next = {
                ...record,
                format: 2,
                currentVersion: nextVersion,
                revision: record.revision + 1,
                versions: [...record.versions.map(item => ({
                    ...item,
                    status: ['revoked', 'retired'].includes(item.status) ? item.status : 'historical'
                })), {
                    version: nextVersion, format: 2, createdAt, status: 'active', wrappings
                }]
            };
            const key = await kms.crypto.importKey(rawKey, {
                algorithm: 'aes-256-gcm', format: 'raw', extractable: false, usage: ['encrypt', 'decrypt']
            });
            await saveRecord(id, record, next, key);
            return publicMetadata(next);
        } finally {
            rawKey.fill(0);
        }
    }

    async function authorizeCredential({ id: rawId, sourceCredentialID, sourcePRFOutput, credentialID, prfInput, prfOutput } = {}) {
        const id = identity(rawId);
        requireCAS('credential authorization');
        if (typeof credentialID !== 'string' || !credentialID) throw fail('credentialID is required.');
        const record = await loadRecord(id);
        if (record.versions.some(version => availableVersion(version) && version.wrappings.some(item => item.credentialID === credentialID)))
            throw fail('Credential is already authorized for this key.');
        if (!availableVersion(record.versions.find(version => version.version === record.currentVersion)))
            throw fail('The current key version is no longer available for credential authorization.');
        const newInput = secretBytes(prfInput, 'PRF input');
        const newOutput = secretBytes(prfOutput, 'WebAuthn PRF result');
        const updates = [];
        try {
            for (const version of record.versions) {
                if (!availableVersion(version)) {
                    updates.push(version);
                    continue;
                }
                const raw = await unwrapVersion(record, version, sourceCredentialID, sourcePRFOutput, 'bytes');
                try {
                    const wrapper = await wrapVersion(raw, id, version.version, credentialID, newInput, newOutput, version.format ?? 2);
                    updates.push({ ...version, wrappings: [...version.wrappings, wrapper] });
                } finally {
                    raw.fill(0);
                }
            }
            const next = { ...record, format: 2, revision: record.revision + 1, versions: updates };
            await saveRecord(id, record, next);
            return publicMetadata(next);
        } finally {
            newInput.fill(0);
            newOutput.fill(0);
        }
    }

    async function revokeCredential({ id: rawId, credentialID } = {}) {
        const id = identity(rawId);
        requireCAS('credential revocation');
        const record = await loadRecord(id);
        const versions = record.versions.map(version => ({
            ...version,
            wrappings: version.wrappings.filter(item => item.credentialID !== credentialID)
        }));
        if (versions.every((version, index) => version.wrappings.length === record.versions[index].wrappings.length)) return false;
        if (versions.some(version => availableVersion(version) && version.wrappings.length === 0))
            throw fail('Cannot revoke the last authorized credential for a key version.');
        const next = { ...record, format: 2, revision: record.revision + 1, versions };
        await saveRecord(id, record, next);
        return true;
    }

    async function revokeVersion({ id: rawId, version: rawVersion } = {}) {
        const id = identity(rawId);
        requireCAS('version revocation');
        const versionNumber = Number(rawVersion);
        const record = await loadRecord(id);
        if (!Number.isSafeInteger(versionNumber) || versionNumber < 1) throw fail('A positive key version is required.');
        if (versionNumber === record.currentVersion) throw fail('The current key version cannot be revoked; rotate first.');
        const target = record.versions.find(item => item.version === versionNumber);
        if (!target || target.status === 'revoked') return false;
        const versions = record.versions.map(item => item.version === versionNumber ? { ...item, status: 'revoked' } : item);
        await saveRecord(id, record, { ...record, revision: record.revision + 1, versions });
        return true;
    }

    async function setVersionExpiration(input = {}) {
        const { id: rawId, version: rawVersion, encryptUntil, decryptUntil } = input;
        const id = identity(rawId);
        requireCAS('version expiration changes');
        if (!Object.hasOwn(input, 'encryptUntil') && !Object.hasOwn(input, 'decryptUntil'))
            throw fail('Provide encryptUntil, decryptUntil, or both.');
        const versionNumber = Number(rawVersion);
        if (!Number.isSafeInteger(versionNumber) || versionNumber < 1) throw fail('A positive key version is required.');
        const record = await loadRecord(id);
        const target = record.versions.find(item => item.version === versionNumber);
        if (!target) throw fail(`Key version ${versionNumber} does not exist.`);
        if (target.status === 'revoked' || target.status === 'retired') throw fail('A revoked or retired version cannot be reactivated.');
        if (versionNumber !== record.currentVersion && Object.hasOwn(input, 'encryptUntil'))
            throw fail('Only the current version can have an encryption deadline.');
        const nextEncryptUntil = Object.hasOwn(input, 'encryptUntil') ? dateValue(encryptUntil, 'encryptUntil') : target.encryptUntil ?? null;
        const nextDecryptUntil = Object.hasOwn(input, 'decryptUntil') ? dateValue(decryptUntil, 'decryptUntil') : target.decryptUntil ?? null;
        if (nextEncryptUntil && nextDecryptUntil && Date.parse(nextDecryptUntil) < Date.parse(nextEncryptUntil))
            throw fail('decryptUntil cannot be earlier than encryptUntil.');
        const versions = record.versions.map(item => item.version === versionNumber
            ? { ...item, encryptUntil: nextEncryptUntil, decryptUntil: nextDecryptUntil }
            : item);
        const next = { ...record, revision: record.revision + 1, versions };
        await saveRecord(id, record, next);
        return publicMetadata(next);
    }

    async function retireVersion({ id: rawId, version: rawVersion } = {}) {
        const id = identity(rawId);
        requireCAS('version retirement');
        const versionNumber = Number(rawVersion);
        if (!Number.isSafeInteger(versionNumber) || versionNumber < 1) throw fail('A positive key version is required.');
        const record = await loadRecord(id);
        if (versionNumber === record.currentVersion) throw fail('The current key version cannot be retired; rotate first.');
        const target = record.versions.find(item => item.version === versionNumber);
        if (!target || target.status === 'retired' || target.status === 'revoked') return false;
        if (!target.decryptUntil || Date.parse(target.decryptUntil) > now())
            throw fail('Set a decryptUntil grace deadline and wait until it passes before retiring a version. Use revokeVersion() for immediate revocation.');
        const versions = record.versions.map(item => item.version === versionNumber ? { ...item, status: 'retired' } : item);
        const next = { ...record, revision: record.revision + 1, versions };
        await saveRecord(id, record, next);
        return publicMetadata(next);
    }

    async function deleteProtected({ id: rawId } = {}) {
        const id = identity(rawId);
        lock(id);
        if (typeof storage?.delete !== 'function') throw fail('storage.delete() is required to delete a protected key record.');
        return storage.delete(id);
    }

    function createMemory({ id: rawId, accessDuration, inactivityTimeout } = {}) {
        const id = identity(rawId);
        const access = duration(accessDuration, defaultAccessDuration, 'accessDuration');
        const idle = duration(inactivityTimeout, defaultInactivityTimeout, 'inactivityTimeout');
        return withActivation(id, async token => {
            const raw = await kms.crypto.generateKey({ algorithm: 'aes-256-gcm' });
            try {
                const key = await kms.crypto.importKey(raw, {
                    algorithm: 'aes-256-gcm', format: 'raw', extractable: false, usage: ['encrypt', 'decrypt']
                });
                activate(id, new Map([[1, key]]), 1, null, access, idle, new Map([[1, { version: 1, status: 'active' }]]), token);
                return Object.freeze({ id, algorithm: 'AES-256-GCM', currentVersion: 1, expiresAt: new Date(now() + access).toISOString() });
            } finally { raw.fill(0); }
        });
    }

    async function encrypt({ id: rawId, data, aad: associatedData } = {}) {
        const id = identity(rawId);
        const state = usable(id);
        const version = state.currentVersion;
        const key = requireVersion(state, version, 'encrypt');
        const encrypted = await kms.envelope.encrypt(data, key, { aad: dataAAD(id, version, associatedData) });
        return { format: 2, keyId: id, keyVersion: version, encrypted };
    }

    async function decrypt({ id: rawId, envelope, aad: associatedData } = {}) {
        const id = identity(rawId);
        const state = usable(id);
        if (envelope?.format === 1) {
            const legacyKey = requireVersion(state, 1, 'decrypt');
            return kms.envelope.decrypt(envelope, legacyKey, { aad: associatedData });
        }
        if (envelope?.format !== 2 || envelope.keyId !== id || !Number.isSafeInteger(envelope.keyVersion))
            throw fail('Encrypted value does not identify a supported key version for this key id.');
        const version = envelope.keyVersion;
        const key = requireVersion(state, version, 'decrypt');
        return kms.envelope.decrypt(envelope.encrypted, key, { aad: dataAAD(id, version, associatedData) });
    }

    function status({ id: rawId } = {}) {
        const id = identity(rawId);
        const state = active.get(id);
        if (!state) return Object.freeze({ id, locked: true });
        if (now() >= Math.min(state.accessExpiresAt, state.inactivityExpiresAt)) {
            lock(id);
            return Object.freeze({ id, locked: true });
        }
        pruneVersionKeys(state);
        return Object.freeze({
            id,
            locked: false,
            credentialID: state.credentialID,
            currentVersion: state.currentVersion,
            availableVersions: [...state.keys.keys()],
            versions: [...state.versionPolicies.values()].map(item => ({
                version: item.version,
                status: item.status ?? 'active',
                encryptUntil: item.encryptUntil ?? null,
                decryptUntil: item.decryptUntil ?? null
            })),
            expiresAt: new Date(Math.min(state.accessExpiresAt, state.inactivityExpiresAt)).toISOString()
        });
    }

    function close() {
        pendingActivations.clear();
        for (const id of active.keys()) lock(id);
    }

    return Object.freeze({
        createPRFInput, getPRFInput, createProtected, createMemory, unlock, rotate,
        authorizeCredential, revokeCredential, revokeVersion, setVersionExpiration, retireVersion, deleteProtected,
        encrypt, decrypt, lock, status, close
    });
}

export default createClientKeyManager;
