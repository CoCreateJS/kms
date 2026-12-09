import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { createClientKeyManager } from '../src/client/key-manager.js';
import { createKMS } from '../src/core/index.js';

const prfA = new Uint8Array(32).fill(17);
const prfB = new Uint8Array(32).fill(29);
const prfInputA = new Uint8Array(32).fill(4);
const prfInputB = new Uint8Array(32).fill(5);
function memoryStore() {
    const records = new Map();
    return {
        records,
        get: async id => records.get(id),
        set: async (id, value) => records.set(id, structuredClone(value)),
        create: async (id, value) => {
            if (records.has(id)) return false;
            records.set(id, structuredClone(value));
            return true;
        },
        compareAndSet: async (id, expectedRevision, value) => {
            const current = records.get(id);
            if (!current || (current.revision ?? 0) !== expectedRevision) return false;
            records.set(id, structuredClone(value));
            return true;
        },
        delete: async id => records.delete(id)
    };
}

test('client KMS protects persistent key material with PRF and requires unlock after lock', async () => {
    const storage = memoryStore();
    const manager = createClientKeyManager({ storage, webcrypto });
    const info = await manager.createProtected({ id: 'document-key', credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA });
    assert.deepEqual(info.credentialIDs, ['cred-a']);
    const record = storage.records.get('document-key');
    assert.equal(record.format, 2);
    assert.equal(record.versions[0].wrappings.length, 1);
    assert.deepEqual(await manager.getPRFInput({ id: 'document-key', credentialID: 'cred-a' }), prfInputA);
    assert.equal(JSON.stringify(record).includes('17,17,17'), false);

    const encrypted = await manager.encrypt({ id: 'document-key', data: 'secret', aad: 'doc:1' });
    assert.equal(new TextDecoder().decode(await manager.decrypt({ id: 'document-key', envelope: encrypted, aad: 'doc:1' })), 'secret');
    manager.lock('document-key');
    await assert.rejects(() => manager.decrypt({ id: 'document-key', envelope: encrypted }), /locked or its access period expired/);

    await manager.unlock({ id: 'document-key', credentialID: 'cred-a', prfOutput: prfA });
    assert.equal(new TextDecoder().decode(await manager.decrypt({ id: 'document-key', envelope: encrypted, aad: 'doc:1' })), 'secret');
    manager.lock('document-key');
    await assert.rejects(() => manager.unlock({ id: 'document-key', credentialID: 'cred-a', prfOutput: prfB }));
});

test('client KMS supports credential recovery wrappers and refuses removal of the final credential', async () => {
    const storage = memoryStore();
    const manager = createClientKeyManager({ storage, webcrypto });
    await manager.createProtected({ id: 'recovery-key', credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA });
    const oldCiphertext = await manager.encrypt({ id: 'recovery-key', data: 'before', aad: 'v1' });
    await manager.rotate({ id: 'recovery-key', credentials: [{ credentialID: 'cred-a', prfOutput: prfA }] });
    const newCiphertext = await manager.encrypt({ id: 'recovery-key', data: 'after', aad: 'v2' });
    await manager.authorizeCredential({
        id: 'recovery-key', sourceCredentialID: 'cred-a', sourcePRFOutput: prfA,
        credentialID: 'cred-b', prfInput: prfInputB, prfOutput: prfB
    });
    manager.lock('recovery-key');
    await manager.unlock({ id: 'recovery-key', credentialID: 'cred-b', prfOutput: prfB });
    assert.equal(manager.status({ id: 'recovery-key' }).credentialID, 'cred-b');
    assert.equal(new TextDecoder().decode(await manager.decrypt({ id: 'recovery-key', envelope: oldCiphertext, aad: 'v1' })), 'before');
    assert.equal(new TextDecoder().decode(await manager.decrypt({ id: 'recovery-key', envelope: newCiphertext, aad: 'v2' })), 'after');
    assert.equal(await manager.revokeCredential({ id: 'recovery-key', credentialID: 'cred-b' }), true);
    assert.equal(manager.status({ id: 'recovery-key' }).locked, true);
    await assert.rejects(() => manager.revokeCredential({ id: 'recovery-key', credentialID: 'cred-a' }), /last authorized credential/);
});

test('client KMS enforces both inactivity and maximum access time in operations', async () => {
    const storage = memoryStore();
    let time = 1_000;
    const manager = createClientKeyManager({
        storage, webcrypto, now: () => time,
        schedule: () => 1, cancel: () => {},
        defaultAccessDuration: 100, defaultInactivityTimeout: 50
    });
    await manager.createProtected({ id: 'timed-key', credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA });
    const encrypted = await manager.encrypt({ id: 'timed-key', data: 'alive' });
    time += 49;
    await manager.decrypt({ id: 'timed-key', envelope: encrypted });
    time += 51;
    await assert.rejects(() => manager.decrypt({ id: 'timed-key', envelope: encrypted }), /locked or its access period expired/);
});

test('client KMS timer drops its active key reference when the access window expires', async () => {
    let time = 2_000;
    let expiry;
    const manager = createClientKeyManager({
        webcrypto,
        now: () => time,
        schedule: callback => { expiry = callback; return 1; },
        cancel: () => {},
        defaultAccessDuration: 1_000,
        defaultInactivityTimeout: 500
    });
    await manager.createMemory({ id: 'memory-key' });
    assert.equal(manager.status({ id: 'memory-key' }).locked, false);
    time += 500;
    expiry();
    assert.equal(manager.status({ id: 'memory-key' }).locked, true);
});

test('client KMS rotates to a new version while preserving exact-version decryption', async () => {
    const storage = memoryStore();
    const manager = createClientKeyManager({ storage, webcrypto });
    try {
        await manager.createProtected({ id: 'rotating-key', credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA });
        const oldCiphertext = await manager.encrypt({ id: 'rotating-key', data: 'before rotation', aad: 'doc:old' });
        const rotated = await manager.rotate({
            id: 'rotating-key', credentials: [{ credentialID: 'cred-a', prfOutput: prfA }]
        });
        assert.equal(rotated.currentVersion, 2);
        assert.deepEqual(rotated.versions.map(item => item.status), ['historical', 'active']);
        const newCiphertext = await manager.encrypt({ id: 'rotating-key', data: 'after rotation', aad: 'doc:new' });
        assert.equal(newCiphertext.keyVersion, 2);
        assert.equal(new TextDecoder().decode(await manager.decrypt({ id: 'rotating-key', envelope: oldCiphertext, aad: 'doc:old' })), 'before rotation');
        assert.equal(new TextDecoder().decode(await manager.decrypt({ id: 'rotating-key', envelope: newCiphertext, aad: 'doc:new' })), 'after rotation');

        manager.lock('rotating-key');
        await manager.unlock({ id: 'rotating-key', credentialID: 'cred-a', prfOutput: prfA });
        assert.deepEqual(manager.status({ id: 'rotating-key' }).availableVersions, [1, 2]);
        assert.equal(new TextDecoder().decode(await manager.decrypt({ id: 'rotating-key', envelope: oldCiphertext, aad: 'doc:old' })), 'before rotation');
    } finally {
        manager.close();
    }
});

test('client KMS refuses to overwrite a concurrent rotation and fails closed when a version is revoked', async () => {
    const storage = memoryStore();
    const manager = createClientKeyManager({ storage, webcrypto });
    try {
        await manager.createProtected({ id: 'race-key', credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA });
        const oldCiphertext = await manager.encrypt({ id: 'race-key', data: 'retain' });
        storage.compareAndSet = async () => false;
        await assert.rejects(() => manager.rotate({ id: 'race-key', credentials: [{ credentialID: 'cred-a', prfOutput: prfA }] }), /changed during the operation/);
        assert.equal(storage.records.get('race-key').currentVersion, 1);

        storage.compareAndSet = async (id, expectedRevision, value) => {
            const current = storage.records.get(id);
            if (!current || (current.revision ?? 0) !== expectedRevision) return false;
            storage.records.set(id, structuredClone(value));
            return true;
        };
        await manager.rotate({ id: 'race-key', credentials: [{ credentialID: 'cred-a', prfOutput: prfA }] });
        await manager.revokeVersion({ id: 'race-key', version: 1 });
        await assert.rejects(() => manager.decrypt({ id: 'race-key', envelope: oldCiphertext }), /expired, retired, revoked, or unavailable/);
    } finally {
        manager.close();
    }
});

test('client KMS reads existing single-version records and ciphertext through rotation', async () => {
    const storage = memoryStore();
    const core = createKMS(webcrypto);
    const id = 'legacy-key';
    const rawKey = new Uint8Array(32).fill(37);
    const salt = new Uint8Array(32).fill(38);
    const wrappingKey = await core.hkdf.deriveKey(prfA, {
        salt,
        info: `cocreate:kms:client-key-wrap:v1:${id}`,
        algorithm: 'aes-256-gcm',
        extractable: false,
        usages: ['encrypt', 'decrypt']
    });
    const legacyEnvelope = await core.envelope.encrypt('legacy value', rawKey, { aad: 'legacy-context' });
    const legacyWrapping = await core.wrapping.wrap(rawKey, wrappingKey, {
        aad: `cocreate:kms:client-key:v1:${JSON.stringify([id, 'cred-a'])}`
    });
    storage.records.set(id, {
        format: 1, id, algorithm: 'AES-256-GCM', createdAt: '2026-01-01T00:00:00.000Z',
        wrappings: [{
            credentialID: 'cred-a',
            prfInput: core.encoding.base64urlEncode(prfInputA),
            salt: core.encoding.base64urlEncode(salt),
            envelope: legacyWrapping
        }]
    });

    const manager = createClientKeyManager({ storage, webcrypto });
    try {
        await manager.unlock({ id, credentialID: 'cred-a', prfOutput: prfA });
        assert.equal(new TextDecoder().decode(await manager.decrypt({ id, envelope: legacyEnvelope, aad: 'legacy-context' })), 'legacy value');
        const rotated = await manager.rotate({ id, credentials: [{ credentialID: 'cred-a', prfOutput: prfA }] });
        assert.equal(rotated.currentVersion, 2);
        manager.lock(id);
        await manager.unlock({ id, credentialID: 'cred-a', prfOutput: prfA });
        assert.equal(new TextDecoder().decode(await manager.decrypt({ id, envelope: legacyEnvelope, aad: 'legacy-context' })), 'legacy value');
    } finally {
        manager.close();
        rawKey.fill(0);
    }
});

test('version deadlines stop encryption first, preserve grace-period decryption, then prune access', async () => {
    const storage = memoryStore();
    let time = Date.parse('2026-01-01T00:00:00.000Z');
    const manager = createClientKeyManager({ storage, webcrypto, now: () => time, schedule: () => 1, cancel: () => {} });
    try {
        await manager.createProtected({ id: 'deadline-key', credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA });
        const encrypted = await manager.encrypt({ id: 'deadline-key', data: 'grace' });
        await manager.setVersionExpiration({
            id: 'deadline-key', version: 1,
            encryptUntil: '2026-01-01T00:00:01.000Z', decryptUntil: '2026-01-01T00:00:02.000Z'
        });
        time += 1_000;
        await assert.rejects(() => manager.encrypt({ id: 'deadline-key', data: 'too late' }), /no longer allowed for encryption/);
        assert.equal(new TextDecoder().decode(await manager.decrypt({ id: 'deadline-key', envelope: encrypted })), 'grace');
        time += 1_000;
        await assert.rejects(() => manager.decrypt({ id: 'deadline-key', envelope: encrypted }), /expired, retired, revoked, or unavailable/);
        assert.deepEqual(manager.status({ id: 'deadline-key' }).availableVersions, []);
    } finally {
        manager.close();
    }
});

test('historical versions retire only after their decrypt grace deadline', async () => {
    const storage = memoryStore();
    let time = Date.parse('2026-02-01T00:00:00.000Z');
    const manager = createClientKeyManager({ storage, webcrypto, now: () => time, schedule: () => 1, cancel: () => {} });
    try {
        await manager.createProtected({ id: 'retirement-key', credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA });
        const old = await manager.encrypt({ id: 'retirement-key', data: 'old version' });
        await manager.rotate({ id: 'retirement-key', credentials: [{ credentialID: 'cred-a', prfOutput: prfA }] });
        await manager.setVersionExpiration({ id: 'retirement-key', version: 1, decryptUntil: '2026-02-01T00:00:01.000Z' });
        await assert.rejects(() => manager.retireVersion({ id: 'retirement-key', version: 1 }), /wait until it passes/);
        time += 1_001;
        const retired = await manager.retireVersion({ id: 'retirement-key', version: 1 });
        assert.equal(retired.versions[0].status, 'retired');
        await assert.rejects(() => manager.decrypt({ id: 'retirement-key', envelope: old }), /expired, retired, revoked, or unavailable/);
        assert.equal(storage.records.get('retirement-key').revision, 3);
    } finally {
        manager.close();
    }
});

test('rotation validates every existing PRF wrapper before changing a key lineage', async () => {
    const storage = memoryStore(), manager = createClientKeyManager({ storage, webcrypto });
    try {
        await manager.createProtected({ id: 'rotate-proof', credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA });
        await manager.authorizeCredential({ id: 'rotate-proof', sourceCredentialID: 'cred-a', sourcePRFOutput: prfA,
            credentialID: 'cred-b', prfInput: prfInputB, prfOutput: prfB });
        const before = structuredClone(storage.records.get('rotate-proof'));
        await assert.rejects(() => manager.rotate({ id: 'rotate-proof', credentials: [
            { credentialID: 'cred-a', prfOutput: prfA }, { credentialID: 'cred-b', prfOutput: prfA }
        ] }));
        assert.deepEqual(storage.records.get('rotate-proof'), before);
        assert.equal(manager.status({ id: 'rotate-proof' }).currentVersion, 1);
        await manager.rotate({ id: 'rotate-proof', credentials: [
            { credentialID: 'cred-a', prfOutput: prfA }, { credentialID: 'cred-b', prfOutput: prfB }
        ] });
        const encrypted = await manager.encrypt({ id: 'rotate-proof', data: 'rotated' });
        manager.lock('rotate-proof');
        await manager.unlock({ id: 'rotate-proof', credentialID: 'cred-b', prfOutput: prfB });
        assert.equal(new TextDecoder().decode(await manager.decrypt({ id: 'rotate-proof', envelope: encrypted })), 'rotated');
    } finally { manager.close(); }
});

test('rotation preserves retired versions and recovery wraps only usable versions', async () => {
    let time = 100_000;
    const storage = memoryStore(), manager = createClientKeyManager({ storage, webcrypto, now: () => time,
        schedule: () => 1, cancel: () => {} });
    const id = 'retired-recovery';
    try {
        await manager.createProtected({ id, credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA });
        await manager.rotate({ id, credentials: [{ credentialID: 'cred-a', prfOutput: prfA }] });
        await manager.setVersionExpiration({ id, version: 1, decryptUntil: new Date(time + 10).toISOString() });
        time += 10;
        await manager.retireVersion({ id, version: 1 });
        await manager.rotate({ id, credentials: [{ credentialID: 'cred-a', prfOutput: prfA }] });
        assert.equal(storage.records.get(id).versions[0].status, 'retired');
        await assert.rejects(() => manager.setVersionExpiration({ id, version: 1, decryptUntil: null }), /cannot be reactivated/);
        await manager.setVersionExpiration({ id, version: 2, decryptUntil: new Date(time).toISOString() });
        await manager.authorizeCredential({ id, sourceCredentialID: 'cred-a', sourcePRFOutput: prfA,
            credentialID: 'cred-b', prfInput: prfInputB, prfOutput: prfB });
        assert.deepEqual(storage.records.get(id).versions.map(version => version.wrappings.map(wrapper => wrapper.credentialID)),
            [['cred-a'], ['cred-a'], ['cred-a', 'cred-b']]);
        await manager.revokeCredential({ id, credentialID: 'cred-a' });
        manager.lock(id);
        await manager.unlock({ id, credentialID: 'cred-b', prfOutput: prfB });
        assert.deepEqual(manager.status({ id }).availableVersions, [3]);
        await manager.setVersionExpiration({ id, version: 3, decryptUntil: new Date(time).toISOString() });
        const before = structuredClone(storage.records.get(id));
        await assert.rejects(() => manager.rotate({ id, credentials: [{ credentialID: 'cred-b', prfOutput: prfB }] }), /no longer available/);
        await assert.rejects(() => manager.authorizeCredential({ id, sourceCredentialID: 'cred-b', sourcePRFOutput: prfB,
            credentialID: 'cred-c', prfInput: prfInputA, prfOutput: prfA }), /no longer available/);
        assert.deepEqual(storage.records.get(id), before);
    } finally { manager.close(); }
});

test('protected creation requires atomic storage and concurrent creators cannot overwrite keys', async () => {
    let writes = 0;
    const unsafe = createClientKeyManager({ webcrypto, storage: { get: async () => null, set: async () => { writes++; } } });
    const input = { id: 'atomic-key', credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA };
    await assert.rejects(() => unsafe.createProtected(input), /Atomic storage/);
    assert.equal(writes, 0);
    unsafe.close();
    const storage = memoryStore();
    const a = createClientKeyManager({ storage, webcrypto }), b = createClientKeyManager({ storage, webcrypto });
    try {
        const results = await Promise.allSettled([a.createProtected(input), b.createProtected(input)]);
        assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
        assert.equal(results.filter(result => result.status === 'rejected').length, 1);
        const winner = results[0].status === 'fulfilled' ? a : b;
        const encrypted = await winner.encrypt({ id: input.id, data: 'winner' });
        winner.lock(input.id);
        await winner.unlock({ id: input.id, credentialID: input.credentialID, prfOutput: prfA });
        assert.equal(new TextDecoder().decode(await winner.decrypt({ id: input.id, envelope: encrypted })), 'winner');
    } finally { a.close(); b.close(); }
});

const deferred = () => {
    let resolve;
    const promise = new Promise(done => { resolve = done; });
    return { promise, resolve };
};

test('lock and close cancel pending activation without status observations canceling unlock', async () => {
    const storage = memoryStore(), manager = createClientKeyManager({ storage, webcrypto });
    const id = 'pending-key';
    try {
        await manager.createProtected({ id, credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA });
        manager.lock(id);
        const get = storage.get;
        for (const action of ['lock', 'close']) {
            const started = deferred(), release = deferred();
            storage.get = async key => { const snapshot = structuredClone(await get(key)); started.resolve(); await release.promise; return snapshot; };
            const unlocking = manager.unlock({ id, credentialID: 'cred-a', prfOutput: prfA });
            const rejected = assert.rejects(unlocking, /activation was canceled/);
            await started.promise;
            assert.equal(manager.status({ id }).locked, true);
            if (action === 'lock') manager.lock(id); else manager.close();
            release.resolve();
            await rejected;
            assert.equal(manager.status({ id }).locked, true);
        }
        storage.get = get;
        const unlocking = manager.unlock({ id, credentialID: 'cred-a', prfOutput: prfA });
        assert.equal(manager.status({ id }).locked, true);
        await unlocking;
        assert.equal(manager.status({ id }).locked, false);
        const memory = manager.createMemory({ id: 'pending-memory' });
        const canceledMemory = assert.rejects(memory, /activation was canceled/);
        manager.close();
        await canceledMemory;
        assert.equal(manager.status({ id: 'pending-memory' }).locked, true);
    } finally { manager.close(); }
});

test('newer unlocks and policy changes invalidate an older in-flight unlock', async () => {
    const storage = memoryStore(), manager = createClientKeyManager({ storage, webcrypto });
    const id = 'superseded-unlock';
    try {
        await manager.createProtected({ id, credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA });
        await manager.authorizeCredential({ id, sourceCredentialID: 'cred-a', sourcePRFOutput: prfA,
            credentialID: 'cred-b', prfInput: prfInputB, prfOutput: prfB });
        manager.lock(id);
        const get = storage.get;
        for (const action of ['newer unlock', 'policy change']) {
            const started = deferred(), release = deferred(); let first = true;
            storage.get = async key => {
                const snapshot = structuredClone(await get(key));
                if (first) { first = false; started.resolve(); await release.promise; }
                return snapshot;
            };
            const stale = manager.unlock({ id, credentialID: 'cred-a', prfOutput: prfA });
            const canceled = assert.rejects(stale, /activation was canceled/);
            await started.promise;
            if (action === 'newer unlock') await manager.unlock({ id, credentialID: 'cred-b', prfOutput: prfB });
            else await manager.setVersionExpiration({ id, version: 1, encryptUntil: '2000-01-01T00:00:00Z' });
            release.resolve(); await canceled;
            if (action === 'newer unlock') assert.equal(manager.status({ id }).credentialID, 'cred-b');
            else await assert.rejects(() => manager.encrypt({ id, data: 'blocked' }), /no longer allowed/);
        }
    } finally { manager.close(); }
});

test('delayed successful storage responses cannot undo a newer in-memory revocation', async () => {
    const storage = memoryStore(), manager = createClientKeyManager({ storage, webcrypto });
    const id = 'ordered-policy';
    try {
        await manager.createProtected({ id, credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA });
        const encrypted = await manager.encrypt({ id, data: 'old version' });
        await manager.rotate({ id, credentials: [{ credentialID: 'cred-a', prfOutput: prfA }] });
        const originalCAS = storage.compareAndSet, committed = deferred(), release = deferred(); let first = true;
        storage.compareAndSet = async (...args) => {
            const saved = await originalCAS(...args);
            if (first) { first = false; committed.resolve(); await release.promise; }
            return saved;
        };
        const oldWrite = manager.setVersionExpiration({ id, version: 1, decryptUntil: '2099-01-01T00:00:00Z' });
        await committed.promise;
        await manager.revokeVersion({ id, version: 1 });
        release.resolve(); await oldWrite;
        assert.equal(manager.status({ id }).versions.find(version => version.version === 1).status, 'revoked');
        await assert.rejects(() => manager.decrypt({ id, envelope: encrypted }), /revoked/);
    } finally { manager.close(); }
});

test('expired historical versions do not cause repeated one-millisecond timers', async () => {
    let time = 1000, callback, delay;
    const storage = memoryStore(), manager = createClientKeyManager({ storage, webcrypto, now: () => time,
        defaultAccessDuration: 1000, defaultInactivityTimeout: 1000,
        schedule: (fn, ms) => { callback = fn; delay = ms; return 1; }, cancel: () => {} });
    try {
        const id = 'timer-policy';
        await manager.createProtected({ id, credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA });
        await manager.rotate({ id, credentials: [{ credentialID: 'cred-a', prfOutput: prfA }] });
        await manager.setVersionExpiration({ id, version: 1, decryptUntil: new Date(1010).toISOString() });
        assert.equal(delay, 10);
        time = 1010; callback();
        assert.equal(delay, 990);
        assert.deepEqual(manager.status({ id }).availableVersions, [2]);
    } finally { manager.close(); }
});

test('locking during protected creation prevents activation without erasing its committed wrapper', async () => {
    const storage = memoryStore(), manager = createClientKeyManager({ storage, webcrypto });
    const committed = deferred(), release = deferred(), originalCreate = storage.create;
    storage.create = async (...args) => { const saved = await originalCreate(...args); committed.resolve(); await release.promise; return saved; };
    const id = 'canceled-creation';
    try {
        const creation = manager.createProtected({ id, credentialID: 'cred-a', prfInput: prfInputA, prfOutput: prfA });
        const canceled = assert.rejects(creation, /activation was canceled/);
        await committed.promise;
        assert.equal(manager.lock(id), true);
        release.resolve(); await canceled;
        assert.equal(manager.status({ id }).locked, true);
        assert.ok(storage.records.get(id));
        await manager.unlock({ id, credentialID: 'cred-a', prfOutput: prfA });
        assert.equal(manager.status({ id }).locked, false);
    } finally { release.resolve(); manager.close(); }
});
