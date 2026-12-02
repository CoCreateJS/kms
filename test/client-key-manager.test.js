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
