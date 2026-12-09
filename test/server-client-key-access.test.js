import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { createClientKeyAccessServer } from '../src/server/client-key-access.js';
import { createClientKeyManager } from '../src/client/key-manager.js';

const context = { organizationId: 'org-a', host: 'app.example.test', userId: 'user-a' };
const baseRecord = {
    id: 'local-key-1', format: 1, algorithm: 'AES-256-GCM', createdAt: '2026-01-01T00:00:00.000Z',
    organizationId: 'org-a', host: 'app.example.test', keyMaterial: 'must-not-leave-server',
    wrappings: [
        { credentialID: 'cred-a', prfInput: 'input-a', salt: 'salt-a', envelope: { algorithm: 'aes-256-gcm', iv: 'iv-a', ciphertext: 'wrapper-a', tag: 'tag-a' }, secretField: 'omit' },
        { credentialID: 'cred-b', prfInput: 'input-b', salt: 'salt-b', envelope: { algorithm: 'aes-256-gcm', iv: 'iv-b', ciphertext: 'wrapper-b', tag: 'tag-b' } }
    ]
};

function makeServer({ counterUpdated = true, allowed = true } = {}) {
    const calls = [];
    const server = createClientKeyAccessServer({
        webauthn: {
            authenticationOptions: async (context, options) => {
                calls.push(['authentication.options', context, options]);
                return { challenge: 'challenge-a', rpId: 'example.test', allowCredentials: options.allowCredentials, userVerification: 'required' };
            },
            verifyAuthentication: async input => {
                calls.push(['verify', input]);
                return { credentialID: 'cred-a', newCounter: 5, userVerified: true };
            }
        },
        credentials: {
            get: async input => {
                calls.push(['credential.get', input]);
                return {
                    id: 'cred-a', userId: 'user-a', organizationId: 'org-a', host: 'app.example.test',
                    publicKey: new Uint8Array([1, 2]), counter: 4, transports: ['internal']
                };
            },
            compareAndSetCounter: async input => {
                calls.push(['credential.counter', input]);
                return counterUpdated;
            }
        },
        keys: { get: async input => { calls.push(['key.get', input]); return baseRecord; } },
        authorize: async input => {
            calls.push(['authorize', input]);
            if (!allowed) throw new Error('denied');
        }
    });
    return { server, calls };
}

test('authorized acquisition verifies a scoped assertion and returns only the matching wrapper', async () => {
    const { server, calls } = makeServer();
    const result = await server.acquire({
        ...context, keyId: 'local-key-1', credentialID: 'cred-a', challenge: 'challenge-a', response: { type: 'public-key' }
    });
    assert.deepEqual(result.wrappings, [{
        credentialID: 'cred-a', prfInput: 'input-a', salt: 'salt-a',
        envelope: { algorithm: 'aes-256-gcm', iv: 'iv-a', ciphertext: 'wrapper-a', tag: 'tag-a' }
    }]);
    assert.equal(JSON.stringify(result).includes('must-not-leave-server'), false);
    assert.equal(JSON.stringify(result).includes('wrapper-b'), false);
    assert.deepEqual(calls.map(([name]) => name), ['authorize', 'credential.get', 'verify', 'credential.counter', 'key.get']);
    assert.equal(calls[2][1].credential.counter, 4);
    assert.equal(calls[3][1].nextCounter, 5);
    assert.deepEqual(calls[2][1].challengeContext, {
        action: 'kms.clientKey.acquire', keyId: 'local-key-1', credentialID: 'cred-a', userId: 'user-a'
    });
});

test('key acquisition options expose only the credential PRF input and bind the challenge purpose', async () => {
    const { server, calls } = makeServer();
    const result = await server.authenticationOptions({ ...context, keyId: 'local-key-1', credentialID: 'cred-a' });
    assert.equal(result.prfInput, 'input-a');
    assert.equal(result.publicKey.challenge, 'challenge-a');
    assert.deepEqual(result.publicKey.allowCredentials, [{ id: 'cred-a', transports: ['internal'] }]);
    assert.deepEqual(calls.at(-1)[2].challengeContext, {
        action: 'kms.clientKey.acquire', keyId: 'local-key-1', credentialID: 'cred-a', userId: 'user-a'
    });
    assert.equal(Object.hasOwn(result, 'record'), false);
});

test('acquisition does not return a key if credential counter compare-and-set loses a race', async () => {
    const { server, calls } = makeServer({ counterUpdated: false });
    await assert.rejects(() => server.acquire({
        ...context, keyId: 'local-key-1', credentialID: 'cred-a', challenge: 'challenge-a', response: {}
    }), /state changed during verification/);
    assert.equal(calls.some(([name]) => name === 'key.get'), false);
});

test('acquisition stops before credential lookup when authorization rejects', async () => {
    const { server, calls } = makeServer({ allowed: false });
    await assert.rejects(() => server.acquire({
        ...context, keyId: 'local-key-1', credentialID: 'cred-a', challenge: 'challenge-a', response: {}
    }), /denied/);
    assert.deepEqual(calls.map(([name]) => name), ['authorize']);
});

test('acquisition rejects a credential from another user or tenant', async () => {
    const { server, calls } = makeServer();
    calls.length = 0;
    // Replace the adapter's result with a credential not owned by this request.
    const invalidServer = createClientKeyAccessServer({
        webauthn: { verifyAuthentication: async () => { throw new Error('must not verify'); } },
        credentials: {
            get: async () => ({ id: 'cred-a', userId: 'other-user', organizationId: 'org-a', host: 'app.example.test', publicKey: new Uint8Array(), counter: 0 }),
            compareAndSetCounter: async () => true
        },
        keys: { get: async () => baseRecord },
        authorize: async () => {}
    });
    await assert.rejects(() => invalidServer.acquire({
        ...context, keyId: 'local-key-1', credentialID: 'cred-a', challenge: 'challenge-a', response: {}
    }), /outside the authenticated user and tenant/);
});

test('acquired wrapper unlocks the same client-owned key without sending plaintext key material', async () => {
    const localStore = new Map();
    const owner = createClientKeyManager({
        webcrypto,
        storage: {
            get: async id => localStore.get(id),
            set: async (id, record) => localStore.set(id, structuredClone(record)),
            create: async (id, record) => {
                if (localStore.has(id)) return false;
                localStore.set(id, structuredClone(record));
                return true;
            },
            compareAndSet: async (id, revision, record) => {
                const current = localStore.get(id);
                if (!current || current.revision !== revision) return false;
                localStore.set(id, structuredClone(record));
                return true;
            }
        }
    });
    let client;
    try {
    const prfInput = new Uint8Array(32).fill(7);
    const prfOutput = new Uint8Array(32).fill(8);
    await owner.createProtected({
        id: 'client-key', credentialID: 'cred-a', prfInput, prfOutput
    });
    const oldCiphertext = await owner.encrypt({ id: 'client-key', data: 'old-version', aad: 'old' });
    await owner.rotate({ id: 'client-key', credentials: [{ credentialID: 'cred-a', prfOutput }] });
    const newCiphertext = await owner.encrypt({ id: 'client-key', data: 'new-version', aad: 'new' });
    const persisted = localStore.get('client-key');
    let keyReadContext;
    const access = createClientKeyAccessServer({
        webauthn: { verifyAuthentication: async () => ({ credentialID: 'cred-a', newCounter: 1, userVerified: true }) },
        credentials: {
            get: async () => ({
                id: 'cred-a', userId: context.userId, organizationId: context.organizationId,
                host: context.host, publicKey: new Uint8Array([1]), counter: 0
            }),
            compareAndSetCounter: async () => true
        },
        keys: { get: async input => { keyReadContext = input; return { ...persisted, organizationId: input.organizationId, host: input.host }; } },
        authorize: async () => {}
    });
    const wrapped = await access.acquire({
        ...context, keyId: 'client-key', credentialID: 'cred-a', challenge: 'server-challenge', response: {}
    });
    assert.deepEqual(keyReadContext, { keyId: 'client-key', ...context });
    assert.equal(Object.hasOwn(wrapped, 'keyMaterial'), false);
    assert.equal(wrapped.versions.length, 2);
    assert.ok(wrapped.versions.every(version => version.wrappings.length === 1 && version.wrappings[0].credentialID === 'cred-a'));

    const clientStore = new Map();
    client = createClientKeyManager({
        webcrypto,
        storage: { get: async id => clientStore.get(id), set: async (id, record) => clientStore.set(id, record) }
    });
    await clientStore.set(wrapped.id, wrapped);
    await client.unlock({ id: wrapped.id, credentialID: 'cred-a', prfOutput });
    assert.equal(new TextDecoder().decode(await client.decrypt({ id: wrapped.id, envelope: oldCiphertext, aad: 'old' })), 'old-version');
    assert.equal(new TextDecoder().decode(await client.decrypt({ id: wrapped.id, envelope: newCiphertext, aad: 'new' })), 'new-version');
    } finally {
        owner.close();
        client?.close();
    }
});

test('acquisition rejects revoked credential representations and invalid version policies', async t => {
    const cases = [
        ['revoked actor', { revoked: 'admin' }, null, /inactive/],
        ['deleted date', { deleted: '2026-01-01T00:00:00Z' }, null, /inactive/],
        ['legacy revocation', { revoked: { on: '2026-01-01' } }, null, /inactive/],
        ['invalid deadline', {}, { status: 'active', decryptUntil: 'invalid' }, /invalid decryptUntil/],
        ['unknown status', {}, { status: 'unknown' }, /unsupported status/],
        ['historical current version', {}, { status: 'historical' }, /no longer available/],
        ['retired version', {}, { status: 'retired' }, /no longer available/]
    ];
    for (const [name, flags, version, error] of cases) await t.test(name, async () => {
        const server = createClientKeyAccessServer({ authorize: async () => {},
            webauthn: { verifyAuthentication: async () => ({ credentialID: 'cred-a', userVerified: true, newCounter: 1 }) },
            credentials: { get: async () => ({ id: 'cred-a', ...context, publicKey: new Uint8Array([1]), counter: 0, ...flags }),
                compareAndSetCounter: async () => true },
            keys: { get: async () => version ? { ...baseRecord, format: 2, currentVersion: 1,
                versions: [{ version: 1, format: 2, wrappings: baseRecord.wrappings, ...version }] } : baseRecord }
        });
        await assert.rejects(() => server.acquire({ ...context, keyId: baseRecord.id, credentialID: 'cred-a', challenge: 'challenge', response: {} }), error);
    });
});

test('acquisition snapshots counters before asynchronous verification even with a shared adapter record', async () => {
    const credential = { id: 'cred-a', ...context, publicKey: new Uint8Array([1]), counter: 4 };
    let keyReads = 0;
    const server = createClientKeyAccessServer({ authorize: async () => {},
        credentials: { get: async () => credential,
            compareAndSetCounter: async ({ expectedCounter, nextCounter }) => {
                if (credential.counter !== expectedCounter) return false;
                credential.counter = nextCounter; return true;
            } },
        webauthn: { verifyAuthentication: async () => {
            credential.counter = 5; // A concurrent successful assertion advanced it.
            return { credentialID: credential.id, userVerified: true, newCounter: 5 };
        } }, keys: { get: async () => { keyReads++; return baseRecord; } }
    });
    await assert.rejects(() => server.acquire({ ...context, keyId: baseRecord.id, credentialID: 'cred-a', challenge: 'challenge', response: {} }), /Credential state changed/);
    assert.equal(keyReads, 0);
});

test('revocation or wrapper removal during verification prevents acquisition', async t => {
    for (const change of ['credential revoked', 'wrapper removed']) await t.test(change, async () => {
        const credential = { id: 'cred-a', ...context, publicKey: new Uint8Array([1]), counter: 0 };
        const record = structuredClone(baseRecord);
        const server = createClientKeyAccessServer({ authorize: async () => {},
            credentials: { get: async () => credential,
                compareAndSetCounter: async () => !credential.revoked },
            webauthn: { verifyAuthentication: async () => {
                if (change === 'credential revoked') credential.revoked = true;
                else record.wrappings = [];
                return { credentialID: 'cred-a', userVerified: true, newCounter: 1 };
            } }, keys: { get: async () => record }
        });
        await assert.rejects(() => server.acquire({ ...context, keyId: record.id, credentialID: 'cred-a', challenge: 'challenge', response: {} }),
            change === 'credential revoked' ? /Credential state changed/ : /not authorized to unwrap/);
    });
});
