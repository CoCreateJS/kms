import test from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createPublicKey, randomBytes } from 'node:crypto';
import { setTimeout as wait } from 'node:timers/promises';
import KMS, { init, crypto, kms } from '../src/server.js';

test('Node entry preserves the managed default and named init exports', () => {
    assert.equal(KMS.init, init);
    assert.equal(typeof crypto.hash, 'function');
    const server = {};
    const managed = init(server);
    assert.equal(init(server), managed);
    assert.equal(typeof managed.create, 'function');
    managed.close();
});

test('Node server KMS helper namespace preserves synchronous consumer helpers', () => {
    const rsa = kms.generateKeyPair('rsa', { modulusLength: 2048 });
    const token = kms.generateJWT({ payload: { sub: 'kms-consumer' } }, rsa.privateKey, 'RS256');
    assert.deepEqual(kms.verifyJWT(token, rsa.publicKey, 'RS256'), { sub: 'kms-consumer' });

    const ec = kms.generateKeyPair('ec', { namedCurve: 'prime256v1' });
    const jwk = kms.exportJwk(ec.privateKey);
    assert.equal(kms.getJwkThumbprint(jwk).length > 0, true);
    const jws = JSON.parse(kms.createJWS({ alg: 'ES256' }, 'payload', ec.privateKey));
    assert.equal(Buffer.from(jws.signature, 'base64url').length, 64);

    const vapidKeys = kms.generateVapidKeys();
    const authorization = kms.createVapidToken({
        audience: 'https://push.example.test',
        subject: 'mailto:contact@example.test',
        publicKey: vapidKeys.publicKey
    }, vapidKeys.privateKey);
    const vapidToken = authorization.match(/vapid t=([^,]+)/)?.[1];
    assert.ok(vapidToken);
    assert.equal(Buffer.from(vapidToken.split('.')[2], 'base64url').length, 64);
    const point = Buffer.from(vapidKeys.publicKey, 'base64url');
    const vapidPublicKey = createPublicKey({
        key: {
            kty: 'EC',
            crv: 'P-256',
            x: point.subarray(1, 33).toString('base64url'),
            y: point.subarray(33).toString('base64url')
        },
        format: 'jwk'
    });
    assert.ok(kms.verifyJWT(vapidToken, vapidPublicKey, 'ES256'));
});

function matches(record, query) {
    return Object.entries(query).every(([key, value]) =>
        key === '$or' ? value.some(branch => matches(record, branch)) : record[key] === value);
}

function fixture() {
    const records = new Map();
    const tenant = { organizationId: 'org-a', host: 'kms.example.test' };
    const server = {
        authorize: {
            async request(request) {
                if (request.userId !== 'trusted') throw new Error('denied');
                return Object.assign(request, { authorize: true });
            }
        },
        db: {
            async execute(request) {
                assert.equal(request.organizationId, tenant.organizationId);
                assert.equal(request.host, tenant.host);
                assert.equal(request.database, 'app');
                assert.equal(request.array, 'keys');
                const { object, filter } = request;
                if (request.execute === 'db.object.create') {
                    if (records.has(object.uuid)) return { error: 'duplicate identity' };
                    const saved = { ...structuredClone(object), _tree: 'object' };
                    records.set(object.uuid, saved);
                    return { object: [saved] };
                }
                if (request.execute === 'db.object.update') {
                    const record = records.get(object.uuid);
                    if (!record) return { object: [] };
                    for (const [path, value] of Object.entries(object.$update.$set)) {
                        const [key, field] = path.split('.');
                        if (field) (record[key] ??= {})[field] = value;
                        else record[key] = value;
                    }
                    for (const path of Object.keys(object.$update.$unset)) {
                        const [key, field] = path.split('.');
                        if (field && record[key]) delete record[key][field];
                        else if (!field) delete record[key];
                    }
                    return { object: [structuredClone(record)] };
                }
                assert.equal(request.execute, 'db.object.read');
                const found = object?.uuid ? [records.get(object.uuid)].filter(Boolean) :
                    [...records.values()].filter(record =>
                        matches(record, filter.query));
                return { object: structuredClone(found) };
            }
        }
    };
    return { server, records, tenant };
}

test('managed CRUD uses UUIDs, keeps lifecycle fields optional, and reads changes across instances', async () => {
    const { server, records, tenant } = fixture();
    const kms = init(server);
    try {
        const { uuid } = await kms.create({ ...tenant, identifier: 'app.data' });
        const saved = records.get(uuid);
        for (const field of ['organizationId', 'host', 'rotation', 'activates', 'expires', 'revoked', 'deleted'])
            assert.equal(Object.hasOwn(saved, field), false, field);
        assert.equal(saved.root, uuid);
        assert.equal(Object.hasOwn(saved, 'keyRoot'), false);
        assert.equal(saved._tree, 'object');
        assert.equal(typeof saved.key, 'string');
        assert.equal(Object.hasOwn(saved, 'keyMaterial'), false);
        assert.equal((await kms.read({ ...tenant, identifier: 'app.data' })).key, undefined);
        const encrypted = await kms.encrypt({ ...tenant, uuid, data: { message: 'managed' } });
        assert.equal(encrypted.metadata.key, uuid);

        const next = await kms.rotate({ ...tenant, uuid, delay: 0 });
        assert.equal(next.root, uuid);
        assert.equal(records.get(next.uuid).root, uuid);
        assert.equal(next.version, 2);
        assert.equal((await kms.read({ ...tenant, identifier: 'app.data' })).uuid, next.uuid);

        const fresh = init({ ...server });
        try {
            assert.deepEqual(await fresh.decrypt({ ...tenant, ...encrypted }), { data: { message: 'managed' } });
            await kms.setExpiration({ ...tenant, uuid, expires: '2020-01-01T00:00:00.000Z' });
            await assert.rejects(fresh.decrypt({ ...tenant, ...encrypted }), /expired/);
            await kms.setExpiration({ ...tenant, uuid, expires: null });
            assert.equal(Object.hasOwn(saved, 'expires'), false);
            await kms.revoke({ ...tenant, uuid, userId: 'trusted' });
            assert.equal(saved.revoked, 'trusted');
            await assert.rejects(fresh.decrypt({ ...tenant, ...encrypted }), /revoked/);
            await kms.delete({ ...tenant, uuid });
            assert.equal(saved.deleted, 'system');
            await kms.destroy({ ...tenant, uuid, confirm: uuid, dependenciesCleared: true });
            assert.equal(saved.key, null);
            assert.equal(saved.root, uuid);
            assert.equal(Object.hasOwn(saved, 'keyRoot'), false);
        } finally {
            fresh.close();
        }
    } finally {
        kms.close();
    }
});

test('managed VAPID creation converges on one record and material requires authorization for caller identities', async () => {
    const { server, records, tenant } = fixture();
    const a = init(server);
    const b = init({ ...server });
    const selector = { ...tenant, identifier: 'notification.vapid' };
    try {
        const created = await Promise.allSettled([a, b].map(kms => kms.create({
            ...selector, algorithm: 'ES256', purpose: 'vapid'
        })));
        assert.equal(created.filter(result => result.status === 'fulfilled').length, 1);
        assert.equal(records.size, 1);
        const key = await b.read(selector);
        assert.ok(key.key.publicKey);
        assert.equal(key.key.privateKey, undefined);
        await assert.rejects(a.read({ ...selector, material: true, userId: 'other' }), /denied/);
        const secret = await a.read({ ...tenant, uuid: key.uuid, material: true, userId: 'trusted' });
        assert.ok(secret.key.privateKey);
        assert.equal(a.security.generateVapidKeys instanceof Function, true);
        assert.deepEqual(await a.read({ ...tenant, type: 'cryptographic', purpose: 'vapid' }), [key]);
    } finally {
        a.close();
        b.close();
    }
});

test('legacy ciphertext resolves its ObjectId and honors legacy lifecycle values', async () => {
    const { server, records, tenant } = fixture();
    const kms = init(server);
    const _id = 'a'.repeat(24);
    const uuid = 'legacy-database-uuid';
    const key = randomBytes(32);
    const dek = randomBytes(32);
    const encode = value => JSON.stringify(value, Object.keys(value).sort());
    const seal = (bytes, secret, metadata) => {
        const iv = randomBytes(12);
        const cipher = createCipheriv('aes-256-gcm', secret, iv);
        cipher.setAAD(Buffer.from(encode(metadata)));
        return {
            ciphertext: Buffer.concat([cipher.update(bytes), cipher.final()]).toString('base64url'),
            iv: iv.toString('base64url'),
            tag: cipher.getAuthTag().toString('base64url')
        };
    };
    records.set(uuid, {
        uuid, _id, key: _id, version: 1, type: 'key', algorithm: 'AES-256-GCM',
        keyMaterial: key.toString('base64url'), revoked: { on: null }, expires: { on: null }
    });
    const base = { format: 1, key: _id, version: 1, algorithm: 'AES-256-GCM', encoding: 'string', context: null };
    const { ciphertext: data, iv, tag } = seal(Buffer.from('legacy'), dek, base);
    const wrapped = seal(dek, key, { key: _id, version: 1, purpose: 'wrap-DEK' });
    const metadata = { ...base, iv, tag, wrappedDEK: Buffer.from(JSON.stringify(wrapped)).toString('base64url') };

    try {
        assert.deepEqual(await kms.decrypt({ ...tenant, data, metadata }), { data: 'legacy' });
        records.get(uuid).revoked = { on: '2020-01-01', by: 'admin' };
        await assert.rejects(kms.decrypt({ ...tenant, data, metadata }), /revoked/);
        await kms.destroy({ ...tenant, uuid, confirm: uuid, dependenciesCleared: true });
        assert.equal(records.get(uuid).key, null);
        assert.equal(Object.hasOwn(records.get(uuid), 'keyMaterial'), false);
        await assert.rejects(kms.decrypt({ ...tenant, data, metadata }), /destroyed/);
    } finally {
        kms.close();
    }
});

test('automatic rotation shares the next UUID across instances and keeps the previous key during activation delay', async () => {
    const { server, records, tenant } = fixture();
    const a = init(server);
    const b = init({ ...server });
    const selector = { ...tenant, identifier: 'app.rotate' };
    try {
        const initial = await a.create({ ...selector, rotation: { interval: 20, delay: 10_000 } });
        await b.read(selector);
        const deadline = Date.now() + 1000;
        while (records.size < 2 && Date.now() < deadline) await wait(5);
        assert.equal(records.size, 2);
        assert.equal((await b.read(selector)).uuid, initial.uuid);
        const next = [...records.values()].find(record => record.version === 2);
        assert.equal(next.root, initial.uuid);
        assert.equal((await a.read({ ...tenant, uuid: next.uuid })).status, 'pending');
    } finally {
        a.close();
        b.close();
    }
});
