import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { createWebAuthn } from '../src/client/webauthn.js';

const buffer = value => Uint8Array.from(value).buffer;
function credential({ prf, ceremony = 'get' } = {}) {
    const response = {
        clientDataJSON: buffer([1, 2]),
        getTransports: () => ['internal']
    };
    if (ceremony === 'create') response.attestationObject = buffer([3, 4]);
    else {
        response.authenticatorData = buffer([5, 6]);
        response.signature = buffer([7, 8]);
        response.userHandle = null;
    }
    return {
        id: 'CQo', rawId: buffer([9, 10]), type: 'public-key',
        authenticatorAttachment: 'platform', response,
        getClientExtensionResults: () => prf ?? {}
    };
}

test('WebAuthn registration requires user verification and keeps PRF output separate', async () => {
    let request;
    const api = createWebAuthn({
        PublicKeyCredential: class {},
        credentials: { create: async value => { request = value; return credential({ ceremony: 'create', prf: { prf: { enabled: true, results: { first: buffer([11, 12]) } } } }); }, get() {} }
    });
    const result = await api.register({ publicKey: { challenge: 'AQ', user: { id: 'Ag' }, excludeCredentials: [{ type: 'public-key', id: 'CQo' }], authenticatorSelection: { userVerification: 'preferred' }, extensions: { credProps: true } }, prf: { eval: { first: buffer([3]) } } });
    assert.equal(request.publicKey.authenticatorSelection.userVerification, 'required');
    assert.equal(request.publicKey.extensions.credProps, true);
    assert.ok(request.publicKey.extensions.prf);
    assert.deepEqual([...new Uint8Array(request.publicKey.challenge)], [1]);
    assert.deepEqual([...new Uint8Array(request.publicKey.user.id)], [2]);
    assert.deepEqual([...new Uint8Array(request.publicKey.excludeCredentials[0].id)], [9, 10]);
    assert.equal(result.prf.supported, true);
    assert.deepEqual([...result.prf.first], [11, 12]);
    assert.equal(JSON.stringify(result.credential).includes('prf'), false);
    assert.equal(result.credential.response.attestationObject, 'AwQ');
});

test('WebAuthn authentication requires user verification and enforces required PRF locally', async () => {
    let request;
    const api = createWebAuthn({
        PublicKeyCredential: class {},
        credentials: { create() {}, get: async value => { request = value; return credential({ prf: { prf: { results: { first: buffer([13, 14]) } } } }); } }
    });
    const result = await api.authenticate({ publicKey: { challenge: 'AQ', allowCredentials: [{ type: 'public-key', id: 'CQo' }], userVerification: 'discouraged' }, prf: { eval: { first: buffer([4]) } }, requirePRF: true });
    assert.equal(request.publicKey.userVerification, 'required');
    assert.ok(request.publicKey.extensions.prf);
    assert.deepEqual([...new Uint8Array(request.publicKey.challenge)], [1]);
    assert.deepEqual([...new Uint8Array(request.publicKey.allowCredentials[0].id)], [9, 10]);
    assert.deepEqual([...result.prf.first], [13, 14]);
    assert.equal(JSON.stringify(result.credential).includes('prf'), false);
    assert.equal(result.credential.response.signature, 'Bwg');

    const noPRF = createWebAuthn({
        PublicKeyCredential: class {},
        credentials: { create() {}, get: async () => credential() }
    });
    await assert.rejects(() => noPRF.authenticate({ publicKey: { challenge: buffer([1]) }, requirePRF: true }), /did not return a WebAuthn PRF result/);
});

test('WebAuthn availability reports missing platform APIs', () => {
    assert.equal(createWebAuthn({ credentials: {}, PublicKeyCredential: class {} }).available(), false);
});

test('local PRF evaluation creates a fresh challenge and returns only client secret material', async () => {
    let request;
    const api = createWebAuthn({
        PublicKeyCredential: class {},
        crypto: webcrypto,
        credentials: {
            create() {},
            get: async value => {
                request = value;
                return credential({ prf: { prf: { results: { first: buffer(new Uint8Array(32).fill(21)) } } } });
            }
        }
    });
    const result = await api.deriveLocalPRF({
        rpID: 'example.test', credentialID: 'CQo', prfInput: new Uint8Array(32).fill(6)
    });
    assert.equal(request.publicKey.rpId, 'example.test');
    assert.equal(request.publicKey.challenge.byteLength, 32);
    assert.equal(request.publicKey.userVerification, 'required');
    assert.deepEqual([...new Uint8Array(request.publicKey.allowCredentials[0].id)], [9, 10]);
    assert.equal(Object.hasOwn(result, 'credential'), false);
    assert.equal(result.prfOutput.byteLength, 32);
});

test('browser helpers prefer native JSON option parsing and still require user verification', async () => {
    const calls = [];
    class NativeCredential {
        static parseCreationOptionsFromJSON(value) {
            calls.push(['create', value]);
            return { ...value, challenge: buffer([1]), user: { ...value.user, id: buffer([2]) } };
        }
        static parseRequestOptionsFromJSON(value) {
            calls.push(['get', value]);
            return { ...value, challenge: buffer([1]) };
        }
    }
    const api = createWebAuthn({ PublicKeyCredential: NativeCredential, credentials: {
        async create(value) { assert.equal(value.publicKey.authenticatorSelection.userVerification, 'required'); return credential({ ceremony: 'create' }); },
        async get(value) { assert.equal(value.publicKey.userVerification, 'required'); return credential(); }
    } });
    await api.register({ publicKey: { challenge: 'AQ', user: { id: 'Ag' } } });
    await api.authenticate({ publicKey: { challenge: 'AQ' } });
    assert.deepEqual(calls.map(([kind]) => kind), ['create', 'get']);
});

test('registration can require PRF output before creating a protected KMS key', async () => {
    const api = createWebAuthn({ PublicKeyCredential: class {}, credentials: {
        create: async () => credential({ ceremony: 'create' }), get() {}
    } });
    await assert.rejects(() => api.register({ publicKey: { challenge: 'AQ', user: { id: 'Ag' } }, requirePRF: true }), /did not return a WebAuthn PRF result/);
});

test('local unlock rejects a browser response for another credential', async () => {
    const api = createWebAuthn({ PublicKeyCredential: class {}, crypto: webcrypto, credentials: {
        create() {}, get: async () => credential({ prf: { prf: { results: { first: buffer(new Uint8Array(32)) } } } })
    } });
    await assert.rejects(() => api.deriveLocalPRF({ rpID: 'example.test', credentialID: 'AQ', prfInput: new Uint8Array(32) }), /different credential/);
});

test('mixed binary and JSON options retain compatibility when native parsers exist', async () => {
    const api = createWebAuthn({ PublicKeyCredential: class {
        static parseCreationOptionsFromJSON() { throw new Error('must use binary-compatible fallback'); }
        static parseRequestOptionsFromJSON() { throw new Error('must use binary-compatible fallback'); }
    }, credentials: {
        async create({ publicKey }) {
            assert.deepEqual([...new Uint8Array(publicKey.challenge)], [1]);
            assert.deepEqual([...publicKey.excludeCredentials[0].id], [9, 10]);
            return credential({ ceremony: 'create' });
        },
        async get({ publicKey }) {
            assert.deepEqual([...new Uint8Array(publicKey.challenge)], [1]);
            assert.deepEqual([...publicKey.allowCredentials[0].id], [9, 10]);
            return credential();
        }
    } });
    await api.register({ publicKey: { challenge: 'AQ', user: { id: 'Ag' }, excludeCredentials: [{ type: 'public-key', id: new Uint8Array([9, 10]) }] } });
    await api.authenticate({ publicKey: { challenge: 'AQ', allowCredentials: [{ type: 'public-key', id: new Uint8Array([9, 10]) }] } });
});
