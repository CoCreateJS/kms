import test from 'node:test';
import assert from 'node:assert/strict';
import { createWebAuthnServer } from '../src/server/webauthn.js';

function harness() {
    let now = 100_000;
    const entries = new Map();
    const challengeStore = {
        issue: async entry => entries.set(`${entry.scope.organizationId}:${entry.scope.host}:${entry.ceremony}:${entry.challenge}`, entry),
        consume: async ({ ceremony, challenge, scope, now: at }) => {
            const key = `${scope.organizationId}:${scope.host}:${ceremony}:${challenge}`;
            const entry = entries.get(key);
            if (!entry || Date.parse(entry.expiresAt) <= at) return null;
            entries.delete(key);
            return entry;
        }
    };
    const server = createWebAuthnServer({
        resolveRP: async () => ({ rpName: 'CoCreate Test', rpID: 'example.test', expectedOrigin: 'https://app.example.test' }),
        challengeStore,
        timeout: 5_000,
        now: () => now
    });
    return { server, entries, setNow: value => { now = value; } };
}

const tenant = { organizationId: 'org-1', host: 'app.example.test', userId: 'user-1' };

test('server WebAuthn options require verification and bind challenges to tenant and RP context', async () => {
    const { server, entries } = harness();
    const registration = await server.registrationOptions(tenant, {
        userName: 'user@example.test',
        userID: new Uint8Array([1, 2]),
        authenticatorSelection: { userVerification: 'discouraged' }
    });
    assert.equal(registration.rp.id, 'example.test');
    assert.equal(registration.authenticatorSelection.userVerification, 'required');
    const registrationRecord = [...entries.values()][0];
    assert.equal(registrationRecord.scope.host, tenant.host);
    assert.equal(registrationRecord.expectedOrigin, 'https://app.example.test');
    assert.equal(Date.parse(registrationRecord.expiresAt), 105_000);

    const authentication = await server.authenticationOptions(tenant);
    assert.equal(authentication.rpId, 'example.test');
    assert.equal(authentication.userVerification, 'required');
    assert.equal(entries.size, 2);
});

test('server WebAuthn rejects replayed and cross-tenant ceremony challenges', async () => {
    const { server, entries } = harness();
    const options = await server.authenticationOptions(tenant);
    await assert.rejects(() => server.verifyAuthentication({
        organizationId: 'other-org', host: tenant.host, challenge: options.challenge,
        response: {}, credential: {}
    }), /missing, expired, already used, or belongs to another tenant/);
    assert.equal(entries.size, 1);
    await assert.rejects(() => server.verifyAuthentication({
        ...tenant, challenge: options.challenge, response: {}, credential: {}
    }), /stored credential/);
    await assert.rejects(() => server.verifyAuthentication({
        ...tenant, challenge: options.challenge, response: {}, credential: {}
    }), /missing, expired, already used, or belongs to another tenant/);
});

test('server WebAuthn binds a challenge to the exact application purpose', async () => {
    const { server } = harness();
    const options = await server.authenticationOptions(tenant, {
        challengeContext: { action: 'kms.clientKey.acquire', keyId: 'key-a', credentialID: 'cred-a' }
    });
    await assert.rejects(() => server.verifyAuthentication({
        ...tenant,
        challenge: options.challenge,
        challengeContext: { action: 'kms.clientKey.acquire', keyId: 'key-b', credentialID: 'cred-a' },
        response: {},
        credential: { id: 'cred-a', publicKey: new Uint8Array([1]), counter: 0 }
    }), /Challenge purpose does not match/);
});

test('server WebAuthn rejects unsafe RP configuration', async () => {
    const server = createWebAuthnServer({
        resolveRP: async () => ({ rpName: 'bad', rpID: 'https://example.test', expectedOrigin: 'https://example.test' }),
        challengeStore: { issue() {}, consume() {} }
    });
    await assert.rejects(() => server.authenticationOptions(tenant), /rpID must be a domain name/);
});

test('server WebAuthn rejects malformed assertions in the native verifier', async () => {
    const { server } = harness();
    const options = await server.authenticationOptions(tenant);
    await assert.rejects(() => server.verifyAuthentication({
        ...tenant,
        challenge: options.challenge,
        response: {},
        credential: { id: 'AQ', publicKey: new Uint8Array([1]), counter: 0 }
    }), /Missing credential ID/);
});

// These fixtures use real native signatures; no verifier or crypto mocks.
import { authenticator, cbor, concat, decode, encode } from './fixtures/webauthn.js';

for (const alg of [-7, -257, -8]) {
    test(`native registration and authentication verify algorithm ${alg} and preserve stored COSE bytes`, async () => {
        const { server } = harness(), device = authenticator(alg);
        const registration = await server.registrationOptions(tenant, { userName: 'test' });
        const result = await server.verifyRegistration({ ...tenant, challenge: registration.challenge,
            response: device.response(registration.challenge, { registration: true }) });
        assert.deepEqual(result.credential.publicKey, new Uint8Array(device.cose));
        assert.equal(result.credential.id, device.id);
        assert.equal(result.userVerified, true);
        assert.equal(result.fmt, 'none');
        const options = await server.authenticationOptions(tenant, { allowCredentials: [{ id: device.id }] });
        const verified = await server.verifyAuthentication({ ...tenant, challenge: options.challenge,
            credential: result.credential, response: device.response(options.challenge, { counter: 1 }) });
        assert.equal(verified.newCounter, 1);
        assert.equal(verified.credentialID, device.id);
        await assert.rejects(() => server.verifyAuthentication({ ...tenant, challenge: options.challenge,
            credential: result.credential, response: device.response(options.challenge, { counter: 2 }) }), /already used/);
    });
}

test('native verifier rejects invalid signed assertions and binding violations', async t => {
    const device = authenticator();
    const cases = [
        ['origin', { origin: 'https://evil.example.test' }, /origin/],
        ['challenge', { client: { challenge: 'different' } }, /challenge/],
        ['ceremony', { client: { type: 'webauthn.create' } }, /ceremony/],
        ['cross origin', { client: { crossOrigin: true } }, /Cross-origin/],
        ['top origin', { client: { topOrigin: 'https://example.test' } }, /Cross-origin/],
        ['RP ID', { rpID: 'evil.test' }, /RP ID/],
        ['user presence', { flags: 4 }, /presence/],
        ['user verification', { flags: 1 }, /verification/],
        ['backup flags', { flags: 21 }, /backup/],
        ['counter rollback', { counter: 3 }, /counter/],
        ['counter reset', { counter: 0 }, /counter/],
        ['unexpected attested data', { flags: 69 }, /attested/]
    ];
    for (const [name, overrides, error] of cases) await t.test(name, async () => {
        const { server } = harness(), options = await server.authenticationOptions(tenant);
        await assert.rejects(() => server.verifyAuthentication({ ...tenant, challenge: options.challenge,
            credential: { id: device.id, publicKey: device.cose, counter: 3 },
            response: device.response(options.challenge, { counter: 4, ...overrides }) }), error);
    });
    for (const field of ['signature', 'authenticatorData', 'clientDataJSON']) await t.test(`tampered ${field}`, async () => {
        const { server } = harness(), options = await server.authenticationOptions(tenant);
        const response = device.response(options.challenge, { counter: 4 });
        const bytes = decode(response.response[field]); bytes[bytes.length - 1] ^= 1;
        response.response[field] = encode(bytes);
        await assert.rejects(() => server.verifyAuthentication({ ...tenant, challenge: options.challenge,
            credential: { id: device.id, publicKey: device.cose, counter: 3 }, response }));
    });
});

test('native verifier checks ID, allowlist, user handle and immutable backup eligibility', async t => {
    const device = authenticator();
    const cases = [
        ['raw ID', response => { response.rawId = 'AQ'; }, {}, {}, /rawId/],
        ['credential ID', response => { response.id = response.rawId = 'AQ'; }, {}, {}, /credential/],
        ['allowlist', () => {}, {}, { allowCredentials: [{ id: 'AQ' }] }, /allowed credential/],
        ['user handle', response => { response.response.userHandle = 'AQ'; }, { userID: 'Ag' }, {}, /user handle/],
        ['backup eligibility', () => {}, { credentialDeviceType: 'multiDevice' }, {}, /backup eligibility/]
    ];
    for (const [name, mutate, stored, optionInput, error] of cases) await t.test(name, async () => {
        const { server } = harness(), options = await server.authenticationOptions(tenant, optionInput);
        const response = device.response(options.challenge, { counter: 1 }); mutate(response);
        await assert.rejects(() => server.verifyAuthentication({ ...tenant, challenge: options.challenge,
            credential: { id: device.id, publicKey: device.cose, counter: 0, ...stored }, response }), error);
    });
});

test('native verifier accepts zero counters and valid synced passkey backup flags', async () => {
    const device = authenticator(), { server } = harness();
    const options = await server.authenticationOptions(tenant);
    const result = await server.verifyAuthentication({ ...tenant, challenge: options.challenge,
        credential: { id: device.id, publicKey: device.cose, counter: 0, credentialDeviceType: 'multiDevice' },
        response: device.response(options.challenge, { flags: 29 }) });
    assert.equal(result.newCounter, 0);
    assert.equal(result.credentialBackedUp, true);
});

test('registration rejects unoffered algorithms, attestation downgrade and malformed protocol bytes', async t => {
    const device = authenticator();
    const cases = [
        ['signed attestation', { fmt: 'packed' }, {}, /none attestation/],
        ['nonempty none statement', { attStmt: new Map([['sig', new Uint8Array([1])]]) }, {}, /none attestation/],
        ['unoffered algorithm', {}, { supportedAlgorithmIDs: [-8] }, /not offered/],
        ['missing attested data', { flags: 5 }, {}, /attested/],
        ['truncated data', { data: new Uint8Array(10) }, {}, /authenticator/],
        ['duplicate COSE labels', { key: concat([0xa6], ...device.fields.flatMap(([key, val]) => [cbor(key), cbor(val)]), cbor(3), cbor(-7)) }, {}, /duplicate/],
        ['indefinite COSE', { key: new Uint8Array([0xbf, 0xff]) }, {}, /Indefinite/],
        ['private COSE material', { key: cbor(new Map([...device.fields, [-4, new Uint8Array(32)]])) }, {}, /public key/],
        ['mismatched COSE algorithm', { key: cbor(new Map([...device.fields, [3, -257]])) }, {}, /Unsupported/],
        ['trailing data', { data: concat(device.authData({ registration: true }), [0]) }, {}, /trailing/],
        ['truncated extension', { flags: 197 }, {}, /Truncated/],
        ['invalid extension root', { flags: 197, extensions: cbor(1) }, {}, /extensions/],
        ['invalid curve point', { key: cbor(new Map([...device.fields, [-2, new Uint8Array(32)], [-3, new Uint8Array(32)]])) }, {}, /Invalid|invalid|Failed/]
    ];
    for (const [name, overrides, optionInput, error] of cases) await t.test(name, async () => {
        const { server } = harness();
        const options = await server.registrationOptions(tenant, { userName: 'test', ...optionInput });
        await assert.rejects(() => server.verifyRegistration({ ...tenant, challenge: options.challenge,
            response: device.response(options.challenge, { registration: true, ...overrides }) }), error);
    });
});

test('registration refuses unsupported policy before issuing a challenge', async () => {
    const { server, entries } = harness();
    await assert.rejects(() => server.registrationOptions(tenant, { userName: 'test', attestationType: 'direct' }), /none attestation/);
    await assert.rejects(() => server.registrationOptions(tenant, { userName: 'test', supportedAlgorithmIDs: [-35] }), /Supported credential algorithms/);
    assert.equal(entries.size, 0);
});

test('expired challenges fail before protocol processing', async () => {
    const { server, setNow } = harness();
    const options = await server.authenticationOptions(tenant);
    setNow(105_000);
    await assert.rejects(() => server.verifyAuthentication({ ...tenant, challenge: options.challenge }), /expired/);
});

test('registration binds excluded credentials and challenge adapters must retain policy', async () => {
    const device = authenticator(), { server, entries } = harness();
    const registration = await server.registrationOptions(tenant, { userName: 'test', excludeCredentials: [{ id: device.id }] });
    await assert.rejects(() => server.verifyRegistration({ ...tenant, challenge: registration.challenge,
        response: device.response(registration.challenge, { registration: true }) }), /excluded/);
    const next = await server.registrationOptions(tenant, { userName: 'test' });
    delete [...entries.values()][0].algorithms;
    await assert.rejects(() => server.verifyRegistration({ ...tenant, challenge: next.challenge,
        response: device.response(next.challenge, { registration: true }) }), /preserve the registration policy/);
    const authentication = await server.authenticationOptions(tenant, { allowCredentials: [{ id: device.id }] });
    delete [...entries.values()][0].credentialIDs;
    await assert.rejects(() => server.verifyAuthentication({ ...tenant, challenge: authentication.challenge,
        response: device.response(authentication.challenge), credential: { id: device.id, publicKey: device.cose, counter: 0 } }), /preserve the authentication policy/);
});

test('native verifier accepts valid extension maps and bounds hostile binary input', async t => {
    const device = authenticator();
    await t.test('extensions', async () => {
        const { server } = harness(), options = await server.authenticationOptions(tenant);
        const verified = await server.verifyAuthentication({ ...tenant, challenge: options.challenge,
            credential: { id: device.id, publicKey: device.cose, counter: 0 },
            response: device.response(options.challenge, { flags: 133, extensions: cbor(new Map([['credProtect', 3]])) }) });
        assert.equal(verified.authenticatorExtensionResults.credProtect, 3);
    });
    let nested = new Map();
    for (let i = 0; i < 20; i++) nested = new Map([['nested', nested]]);
    const cases = [
        ['recursion', response => { response.response.attestationObject = encode(cbor(nested)); }, /limits/],
        ['oversized input', response => { response.response.attestationObject = 'A'.repeat(1_500_000); }, /Invalid attestationObject/],
        ['outer trailing data', response => { response.response.attestationObject = encode(concat(decode(response.response.attestationObject), [0])); }, /trailing/],
        ['noncanonical base64url', response => { response.rawId += '='; }, /encoding/]
    ];
    for (const [name, mutate, error] of cases) await t.test(name, async () => {
        const { server } = harness(), options = await server.registrationOptions(tenant, { userName: 'test' });
        const response = device.response(options.challenge, { registration: true }); mutate(response);
        await assert.rejects(() => server.verifyRegistration({ ...tenant, challenge: options.challenge, response }), error);
    });
});

test('ceremonies bind the trusted user independently of tenant and application purpose', async () => {
    const { server } = harness(), device = authenticator();
    const registration = await server.registrationOptions(tenant, { userName: 'test' });
    await assert.rejects(() => server.verifyRegistration({ ...tenant, userId: 'other-user', challenge: registration.challenge,
        response: device.response(registration.challenge, { registration: true }) }), /Challenge user/);
    const authentication = await server.authenticationOptions(tenant);
    await assert.rejects(() => server.verifyAuthentication({ ...tenant, userId: 'other-user', challenge: authentication.challenge,
        credential: { id: device.id, publicKey: device.cose, counter: 0 }, response: device.response(authentication.challenge) }), /Challenge user/);
});

test('discoverable authentication requires a verifiable registered user handle', async () => {
    const { server } = harness(), device = authenticator();
    const anonymous = { organizationId: tenant.organizationId, host: tenant.host };
    const stored = { id: device.id, publicKey: device.cose, counter: 0, userID: 'AQ' };
    let options = await server.authenticationOptions(anonymous);
    await assert.rejects(() => server.verifyAuthentication({ ...anonymous, challenge: options.challenge,
        credential: stored, response: device.response(options.challenge) }), /Discoverable authentication/);
    options = await server.authenticationOptions(anonymous);
    const response = device.response(options.challenge); response.response.userHandle = 'AQ';
    const verified = await server.verifyAuthentication({ ...anonymous, challenge: options.challenge, credential: stored, response });
    assert.equal(verified.credentialID, device.id);
    options = await server.authenticationOptions(anonymous);
    const missingMetadata = { ...stored }; delete missingMetadata.userID;
    const other = device.response(options.challenge); other.response.userHandle = 'AQ';
    await assert.rejects(() => server.verifyAuthentication({ ...anonymous, challenge: options.challenge,
        credential: missingMetadata, response: other }), /Discoverable authentication/);
});
