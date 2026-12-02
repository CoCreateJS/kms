import test from 'node:test';
import assert from 'node:assert/strict';
import { createWebAuthnServer } from '../src/server/webauthn.js';

function harness() {
    let now = 100_000;
    const entries = new Map();
    const challengeStore = {
        issue: async entry => entries.set(`${entry.scope.organization_id}:${entry.scope.host}:${entry.ceremony}:${entry.challenge}`, entry),
        consume: async ({ ceremony, challenge, scope, now: at }) => {
            const key = `${scope.organization_id}:${scope.host}:${ceremony}:${challenge}`;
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

const tenant = { organization_id: 'org-1', host: 'app.example.test' };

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
        organization_id: 'other-org', host: tenant.host, challenge: options.challenge,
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

test('server WebAuthn delegates malformed assertion rejection to the relying-party verifier', async () => {
    const { server } = harness();
    const options = await server.authenticationOptions(tenant);
    await assert.rejects(() => server.verifyAuthentication({
        ...tenant,
        challenge: options.challenge,
        response: {},
        credential: { id: 'AQ', publicKey: new Uint8Array([1]), counter: 0 }
    }), /Missing credential ID/);
});
