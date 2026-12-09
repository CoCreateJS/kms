import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { createWebAuthnServer } from '../src/server/webauthn.js';
import { createClientKeyAccessServer } from '../src/server/client-key-access.js';
import { createWebAuthn } from '../src/client/webauthn.js';
import { createClientKeyManager } from '../src/client/key-manager.js';
import { authenticator, decode, encode } from './fixtures/webauthn.js';

// Synthetic browser/authenticator with real native signing and HKDF wrapping.
// Physical authenticator PRF interoperability requires a separate browser run.
test('native passkey registration, authorized acquisition and local unlock compose without exposing PRF secrets', async () => {
    const device = authenticator();
    const context = { organizationId: 'org', host: 'app.example.test', userId: 'user' };
    const challenges = new Map();
    const webauthn = createWebAuthnServer({
        resolveRP: () => ({ rpID: 'example.test', rpName: 'Test', expectedOrigin: 'https://app.example.test' }),
        challengeStore: {
            issue: async entry => challenges.set(entry.challenge, structuredClone(entry)),
            consume: async ({ challenge }) => { const entry = challenges.get(challenge); challenges.delete(challenge); return entry; }
        }
    });
    const prfSecret = webcrypto.getRandomValues(new Uint8Array(32));
    const browserCredential = (publicKey, registration) => {
        const json = device.response(encode(publicKey.challenge), { registration, counter: registration ? 0 : 1 });
        return { ...json, rawId: decode(json.rawId), response: Object.fromEntries(Object.entries(json.response)
            .filter(([key]) => key !== 'transports').map(([key, value]) => [key, value == null ? value : decode(value)])),
        getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: prfSecret.slice().buffer } } }) };
    };
    const browser = createWebAuthn({ PublicKeyCredential: class {}, crypto: webcrypto, credentials: {
        create: async ({ publicKey }) => browserCredential(publicKey, true),
        get: async ({ publicKey }) => browserCredential(publicKey, false)
    } });
    const records = new Map();
    const storage = { get: async id => structuredClone(records.get(id)), set: async (id, value) => records.set(id, structuredClone(value)),
        create: async (id, value) => { if (records.has(id)) return false; records.set(id, structuredClone(value)); return true; } };
    const manager = createClientKeyManager({ storage, webcrypto });
    try {
        const publicKey = await webauthn.registrationOptions(context, { userName: 'user', userID: new Uint8Array([1]) });
        const prfInput = manager.createPRFInput();
        const created = await browser.register({ publicKey, prf: { eval: { first: prfInput } }, requirePRF: true });
        assert.equal(JSON.stringify(created.credential).includes('prf'), false);
        const registration = await webauthn.verifyRegistration({ ...context, challenge: publicKey.challenge, response: created.credential });
        const storedCredential = { ...registration.credential, ...context };
        await manager.createProtected({ id: 'private-data', credentialID: device.id, prfInput, prfOutput: created.prf.first });
        const encrypted = await manager.encrypt({ id: 'private-data', data: 'private data' });
        manager.lock('private-data');
        const access = createClientKeyAccessServer({ webauthn,
            authorize: async () => {},
            credentials: { get: async () => storedCredential, compareAndSetCounter: async ({ expectedCounter, nextCounter }) => {
                if (storedCredential.counter !== expectedCounter) return false;
                storedCredential.counter = nextCounter; return true;
            } },
            keys: { get: async ({ keyId }) => storage.get(keyId) }
        });
        const request = { ...context, keyId: 'private-data', credentialID: device.id };
        const options = await access.authenticationOptions(request);
        const assertion = await browser.authenticate({ publicKey: options.publicKey,
            prf: { eval: { first: decode(options.prfInput) } }, requirePRF: true });
        const acquired = await access.acquire({ ...request, challenge: options.publicKey.challenge, response: assertion.credential });
        assert.equal(storedCredential.counter, 1);
        assert.equal(JSON.stringify(acquired).includes(encode(prfSecret)), false);
        await storage.set(acquired.id, acquired);
        await manager.unlock({ id: acquired.id, credentialID: device.id, prfOutput: assertion.prf.first });
        const plaintext = await manager.decrypt({ id: acquired.id, envelope: encrypted });
        assert.equal(new TextDecoder().decode(plaintext), 'private data');
        manager.lock(acquired.id);
        const local = await browser.deriveLocalPRF({ rpID: 'example.test', credentialID: device.id, prfInput });
        await manager.unlock({ id: acquired.id, ...local });
        assert.equal(new TextDecoder().decode(await manager.decrypt({ id: acquired.id, envelope: encrypted })), 'private data');
    } finally { manager.close(); prfSecret.fill(0); }
});
