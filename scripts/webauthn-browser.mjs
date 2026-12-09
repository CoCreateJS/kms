// Run with an externally installed Playwright; it is not a KMS dependency.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { dirname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWebAuthnServer } from '../src/server/webauthn.js';
import { createClientKeyAccessServer } from '../src/server/client-key-access.js';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.KMS_PLAYWRIGHT_MODULE ?? 'playwright');
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const http = createServer(async (req, res) => {
    const pathname = new URL(req.url, 'http://localhost').pathname;
    if (pathname === '/') { res.setHeader('Content-Type', 'text/html'); res.end('<!doctype html><title>KMS WebAuthn test</title>'); return; }
    const file = resolve(root, '.' + pathname);
    if (!file.startsWith(root + sep) || !pathname.startsWith('/src/')) { res.writeHead(404).end(); return; }
    try { res.setHeader('Content-Type', 'text/javascript'); res.end(await readFile(file)); }
    catch { res.writeHead(404).end(); }
});
let browser;
try {
    await new Promise(resolve => http.listen(0, '127.0.0.1', resolve));
    const origin = `http://localhost:${http.address().port}`;
    browser = await chromium.launch({ headless: true });
    const page = await browser.newPage();
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
        protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true,
        hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true
    } });
    await page.goto(origin);
    await page.evaluate(async () => {
        const { createWebAuthn } = await import('/src/client/webauthn.js');
        const { createClientKeyManager } = await import('/src/client/key-manager.js');
        const { encoding } = await import('/src/core/index.js');
        const records = new Map();
        const storage = { get: async id => structuredClone(records.get(id)), set: async (id, value) => records.set(id, structuredClone(value)),
            create: async (id, value) => { if (records.has(id)) return false; records.set(id, structuredClone(value)); return true; } };
        window.kmsTest = { api: createWebAuthn(), manager: createClientKeyManager({ storage }), storage, encoding };
        window.kmsTest.prfInput = window.kmsTest.manager.createPRFInput();
    });
    const challenges = new Map();
    const context = { organizationId: 'test-org', host: 'localhost', userId: 'test-user' };
    const server = createWebAuthnServer({ resolveRP: () => ({ rpID: 'localhost', rpName: 'KMS Test', expectedOrigin: origin }),
        challengeStore: {
            issue: async entry => challenges.set(entry.challenge, structuredClone(entry)),
            consume: async ({ challenge }) => { const entry = challenges.get(challenge); challenges.delete(challenge); return entry; }
        }
    });
    const options = await server.registrationOptions(context, { userName: 'test-user', userID: new Uint8Array([1]),
        authenticatorSelection: { residentKey: 'required' } });
    const response = await page.evaluate(async publicKey => {
        const t = window.kmsTest;
        t.registration = await t.api.register({ publicKey, prf: { eval: { first: t.prfInput } } });
        return t.registration.credential;
    }, options);
    const result = await server.verifyRegistration({ ...context, challenge: options.challenge, response });
    const credential = { ...result.credential, ...context };
    const authentication = await server.authenticationOptions(context, { allowCredentials: [{ id: credential.id }] });
    const assertion = await page.evaluate(async publicKey => {
        const t = window.kmsTest;
        t.assertion = await t.api.authenticate({ publicKey, prf: { eval: { first: t.prfInput } }, requirePRF: true });
        return t.assertion.credential;
    }, authentication);
    const verified = await server.verifyAuthentication({ ...context, challenge: authentication.challenge, response: assertion, credential });
    credential.counter = verified.newCounter;
    await page.evaluate(async () => {
        const t = window.kmsTest;
        await t.manager.createProtected({ id: 'browser-key', credentialID: t.assertion.credential.id,
            prfInput: t.prfInput, prfOutput: t.assertion.prf.first });
        t.encrypted = await t.manager.encrypt({ id: 'browser-key', data: 'browser encrypted data' });
        t.manager.lock('browser-key');
    });
    const access = createClientKeyAccessServer({ webauthn: server, authorize: async () => {},
        credentials: { get: async () => credential, compareAndSetCounter: async ({ expectedCounter, nextCounter }) => {
            if (credential.counter !== expectedCounter) return false;
            credential.counter = nextCounter; return true;
        } },
        keys: { get: async ({ keyId }) => page.evaluate(id => window.kmsTest.storage.get(id), keyId) }
    });
    const request = { ...context, keyId: 'browser-key', credentialID: credential.id };
    const acquireOptions = await access.authenticationOptions(request);
    const acquireResponse = await page.evaluate(async ({ publicKey, prfInput }) => {
        const t = window.kmsTest;
        t.assertion = await t.api.authenticate({ publicKey, prf: { eval: { first: t.encoding.base64urlDecode(prfInput) } }, requirePRF: true });
        return t.assertion.credential;
    }, acquireOptions);
    assert.equal(JSON.stringify(acquireResponse).includes('prf'), false);
    const wrapped = await access.acquire({ ...request, challenge: acquireOptions.publicKey.challenge, response: acquireResponse });
    const decrypted = await page.evaluate(async record => {
        const t = window.kmsTest;
        await t.storage.set(record.id, record);
        await t.manager.unlock({ id: record.id, credentialID: t.assertion.credential.id, prfOutput: t.assertion.prf.first });
        const online = new TextDecoder().decode(await t.manager.decrypt({ id: record.id, envelope: t.encrypted }));
        t.manager.lock(record.id);
        const local = await t.api.deriveLocalPRF({ rpID: 'localhost', credentialID: t.assertion.credential.id, prfInput: t.prfInput });
        await t.manager.unlock({ id: record.id, ...local });
        const offline = new TextDecoder().decode(await t.manager.decrypt({ id: record.id, envelope: t.encrypted }));
        t.manager.close();
        return { online, offline, prfSupported: t.registration.prf.supported,
            nativeJSONParsers: typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function' && typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function' };
    }, wrapped);
    assert.equal(decrypted.online, 'browser encrypted data');
    assert.equal(decrypted.offline, decrypted.online);
    assert.equal(decrypted.prfSupported, true);
    console.log(JSON.stringify({ browser: browser.version(), registrationVerified: true, acquisitionVerified: true, ...decrypted }, null, 2));
} finally {
    await browser?.close();
    await new Promise(resolve => http.close(resolve));
}
