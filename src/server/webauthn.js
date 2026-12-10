import { randomBytes } from 'node:crypto';
import { isIP } from 'node:net';
import { isDeepStrictEqual } from 'node:util';
import {
    algorithms, encode, decode, clientData, authenticatorData,
    registrationData, verifySignature
} from './webauthn-protocol.js';

const fail = message => new Error(`[CoCreateKMS:WebAuthn] ${message}`);
const sameContext = (a, b) => isDeepStrictEqual(a ?? null, b ?? null);
const tenantScope = ({ organizationId, host } = {}) => {
    if (typeof organizationId !== 'string' || !organizationId || typeof host !== 'string' || !host)
        throw fail('Trusted organizationId and host are required.');
    return { organizationId, host: host.toLowerCase() };
};
const userScope = context => {
    if (context.userId == null) return null;
    if (typeof context.userId !== 'string' || !context.userId.trim()) throw fail('Trusted userId must be a non-empty string.');
    return context.userId;
};
const validRP = rp => {
    if (!rp || typeof rp.rpID !== 'string' || !rp.rpID || typeof rp.rpName !== 'string' || !rp.rpName ||
        !(typeof rp.expectedOrigin === 'string' || (Array.isArray(rp.expectedOrigin) && rp.expectedOrigin.length > 0)))
        throw fail('resolveRP() must return rpID, rpName, and expectedOrigin.');
    const domainLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
    if (rp.rpID.length > 253 || isIP(rp.rpID) || !rp.rpID.split('.').every(label => domainLabel.test(label)))
        throw fail('rpID must be a domain name in canonical ASCII form.');
    const origins = Array.isArray(rp.expectedOrigin) ? rp.expectedOrigin : [rp.expectedOrigin];
    for (const origin of origins) {
        let url;
        try { url = new URL(origin); } catch { throw fail('expectedOrigin values must be valid origins.'); }
        if (url.origin !== origin || (url.protocol !== 'https:' && !(url.protocol === 'http:' && url.hostname === 'localhost')))
            throw fail('expectedOrigin must be an HTTPS origin (HTTP localhost is allowed for development).');
        if (url.hostname !== rp.rpID && !url.hostname.endsWith(`.${rp.rpID}`))
            throw fail('expectedOrigin must belong to rpID.');
    }
    return { ...rp, expectedOrigin: Array.isArray(rp.expectedOrigin) ? [...origins] : rp.expectedOrigin };
};

function descriptors(values) {
    if (!Array.isArray(values)) throw fail('Credential descriptors must be an array.');
    return values.map(value => {
        const id = decode(value?.id, 'credential descriptor ID');
        if (id.length > 1023) throw fail('Credential descriptor ID is too long.');
        return { id: value.id, type: 'public-key', ...(value.transports ? { transports: [...value.transports] } : {}) };
    });
}

/**
 * Create relying-party ceremony helpers. Challenge storage is injected so the
 * host can provide tenant-aware, expiring, atomic one-time consumption.
 */
export function createWebAuthnServer({ resolveRP, challengeStore, timeout = 60_000, now = Date.now } = {}) {
    if (typeof resolveRP !== 'function') throw fail('resolveRP(context) is required.');
    if (typeof challengeStore?.issue !== 'function' || typeof challengeStore?.consume !== 'function')
        throw fail('challengeStore.issue() and atomic challengeStore.consume() are required.');
    if (!Number.isSafeInteger(timeout) || timeout < 1_000 || timeout > 600_000)
        throw fail('timeout must be between 1000 and 600000 milliseconds.');

    async function issue(ceremony, context, createOptions, challengeContext) {
        const scope = tenantScope(context);
        const rp = validRP(await resolveRP(scope));
        const options = await createOptions(rp);
        const expiresAt = new Date(now() + timeout).toISOString();
        await challengeStore.issue({
            ceremony,
            challenge: options.challenge,
            scope,
            userId: userScope(context),
            expiresAt,
            rpID: rp.rpID,
            expectedOrigin: rp.expectedOrigin,
            challengeContext: challengeContext ?? null,
            ...(ceremony === 'registration' ? { algorithms: options.pubKeyCredParams.map(item => item.alg), userID: options.user.id, excludedCredentialIDs: options.excludeCredentials.map(item => item.id) } : { credentialIDs: options.allowCredentials?.map(item => item.id) ?? [] })
        });
        return options;
    }

    async function consume(ceremony, context, challenge, challengeContext) {
        if (typeof challenge !== 'string' || !challenge) throw fail('The ceremony challenge is required.');
        const scope = tenantScope(context);
        // This operation must atomically delete/claim one unexpired challenge.
        const userId = userScope(context);
        const entry = await challengeStore.consume({ ceremony, challenge, scope, userId, challengeContext: challengeContext ?? null, now: now() });
        if (!entry) throw fail('The challenge is missing, expired, already used, or belongs to another tenant.');
        if (entry.ceremony !== ceremony || entry.challenge !== challenge ||
            entry.scope?.organizationId !== scope.organizationId || entry.scope?.host?.toLowerCase() !== scope.host)
            throw fail('Challenge storage returned a mismatched ceremony or tenant scope.');
        if (!Object.hasOwn(entry, 'userId') || entry.userId !== userId)
            throw fail('Challenge user does not match this ceremony request.');
        if (!sameContext(entry.challengeContext, challengeContext))
            throw fail('Challenge purpose does not match this ceremony request.');
        if (!Number.isFinite(Date.parse(entry.expiresAt)) || Date.parse(entry.expiresAt) <= now())
            throw fail('Challenge storage returned an expired or invalid challenge.');
        return entry;
    }

    async function registrationOptions({ ...context } = {}, options = {}) {
        const { challengeContext, ...registration } = options;
        if (registration.attestationType != null && registration.attestationType !== 'none')
            throw fail('Only none attestation is supported by KMS.');
        const offered = registration.supportedAlgorithmIDs ?? algorithms;
        if (!Array.isArray(offered) || !offered.length || offered.some(alg => !algorithms.includes(alg)))
            throw fail('Supported credential algorithms are ES256, RS256 and Ed25519.');
        const userID = registration.userID ?? randomBytes(32);
        if (!(userID instanceof Uint8Array) || !userID.length || userID.length > 64)
            throw fail('userID must contain between 1 and 64 bytes.');
        if (typeof registration.userName !== 'string' || !registration.userName)
            throw fail('userName is required.');
        return issue('registration', context, rp => ({
            challenge: encode(randomBytes(32)),
            rp: { name: rp.rpName, id: rp.rpID },
            user: { id: encode(userID), name: registration.userName, displayName: registration.userDisplayName ?? registration.userName },
            pubKeyCredParams: [...new Set(offered)].map(alg => ({ type: 'public-key', alg })),
            timeout,
            attestation: 'none',
            excludeCredentials: descriptors(registration.excludeCredentials ?? []),
            authenticatorSelection: { residentKey: 'preferred', ...registration.authenticatorSelection, userVerification: 'required' },
            extensions: registration.extensions
        }), challengeContext);
    }

    async function verifyRegistration(input = {}) {
        const { challenge, response, challengeContext, ...context } = input;
        const entry = await consume('registration', context, challenge, challengeContext);
        if (!Array.isArray(entry.algorithms) || !entry.algorithms.length || !Array.isArray(entry.excludedCredentialIDs) || typeof entry.userID !== 'string')
            throw fail('Challenge storage did not preserve the registration policy.');
        const client = clientData(response, 'webauthn.create', challenge, entry.expectedOrigin);
        const data = registrationData(response, entry.rpID, entry.algorithms);
        if (entry.excludedCredentialIDs?.includes(data.credentialID))
            throw fail('Credential was excluded from this registration ceremony.');
        return {
            fmt: data.fmt,
            aaguid: data.aaguid,
            credentialType: 'public-key',
            credential: { id: data.credentialID, publicKey: data.publicKey, counter: data.counter, transports: response.response.transports,
                userID: entry.userID, rpID: entry.rpID, credentialDeviceType: data.credentialDeviceType },
            attestationObject: data.attestationObject,
            userVerified: true,
            credentialDeviceType: data.credentialDeviceType,
            credentialBackedUp: data.credentialBackedUp,
            origin: client.origin,
            rpID: entry.rpID,
            authenticatorExtensionResults: data.authenticatorExtensionResults
        };
    }

    async function authenticationOptions({ ...context } = {}, options = {}) {
        const { challengeContext, ...authentication } = options;
        return issue('authentication', context, rp => ({
            challenge: encode(randomBytes(32)),
            rpId: rp.rpID,
            timeout,
            userVerification: 'required',
            allowCredentials: authentication.allowCredentials == null ? undefined : descriptors(authentication.allowCredentials),
            extensions: authentication.extensions
        }), challengeContext);
    }

    async function verifyAuthentication(input = {}) {
        const { challenge, response, credential, challengeContext, ...context } = input;
        const entry = await consume('authentication', context, challenge, challengeContext);
        if (!credential || typeof credential.id !== 'string' || !(credential.publicKey instanceof Uint8Array) ||
            !Number.isSafeInteger(credential.counter) || credential.counter < 0 || credential.counter > 0xffffffff)
            throw fail('A stored credential with id, publicKey bytes, and counter is required.');
        if (!Array.isArray(entry.credentialIDs)) throw fail('Challenge storage did not preserve the authentication policy.');
        if (credential.rpID !== undefined && credential.rpID !== entry.rpID)
            throw fail('Stored credential belongs to a different RP ID.');
        const client = clientData(response, 'webauthn.get', challenge, entry.expectedOrigin);
        if (response.id !== credential.id || (entry.credentialIDs?.length && !entry.credentialIDs.includes(response.id)))
            throw fail('Authentication credential does not match the stored or allowed credential.');
        const userHandle = response.response.userHandle;
        if (entry.userId == null && (userHandle == null || credential.userID == null))
            throw fail('Discoverable authentication requires the registered user handle and a matching response userHandle.');
        if (userHandle != null) {
            if (decode(userHandle, 'user handle').length > 64 || credential.userID == null ||
                userHandle !== (typeof credential.userID === 'string' ? credential.userID : encode(credential.userID)))
                throw fail('Authentication user handle does not match.');
        }
        const authBytes = decode(response.response.authenticatorData, 'authenticatorData');
        const data = authenticatorData(authBytes, entry.rpID);
        if (credential.credentialDeviceType !== undefined && credential.credentialDeviceType !== data.credentialDeviceType)
            throw fail('Credential backup eligibility changed.');
        if ((data.counter || credential.counter) && data.counter <= credential.counter)
            throw fail('Authenticator signature counter did not advance.');
        verifySignature(credential.publicKey, decode(response.response.signature, 'signature'), authBytes, client.bytes);
        return {
            credentialID: credential.id,
            newCounter: data.counter,
            userVerified: true,
            credentialDeviceType: data.credentialDeviceType,
            credentialBackedUp: data.credentialBackedUp,
            origin: client.origin,
            rpID: entry.rpID,
            authenticatorExtensionResults: data.authenticatorExtensionResults
        };
    }

    return Object.freeze({ registrationOptions, verifyRegistration, authenticationOptions, verifyAuthentication });
}

export default createWebAuthnServer;
