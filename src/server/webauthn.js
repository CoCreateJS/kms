import {
    generateAuthenticationOptions,
    generateRegistrationOptions,
    verifyAuthenticationResponse,
    verifyRegistrationResponse
} from '@simplewebauthn/server';

const fail = message => new Error(`[CoCreateKMS:WebAuthn] ${message}`);
const canonical = value => value && typeof value === 'object'
    ? Array.isArray(value) ? value.map(canonical) : Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]))
    : value;
const contextKey = value => value == null ? null : JSON.stringify(canonical(value));
const tenantScope = ({ organization_id, host } = {}) => {
    if (typeof organization_id !== 'string' || !organization_id || typeof host !== 'string' || !host)
        throw fail('Trusted organization_id and host are required.');
    return { organization_id, host: host.toLowerCase() };
};
const validRP = rp => {
    if (!rp || typeof rp.rpID !== 'string' || !rp.rpID || typeof rp.rpName !== 'string' || !rp.rpName ||
        !(typeof rp.expectedOrigin === 'string' || (Array.isArray(rp.expectedOrigin) && rp.expectedOrigin.length > 0)))
        throw fail('resolveRP() must return rpID, rpName, and expectedOrigin.');
    if (rp.rpID.includes('://') || rp.rpID.includes('/')) throw fail('rpID must be a domain name, not a URL.');
    const origins = Array.isArray(rp.expectedOrigin) ? rp.expectedOrigin : [rp.expectedOrigin];
    for (const origin of origins) {
        let url;
        try { url = new URL(origin); } catch { throw fail('expectedOrigin values must be valid origins.'); }
        if (url.origin !== origin || (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))))
            throw fail('expectedOrigin must be an HTTPS origin (HTTP localhost is allowed for development).');
    }
    return rp;
};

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
            expiresAt,
            rpID: rp.rpID,
            expectedOrigin: rp.expectedOrigin,
            challengeContext: challengeContext ?? null
        });
        return options;
    }

    async function consume(ceremony, context, challenge, challengeContext) {
        if (typeof challenge !== 'string' || !challenge) throw fail('The ceremony challenge is required.');
        const scope = tenantScope(context);
        // This operation must atomically delete/claim one unexpired challenge.
        const entry = await challengeStore.consume({ ceremony, challenge, scope, challengeContext: challengeContext ?? null, now: now() });
        if (!entry) throw fail('The challenge is missing, expired, already used, or belongs to another tenant.');
        if (entry.ceremony !== ceremony || entry.challenge !== challenge ||
            entry.scope?.organization_id !== scope.organization_id || entry.scope?.host?.toLowerCase() !== scope.host)
            throw fail('Challenge storage returned a mismatched ceremony or tenant scope.');
        if (contextKey(entry.challengeContext) !== contextKey(challengeContext))
            throw fail('Challenge purpose does not match this ceremony request.');
        if (!Number.isFinite(Date.parse(entry.expiresAt)) || Date.parse(entry.expiresAt) <= now())
            throw fail('Challenge storage returned an expired or invalid challenge.');
        return entry;
    }

    async function registrationOptions({ ...context } = {}, options = {}) {
        const { challengeContext, ...registration } = options;
        return issue('registration', context, rp => generateRegistrationOptions({
            rpName: rp.rpName,
            rpID: rp.rpID,
            userName: registration.userName,
            userID: registration.userID,
            userDisplayName: registration.userDisplayName,
            timeout,
            attestationType: registration.attestationType ?? 'none',
            excludeCredentials: registration.excludeCredentials ?? [],
            authenticatorSelection: { ...registration.authenticatorSelection, userVerification: 'required' },
            extensions: registration.extensions,
            supportedAlgorithmIDs: registration.supportedAlgorithmIDs
        }), challengeContext);
    }

    async function verifyRegistration(input = {}) {
        const { challenge, response, challengeContext, ...context } = input;
        const entry = await consume('registration', context, challenge, challengeContext);
        const result = await verifyRegistrationResponse({
            response,
            expectedChallenge: challenge,
            expectedOrigin: entry.expectedOrigin,
            expectedRPID: entry.rpID,
            requireUserPresence: true,
            requireUserVerification: true
        });
        if (!result.verified) throw fail('Registration response could not be verified.');
        return result.registrationInfo;
    }

    async function authenticationOptions({ ...context } = {}, options = {}) {
        const { challengeContext, ...authentication } = options;
        return issue('authentication', context, rp => generateAuthenticationOptions({
            rpID: rp.rpID,
            timeout,
            userVerification: 'required',
            allowCredentials: authentication.allowCredentials,
            extensions: authentication.extensions
        }), challengeContext);
    }

    async function verifyAuthentication(input = {}) {
        const { challenge, response, credential, challengeContext, ...context } = input;
        const entry = await consume('authentication', context, challenge, challengeContext);
        if (!credential || typeof credential.id !== 'string' || !(credential.publicKey instanceof Uint8Array) ||
            !Number.isSafeInteger(credential.counter))
            throw fail('A stored credential with id, publicKey bytes, and counter is required.');
        const result = await verifyAuthenticationResponse({
            response,
            expectedChallenge: challenge,
            expectedOrigin: entry.expectedOrigin,
            expectedRPID: entry.rpID,
            credential,
            requireUserVerification: true
        });
        if (!result.verified || !result.authenticationInfo.userVerified)
            throw fail('Authentication response or user verification failed.');
        return result.authenticationInfo;
    }

    return Object.freeze({ registrationOptions, verifyRegistration, authenticationOptions, verifyAuthentication });
}

export default createWebAuthnServer;
