const fail = message => new Error(`[CoCreateKMS:ClientKeyAccess] ${message}`);

function contextOf(input = {}) {
    if (typeof input.organizationId !== 'string' || !input.organizationId ||
        typeof input.host !== 'string' || !input.host.trim() ||
        typeof input.userId !== 'string' || !input.userId)
        throw fail('Trusted organizationId, host, and userId are required.');
    return {
        organizationId: input.organizationId,
        host: input.host.toLowerCase(),
        userId: input.userId
    };
}
function safeEnvelope(envelope) {
    const { algorithm, iv, ciphertext, tag } = envelope ?? {};
    if (![algorithm, iv, ciphertext, tag].every(value => typeof value === 'string'))
        throw fail('Client key wrapper envelope is malformed.');
    return { algorithm, iv, ciphertext, tag };
}

function versionAvailable(version) {
    if (version.status != null && !['active', 'historical', 'retired', 'revoked'].includes(version.status))
        throw fail('Client key version has an unsupported status.');
    if (version.decryptUntil != null && !Number.isFinite(Date.parse(version.decryptUntil)))
        throw fail('Client key version has an invalid decryptUntil deadline.');
    return !['retired', 'revoked'].includes(version.status) &&
        (version.decryptUntil == null || Date.parse(version.decryptUntil) > Date.now());
}
const inactive = value => value === true || (typeof value === 'string' && value.length > 0) || !!value?.on;

/** Authorize, verify an assertion, advance its counter, and return only its wrapped key. */
export function createClientKeyAccessServer({ webauthn, credentials, keys, authorize } = {}) {
    if (typeof webauthn?.verifyAuthentication !== 'function') throw fail('A configured WebAuthn server is required.');
    if (typeof credentials?.get !== 'function' || typeof credentials?.compareAndSetCounter !== 'function')
        throw fail('credentials.get() and atomic credentials.compareAndSetCounter() are required.');
    if (typeof keys?.get !== 'function') throw fail('keys.get() is required.');
    if (typeof authorize !== 'function') throw fail('authorize() is required.');

    async function authorizedCredential(context, keyId, credentialID) {
        await authorize({ api: 'kms', execute: 'kms.clientKey.acquire', key: keyId, ...context });
        const credential = await credentials.get({ credentialID, ...context });
        const revoked = inactive(credential?.revoked);
        const deleted = inactive(credential?.deleted);
        if (!credential || credential.id !== credentialID || credential.userId !== context.userId ||
            credential.organizationId !== context.organizationId || credential.host?.toLowerCase() !== context.host ||
            revoked || deleted)
            throw fail('The credential is missing, inactive, or outside the authenticated user and tenant.');
        return credential;
    }

    async function keyWrapper(context, keyId, credentialID) {
        const stored = await keys.get({ keyId, ...context });
        if (!stored || stored.id !== keyId || stored.algorithm !== 'AES-256-GCM')
            throw fail('No supported client key record exists for this tenant.');
        if (stored.organizationId !== undefined && stored.organizationId !== context.organizationId)
            throw fail('Client key record belongs to another organization.');
        if (stored.host !== undefined && stored.host.toLowerCase() !== context.host)
            throw fail('Client key record belongs to another host.');
        const version = stored.format === 1
            ? { version: 1, format: 1, wrappings: stored.wrappings }
            : stored.format === 2 && Array.isArray(stored.versions)
                ? stored.versions.find(item => item.version === stored.currentVersion)
                : null;
        if (!version || !Array.isArray(version.wrappings))
            throw fail('No supported current client key version exists for this tenant.');
        if (!versionAvailable(version) || (version.status != null && version.status !== 'active'))
            throw fail('The current client key version is no longer available.');
        const wrapper = version.wrappings.find(item => item.credentialID === credentialID);
        if (!wrapper || typeof wrapper.prfInput !== 'string' || typeof wrapper.salt !== 'string' || !wrapper.envelope || typeof wrapper.envelope !== 'object')
            throw fail('The credential is not authorized to unwrap this client key.');
        return { stored, wrapper };
    }

    async function authenticationOptions({ organizationId, host, userId, keyId, credentialID } = {}) {
        const context = contextOf({ organizationId, host, userId });
        if (typeof keyId !== 'string' || !keyId || typeof credentialID !== 'string' || !credentialID)
            throw fail('keyId and credentialID are required.');
        const credential = await authorizedCredential(context, keyId, credentialID);
        const { wrapper } = await keyWrapper(context, keyId, credentialID);
        const challengeContext = { action: 'kms.clientKey.acquire', keyId, credentialID, userId: context.userId };
        const publicKey = await webauthn.authenticationOptions(context, {
            allowCredentials: [{ id: credential.id, transports: credential.transports }],
            challengeContext
        });
        return Object.freeze({ publicKey, prfInput: wrapper.prfInput });
    }

    async function acquire({ organizationId, host, userId, keyId, credentialID, challenge, response } = {}) {
        const context = contextOf({ organizationId, host, userId });
        if (typeof keyId !== 'string' || !keyId || typeof credentialID !== 'string' || !credentialID)
            throw fail('keyId and credentialID are required.');
        if (typeof challenge !== 'string' || !challenge || !response || typeof response !== 'object')
            throw fail('A challenge and WebAuthn authentication response are required.');

        const credential = await authorizedCredential(context, keyId, credentialID);
        // Adapters may return a shared object that changes while crypto awaits.
        const expectedCounter = credential.counter;
        const challengeContext = { action: 'kms.clientKey.acquire', keyId, credentialID, userId: context.userId };

        const verified = await webauthn.verifyAuthentication({
            ...context,
            challenge,
            response,
            challengeContext,
            credential: {
                id: credential.id,
                publicKey: credential.publicKey,
                counter: expectedCounter,
                transports: credential.transports,
                credentialDeviceType: credential.credentialDeviceType,
                userID: credential.userID,
                rpID: credential.rpID
            }
        });
        if (verified?.userVerified !== true) throw fail('The assertion did not verify the user.');
        if (verified.credentialID !== credentialID)
            throw fail('The verified assertion used a different credential.');

        const counterUpdated = await credentials.compareAndSetCounter({
            credentialID,
            ...context,
            expectedCounter,
            nextCounter: verified.newCounter
        });
        if (!counterUpdated) throw fail('Credential state changed during verification; retry with a new challenge.');

        const { stored, wrapper } = await keyWrapper(context, keyId, credentialID);
        // Whitelist the response fields. KMS never sends server-side key material
        // or other credentials' wrappers over this acquisition endpoint.
        if (stored.format === 1) {
            return Object.freeze({
                id: stored.id,
                format: 1,
                algorithm: stored.algorithm,
                createdAt: stored.createdAt,
                wrappings: [{
                    credentialID: wrapper.credentialID,
                    prfInput: wrapper.prfInput,
                    salt: wrapper.salt,
                    envelope: safeEnvelope(wrapper.envelope)
                }]
            });
        }
        const versions = stored.versions.map(version => {
            const metadata = {
                version: version.version,
                format: version.format,
                createdAt: version.createdAt,
                status: version.status,
                encryptUntil: version.encryptUntil ?? null,
                decryptUntil: version.decryptUntil ?? null
            };
            if (!versionAvailable(version))
                return { ...metadata, wrappings: [] };
            const selected = version.wrappings.find(item => item.credentialID === credentialID);
            if (!selected) throw fail(`Credential does not have a wrapper for historical version ${version.version}.`);
            if (typeof selected.prfInput !== 'string' || typeof selected.salt !== 'string')
                throw fail(`Credential wrapper for version ${version.version} is malformed.`);
            return {
                ...metadata,
                wrappings: [{
                    credentialID: selected.credentialID,
                    prfInput: selected.prfInput,
                    salt: selected.salt,
                    envelope: safeEnvelope(selected.envelope)
                }]
            };
        });
        return Object.freeze({
            id: stored.id,
            format: 2,
            algorithm: stored.algorithm,
            currentVersion: stored.currentVersion,
            revision: stored.revision,
            createdAt: stored.createdAt,
            versions
        });
    }

    return Object.freeze({ authenticationOptions, acquire });
}

export default createClientKeyAccessServer;
