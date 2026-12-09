import { encoding } from '../core/index.js';

const copyBytes = value => value == null ? null : new Uint8Array(value.slice ? value.slice(0) : value);

function prfResults(credential) {
    const output = credential.getClientExtensionResults?.()?.prf;
    const results = output?.results;
    return {
        supported: output?.enabled === true || !!results?.first,
        first: results?.first ? copyBytes(results.first) : null,
        second: results?.second ? copyBytes(results.second) : null
    };
}

function serializeCredential(credential, ceremony) {
    const response = credential.response;
    const common = {
        id: credential.id,
        rawId: credential.rawId,
        type: credential.type,
        authenticatorAttachment: credential.authenticatorAttachment ?? null
    };
    const json = {
        ...common,
        rawId: toBase64Url(credential.rawId),
        response: {
            clientDataJSON: toBase64Url(response.clientDataJSON)
        }
    };
    if (ceremony === 'create') {
        json.response.attestationObject = toBase64Url(response.attestationObject);
        const transports = response.getTransports?.();
        if (transports?.length) json.response.transports = [...transports];
    } else {
        json.response.authenticatorData = toBase64Url(response.authenticatorData);
        json.response.signature = toBase64Url(response.signature);
        if (response.userHandle != null) json.response.userHandle = toBase64Url(response.userHandle);
    }
    // Extension outputs are deliberately omitted. In particular, PRF results
    // must remain in the browser and never travel with a server assertion.
    return json;
}

const toBase64Url = value => typeof value === 'string' ? value : encoding.base64urlEncode(value);
const decodeBase64Url = encoding.base64urlDecode;

const bufferSource = value => typeof value === 'string' ? decodeBase64Url(value) : value;
const jsonDescriptors = values => values == null || values.every(value => typeof value.id === 'string');
function creationOptions(value) {
    return {
        ...value,
        challenge: bufferSource(value.challenge),
        user: { ...value.user, id: bufferSource(value.user?.id) },
        excludeCredentials: value.excludeCredentials?.map(item => ({ ...item, id: bufferSource(item.id) }))
    };
}
function requestOptions(value) {
    return {
        ...value,
        challenge: bufferSource(value.challenge),
        allowCredentials: value.allowCredentials?.map(item => ({ ...item, id: bufferSource(item.id) }))
    };
}

function withPRF(publicKey, input) {
    if (input == null) return publicKey;
    const extensions = publicKey.extensions ?? {};
    return { ...publicKey, extensions: { ...extensions, prf: input } };
}

export function createWebAuthn({ credentials = globalThis.navigator?.credentials, PublicKeyCredential = globalThis.PublicKeyCredential, crypto = globalThis.crypto } = {}) {
    const available = () => !!(credentials?.create && credentials?.get && PublicKeyCredential) && globalThis.isSecureContext !== false;

    async function register({ publicKey, prf, signal, requirePRF = false } = {}) {
        if (!available()) throw new Error('WebAuthn is unavailable in this browser context.');
        if (!publicKey || typeof publicKey !== 'object') throw new TypeError('publicKey creation options are required.');
        const converted = typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function' && typeof publicKey.challenge === 'string' && typeof publicKey.user?.id === 'string' && jsonDescriptors(publicKey.excludeCredentials)
            ? PublicKeyCredential.parseCreationOptionsFromJSON(publicKey) : creationOptions(publicKey);
        const selection = { ...converted.authenticatorSelection, userVerification: 'required' };
        const credential = await credentials.create({ publicKey: withPRF({ ...converted, authenticatorSelection: selection }, prf), signal });
        if (!credential) throw new Error('WebAuthn credential creation was cancelled.');
        const prfOutput = prfResults(credential);
        if (requirePRF && !prfOutput.first)
            throw new Error('This credential or browser did not return a WebAuthn PRF result required by policy.');
        return { credential: serializeCredential(credential, 'create'), prf: prfOutput };
    }

    async function authenticate({ publicKey, prf, signal, requirePRF = false } = {}) {
        if (!available()) throw new Error('WebAuthn is unavailable in this browser context.');
        if (!publicKey || typeof publicKey !== 'object') throw new TypeError('publicKey request options are required.');
        const converted = typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function' && typeof publicKey.challenge === 'string' && jsonDescriptors(publicKey.allowCredentials)
            ? PublicKeyCredential.parseRequestOptionsFromJSON(publicKey) : requestOptions(publicKey);
        const credential = await credentials.get({
            publicKey: withPRF({ ...converted, userVerification: 'required' }, prf),
            signal
        });
        if (!credential) throw new Error('WebAuthn authentication was cancelled.');
        const prfOutput = prfResults(credential);
        if (requirePRF && !prfOutput.first)
            throw new Error('This credential or browser did not return a WebAuthn PRF result required by policy.');
        return {
            credential: serializeCredential(credential, 'get'),
            prf: prfOutput
        };
    }

    async function deriveLocalPRF({ rpID, credentialID, prfInput, signal } = {}) {
        if (!available()) throw new Error('WebAuthn is unavailable in this browser context.');
        if (typeof rpID !== 'string' || !rpID || typeof credentialID !== 'string' || !credentialID)
            throw new TypeError('rpID and credentialID are required for local PRF evaluation.');
        const input = prfInput instanceof Uint8Array ? prfInput : prfInput instanceof ArrayBuffer ? new Uint8Array(prfInput) : null;
        if (!input || input.byteLength !== 32) throw new TypeError('A 32-byte PRF input is required.');
        const challenge = crypto?.getRandomValues?.(new Uint8Array(32));
        if (!challenge) throw new Error('Secure random generation is unavailable.');
        const assertion = await credentials.get({ publicKey: {
            challenge,
            rpId: rpID,
            allowCredentials: [{ type: 'public-key', id: decodeBase64Url(credentialID) }],
            userVerification: 'required',
            extensions: { prf: { eval: { first: input } } }
        }, signal });
        if (!assertion) throw new Error('WebAuthn local PRF evaluation was cancelled.');
        if (assertion.id !== credentialID) throw new Error('The browser returned a different credential for local PRF evaluation.');
        const output = prfResults(assertion);
        if (!output.first) throw new Error('This credential or browser did not return a WebAuthn PRF result.');
        return Object.freeze({ credentialID: assertion.id, prfOutput: output.first });
    }

    return Object.freeze({ available, register, authenticate, deriveLocalPRF });
}

export default createWebAuthn;
