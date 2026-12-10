// WebAuthn wire-format processing only. This is not an application serializer.
import { createHash, createPublicKey, verify, constants, timingSafeEqual } from 'node:crypto';
import { encoding } from '../core/index.js';

const fail = message => new Error(`[CoCreateKMS:WebAuthn] ${message}`);
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const clientUTF8 = new TextDecoder('utf-8', { fatal: true });
const maximum = 1024 * 1024;
export const algorithms = Object.freeze([-7, -257, -8]);
const hash = bytes => createHash('sha256').update(bytes).digest();
const equal = (a, b) => a.length === b.length && timingSafeEqual(a, b);
export const encode = encoding.base64urlEncode;
export function decode(value, label) {
    if (typeof value !== 'string' || !value || value.length > Math.ceil(maximum * 4 / 3))
        throw fail(`Invalid ${label}.`);
    try { return encoding.base64urlDecode(value); }
    catch { throw fail(`Invalid ${label} encoding.`); }
}

// CTAP uses definite-length CBOR. Bound all input, recursion and allocation;
// reject ambiguous maps, tags, indefinite lengths and trailing bytes. Only the
// attestation envelope, COSE credential key and authenticator extensions use it.
function item(bytes, start = 0, canonicalKey = false) {
    if (!(bytes instanceof Uint8Array) || bytes.length > maximum) throw fail('Invalid WebAuthn binary data.');
    let offset = start, nodes = 0;
    const take = size => {
        if (!Number.isSafeInteger(size) || size < 0 || offset + size > bytes.length) throw fail('Truncated WebAuthn binary data.');
        const value = bytes.subarray(offset, offset + size);
        offset += size;
        return value;
    };
    function read(depth) {
        if (depth > 16 || ++nodes > 4096) throw fail('WebAuthn binary data exceeds parsing limits.');
        const initial = take(1)[0], major = initial >> 5, additional = initial & 31;
        if (major === 7) {
            if (additional === 20) return false;
            if (additional === 21) return true;
            if (additional === 22) return null;
            // Extension values can contain floating-point numbers.
            if (additional === 25) {
                const raw = take(2), n = raw[0] * 256 + raw[1], e = (n >> 10) & 31, f = n & 1023;
                return (n & 32768 ? -1 : 1) * (e === 31 ? (f ? NaN : Infinity) : e ? (1 + f / 1024) * 2 ** (e - 15) : f * 2 ** -24);
            }
            if (additional === 26 || additional === 27) {
                const raw = take(additional === 26 ? 4 : 8), view = new DataView(raw.buffer, raw.byteOffset, raw.length);
                return additional === 26 ? view.getFloat32(0) : view.getFloat64(0);
            }
            throw fail('Unsupported WebAuthn CBOR value.');
        }
        let size;
        if (additional < 24) size = additional;
        else if (additional <= 27) {
            size = 0;
            for (const byte of take(2 ** (additional - 24))) size = size * 256 + byte;
            if (!Number.isSafeInteger(size)) throw fail('WebAuthn CBOR integer is too large.');
            if (canonicalKey && size < [24, 256, 65536, 4294967296][additional - 24])
                throw fail('Non-minimal COSE key encoding.');
        } else throw fail('Indefinite WebAuthn CBOR is unsupported.');
        if (major === 0) return size;
        if (major === 1) {
            if (size === Number.MAX_SAFE_INTEGER) throw fail('WebAuthn CBOR integer is too large.');
            return -1 - size;
        }
        if (major === 2) return take(size);
        if (major === 3) return utf8.decode(take(size));
        if ((major === 4 || major === 5) && size <= 4096) {
            if (major === 4) return Array.from({ length: size }, () => read(depth + 1));
            const result = new Map();
            for (let i = 0; i < size; i++) {
                const key = read(depth + 1);
                if (!(typeof key === 'string' || Number.isSafeInteger(key)) || result.has(key))
                    throw fail('Invalid or duplicate WebAuthn CBOR map key.');
                result.set(key, read(depth + 1));
            }
            return result;
        }
        throw fail('Unsupported WebAuthn CBOR value.');
    }
    const value = read(0);
    return { value, end: offset };
}
function complete(bytes) {
    const { value, end } = item(bytes);
    if (end !== bytes.length) throw fail('Unexpected trailing WebAuthn binary data.');
    return value;
}
function map(value, label) {
    if (!(value instanceof Map)) throw fail(`Invalid ${label}.`);
    return value;
}

export function credentialKey(bytes) {
    return importCredentialKey(map(complete(bytes), 'COSE credential key'));
}

function importCredentialKey(cose, registration = false) {
    const kty = cose.get(1), alg = cose.get(3);
    const field = (label, length) => {
        const value = cose.get(label);
        if (!(value instanceof Uint8Array) || (length && value.length !== length)) throw fail('Invalid COSE key parameters.');
        return value;
    };
    if (cose.has(-4) || (kty === 3 && [...cose.keys()].some(label => typeof label === 'number' && label < -2)))
        throw fail('A credential must contain only a public key.');
    const labels = kty === 2 ? [1, 3, -1, -2, -3] : [1, 3, -1, -2];
    if (registration && (cose.size !== labels.length || [...cose.keys()].some((label, index) => label !== labels[index])))
        throw fail('COSE credential key must contain the required labels in canonical order.');
    let jwk;
    if (kty === 2 && alg === -7 && cose.get(-1) === 1)
        jwk = { kty: 'EC', crv: 'P-256', x: encode(field(-2, 32)), y: encode(field(-3, 32)) };
    else if (kty === 1 && alg === -8 && cose.get(-1) === 6)
        jwk = { kty: 'OKP', crv: 'Ed25519', x: encode(field(-2, 32)) };
    else if (kty === 3 && alg === -257) {
        const n = field(-1), e = field(-2);
        if (n.length < 256 || n.length > 1024 || !n[0] || !(n[n.length - 1] & 1) ||
            !e.length || e.length > 4 || !e[0]) throw fail('Invalid RSA credential parameters.');
        const exponent = e.reduce((value, byte) => value * 256 + byte, 0);
        if (exponent < 3 || !(exponent & 1) || (n.length === 256 && !(n[0] & 128)))
            throw fail('RSA credential must have at least 2048 bits and an odd exponent.');
        jwk = { kty: 'RSA', n: encode(n), e: encode(e) };
    } else throw fail('Unsupported credential algorithm or COSE key type.');
    const key = createPublicKey({ key: jwk, format: 'jwk' });
    return { key, alg };
}

export function clientData(response, type, challenge, expectedOrigin) {
    if (!response?.id) throw fail('Missing credential ID.');
    if (response.type !== 'public-key') throw fail('Expected a public-key credential.');
    const id = decode(response.id, 'credential ID');
    if (id.length > 1023 || !equal(id, decode(response.rawId, 'raw credential ID')))
        throw fail('Credential ID and rawId do not match.');
    const bytes = decode(response.response?.clientDataJSON, 'clientDataJSON');
    let data;
    try { data = JSON.parse(clientUTF8.decode(bytes)); } catch { throw fail('Invalid clientDataJSON.'); }
    if (data?.type !== type || data.challenge !== challenge) throw fail('Client data ceremony or challenge does not match.');
    const origins = Array.isArray(expectedOrigin) ? expectedOrigin : [expectedOrigin];
    if (!origins.includes(data.origin)) throw fail('Client data origin does not match.');
    // Cross-origin ceremonies require a separate embedding-origin policy.
    if ((data.crossOrigin !== undefined && data.crossOrigin !== false) || data.topOrigin !== undefined)
        throw fail('Cross-origin WebAuthn ceremonies are not allowed.');
    if (data.tokenBinding !== undefined && (data.tokenBinding?.status !== 'supported' ||
        data.tokenBinding.id !== undefined)) throw fail('Token binding is unsupported.');
    return { bytes, origin: data.origin };
}

export function authenticatorData(bytes, rpID, registration = false, allowedAlgorithms) {
    if (!(bytes instanceof Uint8Array) || bytes.length < 37 || bytes.length > maximum)
        throw fail('Invalid authenticator data.');
    if (!equal(bytes.subarray(0, 32), hash(rpID))) throw fail('RP ID hash does not match.');
    const flags = bytes[32];
    if (!(flags & 1) || !(flags & 4)) throw fail('User presence and verification are required.');
    const backupEligible = !!(flags & 8), credentialBackedUp = !!(flags & 16);
    if (credentialBackedUp && !backupEligible) throw fail('Invalid credential backup flags.');
    const counter = new DataView(bytes.buffer, bytes.byteOffset + 33, 4).getUint32(0);
    let offset = 37, credentialID, publicKey, aaguid;
    if (!!(flags & 64) !== registration) throw fail('Unexpected attested credential data flag.');
    if (registration) {
        if (bytes.length < 55) throw fail('Truncated attested credential data.');
        aaguid = encoding.hexEncode(bytes.subarray(37, 53)).replace(/^(........)(....)(....)(....)(............)$/, '$1-$2-$3-$4-$5');
        const length = bytes[53] * 256 + bytes[54];
        if (!length || length > 1023 || 55 + length >= bytes.length) throw fail('Invalid attested credential ID.');
        credentialID = encode(bytes.subarray(55, 55 + length));
        offset = 55 + length;
        const parsed = item(bytes, offset, true);
        const cose = map(parsed.value, 'COSE credential key');
        if (!allowedAlgorithms?.includes(cose.get(3))) throw fail('Credential algorithm was not offered for this ceremony.');
        importCredentialKey(cose, true);
        publicKey = bytes.slice(offset, parsed.end);
        offset = parsed.end;
    }
    let extensions;
    if (flags & 128) {
        const parsed = item(bytes, offset);
        extensions = map(parsed.value, 'authenticator extensions');
        if ([...extensions.keys()].some(key => typeof key !== 'string'))
            throw fail('Authenticator extension identifiers must be text.');
        offset = parsed.end;
    }
    if (offset !== bytes.length) throw fail('Unexpected trailing authenticator data.');
    return { counter, credentialID, publicKey, aaguid, backupEligible, credentialBackedUp,
        credentialDeviceType: backupEligible ? 'multiDevice' : 'singleDevice',
        authenticatorExtensionResults: extensions ? Object.fromEntries(extensions) : undefined };
}

export function registrationData(response, rpID, allowedAlgorithms) {
    const attestationObject = decode(response.response?.attestationObject, 'attestationObject');
    const envelope = map(complete(attestationObject), 'attestation object');
    const fmt = envelope.get('fmt'), statement = map(envelope.get('attStmt'), 'attestation statement');
    // Passkeys use privacy-preserving none attestation. Never silently treat a
    // signed attestation as none or claim certificate/provenance verification.
    if (fmt !== 'none' || statement.size) throw fail('Only none attestation is supported by KMS.');
    const data = authenticatorData(envelope.get('authData'), rpID, true, allowedAlgorithms);
    if (data.credentialID !== response.id) throw fail('Attested credential ID does not match.');
    return { ...data, fmt, attestationObject };
}

export function verifySignature(publicKey, signature, authenticatorBytes, clientBytes) {
    const { key, alg } = credentialKey(publicKey);
    const signed = Buffer.concat([authenticatorBytes, hash(clientBytes)]);
    const options = alg === -257 ? { key, padding: constants.RSA_PKCS1_PADDING } : key;
    if (!verify(alg === -8 ? null : 'sha256', signed, options, signature)) throw fail('Authentication signature is invalid.');
}
