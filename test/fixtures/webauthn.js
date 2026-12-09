import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { encoding } from '../../src/core/index.js';

export const encode = encoding.base64urlEncode;
export const decode = encoding.base64urlDecode;
export const digest = value => createHash('sha256').update(value).digest();
export const concat = (...values) => Buffer.concat(values.map(value => Buffer.from(value)));
// Fixture encoder only; production has no general-purpose CBOR encoder.
export function cbor(value) {
    const header = (major, length) => length < 24 ? Buffer.from([major * 32 + length])
        : length < 256 ? Buffer.from([major * 32 + 24, length])
        : Buffer.from([major * 32 + 25, length >> 8, length & 255]);
    if (Number.isInteger(value)) return header(value < 0 ? 1 : 0, value < 0 ? -1 - value : value);
    if (typeof value === 'string') { const bytes = Buffer.from(value); return concat(header(3, bytes.length), bytes); }
    if (value instanceof Uint8Array) return concat(header(2, value.length), value);
    if (value instanceof Map) return concat(header(5, value.size), ...[...value].flatMap(([key, val]) => [cbor(key), cbor(val)]));
    if (value === true || value === false) return Buffer.from([value ? 245 : 244]);
    throw new Error('Unsupported fixture value');
}
export function authenticator(alg = -7) {
    const { privateKey, publicKey } = alg === -7 ? generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
        : alg === -8 ? generateKeyPairSync('ed25519') : generateKeyPairSync('rsa', { modulusLength: 2048 });
    const jwk = publicKey.export({ format: 'jwk' });
    const fields = alg === -7 ? [[1, 2], [3, alg], [-1, 1], [-2, decode(jwk.x)], [-3, decode(jwk.y)]]
        : alg === -8 ? [[1, 1], [3, alg], [-1, 6], [-2, decode(jwk.x)]]
            : [[1, 3], [3, alg], [-1, decode(jwk.n)], [-2, decode(jwk.e)]];
    const cose = cbor(new Map(fields));
    const id = encode(Buffer.from('test credential'));
    function authData({ registration = false, flags = registration ? 69 : 5, counter = 0, rpID = 'example.test', key = cose, extensions } = {}) {
        const count = Buffer.alloc(4); count.writeUInt32BE(counter);
        const credentialID = decode(id), length = Buffer.alloc(2); length.writeUInt16BE(credentialID.length);
        return concat(digest(rpID), [flags], count,
            ...(registration ? [Buffer.alloc(16), length, credentialID, key] : []),
            ...(extensions ? [extensions] : []));
    }
    function response(challenge, { registration = false, origin = 'https://app.example.test', client = {}, fmt = 'none', attStmt = new Map(), data, ...options } = {}) {
        const clientBytes = Buffer.from(JSON.stringify({ type: registration ? 'webauthn.create' : 'webauthn.get', challenge, origin, crossOrigin: false, ...client }));
        const authBytes = data ?? authData({ registration, ...options });
        const signature = sign(alg === -8 ? null : 'sha256', concat(authBytes, digest(clientBytes)), privateKey);
        return {
            id, rawId: id, type: 'public-key',
            response: {
                clientDataJSON: encode(clientBytes),
                ...(registration ? { attestationObject: encode(cbor(new Map([['fmt', fmt], ['attStmt', attStmt], ['authData', authBytes]]))), transports: ['internal'] }
                    : { authenticatorData: encode(authBytes), signature: encode(signature), userHandle: null })
            }
        };
    }
    return { id, cose, fields, privateKey, publicKey, authData, response };
}
