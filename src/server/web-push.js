import { createECDH, createCipheriv, createHmac, randomBytes } from 'node:crypto';

const encoder = new TextEncoder();
const RECORD_SIZE = 4096;
const MAX_HTTP_BODY_SIZE = 4096;
const HEADER_SIZE = 16 + 4 + 1 + 65;
const DELIMITER_SIZE = 1;
const TAG_SIZE = 16;
// Push services commonly cap the complete aes128gcm body at 4096 bytes.
// This includes the 86-byte RFC 8188 header, delimiter, and GCM tag.
const MAX_PLAINTEXT_SIZE = MAX_HTTP_BODY_SIZE - HEADER_SIZE - DELIMITER_SIZE - TAG_SIZE;
const info = (label, ...parts) => Buffer.concat([encoder.encode(label), ...parts]);
const extract = (salt, ikm) => createHmac('sha256', salt).update(ikm).digest();
function expand(prk, context) {
    // All Web Push outputs fit in the first SHA-256 expansion block.
    return createHmac('sha256', prk).update(context).update(Buffer.from([1])).digest();
}

function decode(value, name, length) {
    if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value) || value.length !== Math.ceil(length * 4 / 3))
        throw new TypeError(`Invalid Web Push ${name} encoding.`);
    const bytes = Buffer.from(value, 'base64url');
    if (bytes.toString('base64url') !== value) {
        bytes.fill(0);
        throw new TypeError(`Invalid Web Push ${name}.`);
    }
    return bytes;
}

/** RFC 8291/8188 aes128gcm payload encryption. */
export function encryptWebPush(p256dh, auth, payload) {
    if (typeof payload !== 'string' && !Buffer.isBuffer(payload) && !(payload instanceof Uint8Array))
        throw new TypeError('Web Push payload must be bytes or a string.');
    if (Buffer.byteLength(payload) > MAX_PLAINTEXT_SIZE)
        throw new RangeError('Notification payload exceeds the Web Push size limit.');
    const subscriberPublic = decode(p256dh, 'subscriber public key', 65);
    if (subscriberPublic[0] !== 4) throw new TypeError('Web Push subscriber public key must be an uncompressed P-256 point.');
    let authSecret, shared, prkKey, ikm, prk, cek, nonce, record;
    try {
        authSecret = decode(auth, 'authentication secret', 16);
        const ephemeral = createECDH('prime256v1');
        const senderPublic = ephemeral.generateKeys();
        shared = ephemeral.computeSecret(subscriberPublic);
        const salt = randomBytes(16);
        prkKey = extract(authSecret, shared);
        ikm = expand(prkKey, info('WebPush: info\0', subscriberPublic, senderPublic));
        prk = extract(salt, ikm);
        cek = expand(prk, Buffer.from('Content-Encoding: aes128gcm\0'));
        nonce = expand(prk, Buffer.from('Content-Encoding: nonce\0'));
        record = Buffer.alloc(Buffer.byteLength(payload) + DELIMITER_SIZE);
        if (typeof payload === 'string') record.write(payload);
        else record.set(payload);
        record[record.length - 1] = 2;
        const cipher = createCipheriv('aes-128-gcm', cek.subarray(0, 16), nonce.subarray(0, 12));
        const encrypted = Buffer.concat([cipher.update(record), cipher.final(), cipher.getAuthTag()]);
        const header = Buffer.alloc(HEADER_SIZE);
        salt.copy(header, 0);
        header.writeUInt32BE(RECORD_SIZE, 16);
        header[20] = senderPublic.length;
        senderPublic.copy(header, 21);
        return Buffer.concat([header, encrypted]);
    } finally {
        for (const secret of [authSecret, shared, prkKey, ikm, prk, cek, nonce, record])
            secret?.fill(0);
    }
}
