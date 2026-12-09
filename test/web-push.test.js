import assert from 'node:assert/strict';
import test from 'node:test';
import { createECDH, createHmac, createDecipheriv } from 'node:crypto';
import { encryptWebPush } from '../src/server/web-push.js';

const expand = (prk, info, size) => {
    let t = Buffer.alloc(0), result = Buffer.alloc(0);
    for (let i = 1; result.length < size; i++) {
        t = createHmac('sha256', prk).update(t).update(info).update(Buffer.from([i])).digest();
        result = Buffer.concat([result, t]);
    }
    return result.subarray(0, size);
};
function decrypt(record, receiverPrivate, auth) {
    const salt = record.subarray(0, 16), rs = record.readUInt32BE(16), keyLength = record[20];
    assert.equal(rs, 4096);
    const senderPublic = record.subarray(21, 21 + keyLength);
    const ciphertext = record.subarray(21 + keyLength);
    const receiver = createECDH('prime256v1');
    receiver.setPrivateKey(receiverPrivate);
    const receiverPublic = receiver.getPublicKey(undefined, 'uncompressed');
    const shared = receiver.computeSecret(senderPublic);
    const prk = createHmac('sha256', auth).update(shared).digest();
    const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0'), receiverPublic, senderPublic]);
    const ikm = expand(prk, keyInfo, 32);
    const contentPrk = createHmac('sha256', salt).update(ikm).digest();
    const cek = expand(contentPrk, Buffer.from('Content-Encoding: aes128gcm\0'), 16);
    const nonce = expand(contentPrk, Buffer.from('Content-Encoding: nonce\0'), 12);
    const decipher = createDecipheriv('aes-128-gcm', cek, nonce);
    decipher.setAuthTag(ciphertext.subarray(-16));
    const plain = Buffer.concat([decipher.update(ciphertext.subarray(0, -16)), decipher.final()]);
    assert.equal(plain.at(-1), 2);
    return plain.subarray(0, -1);
}

test('RFC 8291/8188 record decrypts independently and has expected aes128gcm framing', () => {
    const receiver = createECDH('prime256v1'); receiver.generateKeys();
    const auth = Buffer.alloc(16, 0x31);
    const payload = Buffer.from('Hello, 🌍');
    const record = encryptWebPush(receiver.getPublicKey(undefined, 'uncompressed').toString('base64url'), auth.toString('base64url'), payload);
    assert.equal(record.subarray(0, 16).length, 16);
    assert.equal(record.readUInt32BE(16), 4096);
    assert.equal(record[20], 65);
    assert.deepEqual(decrypt(record, receiver.getPrivateKey(), auth), payload);
});

test('fresh salts and ephemeral sender keys are generated per encryption', () => {
    const receiver = createECDH('prime256v1'); receiver.generateKeys();
    const key = receiver.getPublicKey(undefined, 'uncompressed').toString('base64url');
    const auth = Buffer.alloc(16, 7).toString('base64url');
    const a = encryptWebPush(key, auth, 'payload'), b = encryptWebPush(key, auth, 'payload');
    assert.notDeepEqual(a.subarray(0, 16), b.subarray(0, 16));
    assert.notDeepEqual(a.subarray(21, 86), b.subarray(21, 86));
});

test('rejects malformed subscription key encodings, points and oversize payloads', () => {
    const receiver = createECDH('prime256v1'); receiver.generateKeys();
    const key = receiver.getPublicKey(undefined, 'uncompressed').toString('base64url');
    const auth = Buffer.alloc(16).toString('base64url');
    assert.throws(() => encryptWebPush('bad*', auth, 'x'), /encoding/);
    assert.throws(() => encryptWebPush(key, 'AA', 'x'), /authentication secret/);
    assert.throws(() => encryptWebPush(Buffer.alloc(65).toString('base64url'), auth, 'x'));
    assert.throws(() => encryptWebPush(key, auth, Buffer.alloc(3994)), /size limit/);
    assert.doesNotThrow(() => encryptWebPush(key, auth, Buffer.alloc(3993)));
});

test('HTTP body limit includes the header, delimiter and tag', () => {
    const receiver = createECDH('prime256v1');
    const key = receiver.generateKeys().toString('base64url');
    const auth = Buffer.alloc(16, 9);
    const payload = Buffer.alloc(3993, 42);
    const encrypted = encryptWebPush(key, auth.toString('base64url'), payload);
    assert.equal(encrypted.length, 4096);
    assert.equal(encrypted.length - 86, 4010);
    assert.deepEqual(payload, Buffer.alloc(3993, 42));
    assert.deepEqual(decrypt(encrypted, receiver.getPrivateKey(), auth), payload);
    assert.throws(() => encryptWebPush(key, auth.toString('base64url'), 'é'.repeat(1997)), /size limit/);
});

test('clears owned buffers after encryption and after ECDH fails', t => {
    const receiver = createECDH('prime256v1');
    const key = receiver.generateKeys().toString('base64url');
    const invalidPoint = Buffer.alloc(65);
    invalidPoint[0] = 4;
    const auth = Buffer.alloc(16, 137);
    const payload = Buffer.from('owned record test');
    const fill = Buffer.prototype.fill;
    const cleared = [];
    t.mock.method(Buffer.prototype, 'fill', function (value, ...args) {
        if (value === 0 && (this.equals(auth) ||
            (this.length === payload.length + 1 && this.subarray(0, -1).equals(payload) && this.at(-1) === 2)))
            cleared.push(this);
        return fill.call(this, value, ...args);
    });
    const body = encryptWebPush(key, auth.toString('base64url'), payload);
    assert.deepEqual(cleared.map(buffer => buffer.length).sort(), [16, payload.length + 1].sort());
    assert.throws(() => encryptWebPush(invalidPoint.toString('base64url'), auth.toString('base64url'), payload),
        { code: 'ERR_CRYPTO_ECDH_INVALID_PUBLIC_KEY' });
    assert.equal(cleared.length, 3);
    assert.ok(cleared.every(buffer => buffer.every(byte => byte === 0)));
    assert.deepEqual(decrypt(body, receiver.getPrivateKey(), auth), payload);
});
