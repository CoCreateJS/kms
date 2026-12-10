import assert from 'node:assert/strict';
import test from 'node:test';
import crypto, { createECDH, createHmac, createDecipheriv } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { encryptWebPush, validateWebPushPayload } from '../src/server/web-push.js';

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

test('RFC 8291 Section 5 encryption matches the published body', t => {
    const bytes = value => Buffer.from(value, 'base64url');
    const senderPrivate = bytes('yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw');
    const receiverPrivate = bytes('q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94');
    const receiverPublic = 'BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4';
    const auth = 'BTBZMqHH6r4Tts7J_aSIgg';
    const payload = bytes('V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24');
    const expected = Buffer.concat([bytes('DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8'),
        bytes('8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ')]);
    const keys = t.mock.method(Object.getPrototypeOf(createECDH('prime256v1')), 'generateKeys', function () {
        this.setPrivateKey(senderPrivate);
        return this.getPublicKey();
    });
    const salt = t.mock.method(crypto, 'randomBytes', size => {
        assert.equal(size, 16);
        return bytes('DGv6ra1nlYgDCS1FRnbzlw');
    });
    syncBuiltinESMExports();
    try {
        assert.deepEqual(encryptWebPush(receiverPublic, auth, payload), expected);
        assert.deepEqual(decrypt(expected, receiverPrivate, bytes(auth)), payload);
    } finally {
        keys.mock.restore();
        salt.mock.restore();
        syncBuiltinESMExports();
    }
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
    assert.throws(() => encryptWebPush(key, auth + '=', 'x'), /authentication secret/);
    assert.throws(() => encryptWebPush(key, auth.slice(0, -1) + 'B', 'x'), /authentication secret/);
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
    const unicode = 'é'.repeat(1996) + 'x';
    assert.equal(validateWebPushPayload(unicode), 3993);
    assert.equal(encryptWebPush(key, auth.toString('base64url'), unicode).length, 4096);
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
