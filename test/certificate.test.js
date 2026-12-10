import assert from "node:assert/strict";
import { createPublicKey, generateKeyPairSync, verify, X509Certificate } from "node:crypto";
import test from "node:test";
import { createCSR, createSelfSignedCertificate, derLength, derOID, derSetOf, derTag } from "../src/node-kms.js";

function elements(bytes) {
    const result = [];
    for (let offset = 0; offset < bytes.length;) {
        const start = offset;
        const tag = bytes[offset++];
        let length = bytes[offset++];
        if (length > 127) {
            const count = length - 128;
            length = bytes.readUIntBE(offset, count);
            offset += count;
        }
        const end = offset + length;
        assert.ok(end <= bytes.length);
        result.push({ tag, content: bytes.subarray(offset, end), raw: bytes.subarray(start, end) });
        offset = end;
    }
    return result;
}

test("DER primitives use canonical lengths, OIDs and SET OF ordering", () => {
    for (const [length, hex] of [
        [127, "7f"], [128, "8180"], [255, "81ff"], [256, "820100"],
        [65535, "82ffff"], [65536, "83010000"],
        [16777215, "83ffffff"], [16777216, "8401000000"],
        [2 ** 32, "850100000000"]
    ]) assert.equal(derLength(length).toString("hex"), hex);
    assert.equal(derTag(4, Buffer.alloc(16777216)).subarray(0, 6).toString("hex"), "048401000000");
    assert.equal(derOID("2.48.4294967296.9223372036854775808").toString("hex"),
        "06118100908080800081808080808080808000");
    for (const oid of ["1", "3.0", "1.40", "2.-1", "2.01", "2.1\n", "2.1e4"]) {
        assert.throws(() => derOID(oid), /OID|identifier/);
    }
    assert.throws(() => derTag(0x1f, Buffer.alloc(0)), /tag/);
    assert.throws(() => derLength(-1), /length/);
    assert.throws(() => derLength(2 ** 53), /length/);
    const values = [Buffer.from("020102", "hex"), Buffer.from("020101", "hex")];
    assert.equal(derSetOf(values).toString("hex"), "3106020101020102");
    assert.equal(values[0].toString("hex"), "020102");
});

const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey;
const identities = ["*.Bücher.example.", "192.0.2.1", "[::FFFF:192.0.2.1]"];

test("PKCS#10 signs the correct DER and requests normalized DNS and binary IP SANs", () => {
    for (const [key, algorithmHex] of [
        [rsa, "300d06092a864886f70d01010b0500"],
        [ec, "300a06082a8648ce3d040302"]
    ]) {
        const [body, algorithm, signature] = elements(elements(Buffer.from(createCSR(key, identities), "base64url"))[0].content);
        assert.equal(algorithm.raw.toString("hex"), algorithmHex);
        assert.equal(signature.content[0], 0);
        assert.ok(verify("sha256", body.raw, createPublicKey(key), signature.content.subarray(1)));
        const [, , , attributes] = elements(body.content);
        assert.equal(attributes.tag, 0xa0);
        const [requestOID, values] = elements(elements(attributes.content)[0].content);
        assert.deepEqual(requestOID.raw, derOID("1.2.840.113549.1.9.14"));
        const [extension] = elements(elements(values.content)[0].content);
        const [sanOID, octets] = elements(extension.content);
        assert.deepEqual(sanOID.raw, derOID("2.5.29.17"));
        const [dns, ipv4, ipv6] = elements(elements(octets.content)[0].content);
        assert.deepEqual([dns.tag, ipv4.tag, ipv6.tag], [0x82, 0x87, 0x87]);
        assert.equal(dns.content.toString(), "*.xn--bcher-kva.example");
        assert.equal(ipv4.content.toString("hex"), "c0000201");
        assert.equal(ipv6.content.toString("hex"), "00000000000000000000ffffc0000201");
    }
});

test("certificate and CSR reject unsupported keys and invalid identities", () => {
    const ed = generateKeyPairSync("ed25519").privateKey;
    for (const generate of [createCSR, createSelfSignedCertificate]) {
        assert.throws(() => generate(ed, identities), /RSA or EC/);
        assert.throws(() => generate(createPublicKey(rsa), identities), /private/);
        for (const host of ["foo.*.example", "www..example", "-a.example", "bad_name", "256.0.0.1",
            "https://example.test", "example.test:443", "::1%eth0", "*.127.0.0.1", "x".repeat(64), ""]) {
            assert.throws(() => generate(ec, [host]), /identity/);
        }
        assert.throws(() => generate(ec, "example.test"), /identity/);
    }
});

test("native X.509 certificates verify and encode the 2049 to 2050 validity boundary", () => {
    const notBefore = new Date("2049-12-31T23:59:59Z");
    const notAfter = new Date("2050-01-01T00:00:00Z");
    for (const key of [rsa, ec]) {
        const pem = createSelfSignedCertificate(key, identities, { notBefore, notAfter });
        assert.match(pem, /^-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/]{64}\n)*[A-Za-z0-9+/=]{1,64}\n-----END CERTIFICATE-----\n$/);
        const certificate = new X509Certificate(pem);
        assert.ok(certificate.verify(certificate.publicKey));
        assert.ok(certificate.checkPrivateKey(key));
        assert.ok(certificate.checkHost("www.xn--bcher-kva.example"));
        assert.equal(certificate.checkHost("a.b.xn--bcher-kva.example", { multiLabelWildcards: false }), undefined);
        assert.ok(certificate.checkIP("192.0.2.1"));
        assert.ok(certificate.checkIP("::ffff:192.0.2.1"));
        assert.equal(certificate.ca, false);
        assert.deepEqual(certificate.keyUsage, ["1.3.6.1.5.5.7.3.1"]);
        assert.equal(Date.parse(certificate.validFrom), +notBefore);
        assert.equal(Date.parse(certificate.validTo), +notAfter);

        const [body, outerAlgorithm] = elements(elements(certificate.raw)[0].content);
        const [, serial, innerAlgorithm, , validity, , , extensions] = elements(body.content);
        assert.deepEqual(innerAlgorithm.raw, outerAlgorithm.raw);
        assert.ok(serial.content.length <= 20 && serial.content[0] < 128);
        assert.ok(serial.content.some(byte => byte > 0));
        if (serial.content[0] === 0) assert.ok(serial.content[1] >= 128);
        const [utc, generalized] = elements(validity.content);
        assert.equal(utc.raw.toString("hex"), "170d3439313233313233353935395a");
        assert.equal(generalized.tag, 0x18);
        assert.equal(generalized.content.toString(), "20500101000000Z");
        const [, keyUsage] = elements(elements(extensions.content)[0].content);
        const [oid, critical, value] = elements(keyUsage.content);
        assert.deepEqual(oid.raw, derOID("2.5.29.15"));
        assert.equal(critical.raw.toString("hex"), "0101ff");
        assert.equal(value.content.toString("hex"), key === rsa ? "030205a0" : "03020780");
    }
    assert.throws(() => createSelfSignedCertificate(ec, identities, { notBefore, notAfter: notBefore }), /expiration/);
    assert.throws(() => createSelfSignedCertificate(ec, identities, { notBefore: new Date(NaN) }), /validity/);
});
