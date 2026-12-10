import crypto from "node:crypto";
import { Buffer } from "node:buffer";
import { isIP } from "node:net";
import { domainToASCII } from "node:url";

export function derLength(len) {
    if (!Number.isSafeInteger(len) || len < 0) throw new RangeError("DER length must be a non-negative safe integer");
    if (len < 128) return Buffer.from([len]);
    const octets = [];
    for (let value = len; value > 0; value = Math.floor(value / 256))
        octets.unshift(value % 256);
    return Buffer.from([0x80 + octets.length, ...octets]);
}

export function derTag(tag, content) {
    // This helper accepts single-octet tags. DER has no end-of-contents marker.
    if (!Number.isInteger(tag) || tag < 1 || tag > 255 || (tag & 0x1f) === 0x1f || tag === 0x20) {
        throw new RangeError("Unsupported DER tag");
    }
    if (!Buffer.isBuffer(content)) throw new TypeError("DER content must be a Buffer");
    return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

/**
 * Packs an array of ASN.1 DER elements into a DER Sequence (0x30).
 * @param {Buffer[]} items - Array of DER-encoded element buffers
 * @returns {Buffer} DER Sequence buffer
 */
function derSequence(items) {
    return derTag(0x30, Buffer.concat(items));
}

export function derSetOf(items, tag = 0x31) {
    return derTag(tag, Buffer.concat([...items].sort(Buffer.compare)));
}

export function derOID(oid) {
    if (typeof oid !== "string" || !/^[0-2](?:\.(?:0|[1-9][0-9]*))+$/.test(oid) || oid.trim() !== oid) {
        throw new TypeError("Invalid object identifier");
    }
    const [first, second, ...rest] = oid.split(".").map(BigInt);
    if (first < 2n && second > 39n) throw new RangeError("Invalid second OID component");

    const bytes = [];
    for (let value of [first * 40n + second, ...rest]) {
        const octets = [Number(value & 127n)];
        while ((value >>= 7n) > 0n) octets.push(Number(value & 127n) | 128);
        for (let i = octets.length - 1; i >= 0; i--) bytes.push(octets[i]);
    }
    return derTag(0x06, Buffer.from(bytes));
}

function normalizeCertificateIdentity(identity) {
    if (typeof identity !== "string") throw new TypeError("Expected a DNS name or IP address");
    const host = identity.trim();
    const ip = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
    if (isIP(ip) === 6 && !ip.includes("%")) return new URL(`http://[${ip}]`).hostname.slice(1, -1);
    if (isIP(host) === 4) return host;

    const wildcard = host.startsWith("*.") ? "*." : "";
    const name = host.slice(wildcard.length);
    if (!/^[a-z0-9.\-\u0080-\u{10ffff}]+$/iu.test(name)) throw new TypeError("Invalid certificate identity");
    // The suffix keeps the URL IDNA converter from interpreting numeric DNS labels as IPv4.
    const ascii = domainToASCII(`${name.replace(/[.\u3002\uff0e\uff61]$/, "")}.example`);
    const dns = ascii.slice(0, -".example".length);
    if (!ascii.endsWith(".example") || !dns || wildcard.length + dns.length > 253 ||
        !dns.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ||
        (wildcard && isIP(dns)) || (!wildcard && /^[0-9.]+$/.test(dns) && !isIP(dns))) {
        throw new TypeError("Invalid certificate identity");
    }
    return wildcard + dns;
}

function derGeneralName(identity) {
    const family = isIP(identity);
    if (family === 4) return derTag(0x87, Buffer.from(identity.split(".").map(Number)));
    if (family === 6) {
        const [head, tail] = identity.split("::");
        const left = head ? head.split(":") : [];
        const right = tail ? tail.split(":") : [];
        const words = tail === undefined ? left : [...left, ...Array(8 - left.length - right.length).fill("0"), ...right];
        return derTag(0x87, Buffer.from(words.map(word => word.padStart(4, "0")).join(""), "hex"));
    }
    return derTag(0x82, Buffer.from(identity, "ascii"));
}

function derExtension(oid, value, critical = false) {
    return derSequence([derOID(oid), ...(critical ? [derTag(0x01, Buffer.from([0xff]))] : []), derTag(0x04, value)]);
}

function certificateNames(identities, fallbackCN) {
    if (!Array.isArray(identities) || !identities.length) throw new TypeError("At least one certificate identity is required");
    const names = Array.from(identities, normalizeCertificateIdentity);
    const cn = names[0].length <= 64 ? names[0] : fallbackCN;
    const subject = derSequence(cn ? [
        derSetOf([derSequence([derOID("2.5.4.3"), derTag(0x0c, Buffer.from(cn))])])
    ] : []);
    const san = derExtension("2.5.29.17", derSequence(names.map(derGeneralName)), !cn);
    return { subject, san };
}

function certificateSigningKey(input) {
    const key = input instanceof crypto.KeyObject ? input : crypto.createPrivateKey(input);
    if (key.type !== "private") throw new TypeError("A private signing key is required");
    const rsa = key.asymmetricKeyType === "rsa";
    if (!rsa && key.asymmetricKeyType !== "ec") {
        throw new TypeError("Certificate signing requires an RSA or EC private key");
    }
    const algorithm = derSequence(rsa
        ? [derOID("1.2.840.113549.1.1.11"), derTag(0x05, Buffer.alloc(0))]
        : [derOID("1.2.840.10045.4.3.2")]);
    const spki = crypto.createPublicKey(key).export({ type: "spki", format: "der" });
    return { key, rsa, algorithm, spki };
}

function derBitString(bytes, unusedBits = 0) {
    return derTag(0x03, Buffer.concat([Buffer.from([unusedBits]), bytes]));
}

function signedSequence(body, { key, algorithm }) {
    return derSequence([body, algorithm, derBitString(crypto.sign("sha256", body, key))]);
}

function derTime(date) {
    if (!(date instanceof Date) || !Number.isFinite(date.getTime()) ||
        date.getUTCFullYear() < 1 || date.getUTCFullYear() > 9999) {
        throw new RangeError("Invalid certificate validity date");
    }
    const year = date.getUTCFullYear();
    const utc = year >= 1950 && year < 2050;
    const time = date.toISOString().slice(utc ? 2 : 0, 19).replace(/[-:T]/g, "");
    return derTag(utc ? 0x17 : 0x18, Buffer.from(time + "Z"));
}

function derSerialNumber() {
    let serial;
    do {
        serial = crypto.randomBytes(20);
        serial[0] &= 0x7f;
        while (serial.length > 1 && serial[0] === 0 && serial[1] < 0x80) serial = serial.subarray(1);
    } while (serial.length === 1 && serial[0] === 0);
    return derTag(0x02, serial);
}

/**
 * CoCreate KMS Helper API
 *
 * Provides atomic cryptographic primitives, ASN.1/DER certificate utilities,
 * and high-level token composers designed to be invoked directly or
 * evaluated dynamically by an Abstract System / ASC engine ($kms.*).
 */
export class KMS {

    /**
     * Constant-time comparison between two string or Buffer values.
     * Guards against timing side-channel attacks during verification.
     *
     * @param {string|Buffer} a - First comparison value
     * @param {string|Buffer} b - Second comparison value
     * @returns {boolean} True if values match identically
     */
    static timingSafeEqual(a, b) {
        if (typeof a !== typeof b) return false;

        const bufA = Buffer.isBuffer(a) ? a : Buffer.from(String(a));
        const bufB = Buffer.isBuffer(b) ? b : Buffer.from(String(b));

        if (bufA.length !== bufB.length) {
            crypto.timingSafeEqual(bufA, bufA);
            return false;
        }

        return crypto.timingSafeEqual(bufA, bufB);
    }

    /**
     * Encodes input into Base64URL format (RFC 7515).
     * @param {any} input - Input object, string, or buffer
     * @returns {string} Base64URL encoded string
     */
    static base64urlEncode(input) {
        if (Buffer.isBuffer(input)) {
            return input.toString("base64url");
        }
        const str = typeof input === "object" ? JSON.stringify(input) : String(input);
        return Buffer.from(str, "utf8").toString("base64url");
    }

    /**
     * CamelCase alias for base64urlEncode for normalized cross-module conventions.
     * @param {any} input - Input object, string, or buffer
     * @returns {string} Base64URL encoded string
     */
    static base64UrlEncode(input) {
        return this.base64urlEncode(input);
    }

    /**
     * Decodes Base64URL string back into UTF-8 string or parsed JSON object.
     * @param {string} str - Base64URL encoded input
     * @param {boolean} [parseJson=true] - Attempt JSON parsing if true
     * @returns {any} Decoded string or parsed object
     */
    static base64urlDecode(str, parseJson = true) {
        try {
            const decoded = Buffer.from(str, "base64url").toString("utf8");
            return parseJson ? JSON.parse(decoded) : decoded;
        } catch {
            return null;
        }
    }

    /**
     * CamelCase alias for base64urlDecode for normalized cross-module conventions.
     * @param {string} str - Base64URL encoded input
     * @param {boolean} [parseJson=true] - Attempt JSON parsing if true
     * @returns {any} Decoded string or parsed object
     */
    static base64UrlDecode(str, parseJson = true) {
        return this.base64urlDecode(str, parseJson);
    }

    /**
     * Encodes input into standard Base64 format.
     * @param {any} input - Input object, string, or buffer
     * @returns {string} Base64 string
     */
    static base64Encode(input) {
        if (Buffer.isBuffer(input)) {
            return input.toString("base64");
        }
        const str = typeof input === "object" ? JSON.stringify(input) : String(input);
        return Buffer.from(str, "utf8").toString("base64");
    }

    /**
     * Encodes input into Hexadecimal format.
     * @param {any} input - Input object, string, or buffer
     * @returns {string} Hex string
     */
    static hexEncode(input) {
        if (Buffer.isBuffer(input)) {
            return input.toString("hex");
        }
        const str = typeof input === "object" ? JSON.stringify(input) : String(input);
        return Buffer.from(str, "utf8").toString("hex");
    }

    /**
     * Generates a cryptographic hash digest (SHA-256, SHA-512, MD5, etc.).
     *
     * @param {string|Buffer|Object} payload - Data to hash
     * @param {string} [algorithm='sha256'] - Hashing algorithm
     * @param {string} [digest='hex'] - Output format ('hex', 'base64', 'base64url')
     * @returns {string} Calculated digest string
     */
    static hash(payload, algorithm = "sha256", digest = "hex") {
        const data = (typeof payload === "object" && !Buffer.isBuffer(payload))
            ? JSON.stringify(payload)
            : String(payload);
        const hash = crypto.createHash(algorithm).update(data);
        return digest === "buffer" ? hash.digest() : hash.digest(digest);
    }

    /**
     * Generates an HMAC signature using a shared secret.
     *
     * @param {string|Buffer|Object} payload - Data to sign
     * @param {string|Buffer} secret - Shared secret key
     * @param {string} [algorithm='sha256'] - HMAC algorithm
     * @param {string} [digest='hex'] - Output digest format ('hex', 'base64', 'base64url')
     * @returns {string} Calculated HMAC string
     */
    static signHmac(payload, secret, algorithm = "sha256", digest = "hex") {
        const data = (typeof payload === "object" && !Buffer.isBuffer(payload))
            ? JSON.stringify(payload)
            : String(payload);
        return crypto.createHmac(algorithm, secret).update(data).digest(digest);
    }

    /**
     * Dynamically generates RSA, EC, Ed25519, or X25519 key pairs.
     * @param {string} [type='rsa'] - Key algorithm type ('rsa', 'ec', 'ed25519', 'x25519')
     * @param {Object} [options={}] - Options (e.g. { modulusLength: 2048 }, { namedCurve: 'prime256v1' })
     * @returns {{publicKey: string, privateKey: string}} PEM key pair object
     */
    static generateKeyPair(type = "rsa", options = {}) {
        const algoType = type.toLowerCase();

        switch (algoType) {
            case "rsa": {
                const { modulusLength = 2048 } = options;
                return crypto.generateKeyPairSync("rsa", {
                    modulusLength,
                    publicKeyEncoding: { type: "spki", format: "pem" },
                    privateKeyEncoding: { type: "pkcs8", format: "pem" }
                });
            }
            case "ec": {
                const { namedCurve = "prime256v1" } = options;
                return crypto.generateKeyPairSync("ec", {
                    namedCurve,
                    publicKeyEncoding: { type: "spki", format: "pem" },
                    privateKeyEncoding: { type: "pkcs8", format: "pem" }
                });
            }
            case "ed25519":
            case "x25519": {
                return crypto.generateKeyPairSync(algoType, {
                    publicKeyEncoding: { type: "spki", format: "pem" },
                    privateKeyEncoding: { type: "pkcs8", format: "pem" }
                });
            }
            default:
                throw new Error(`[KMS] Unsupported key pair algorithm: ${type}`);
        }
    }

    /**
     * Generates an RSA key pair with an OpenSSH-formatted public key.
     * The public key can be registered with GitHub as a repository deploy key.
     * @param {number} [modulusLength=3072] - RSA modulus size in bits
     * @returns {{publicKey: string, privateKey: string}} OpenSSH public key and PEM private key
     */
    static generateSshKeyPair(modulusLength = 3072) {
        const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
            modulusLength,
            publicKeyEncoding: { type: "spki", format: "pem" },
            privateKeyEncoding: { type: "pkcs1", format: "pem" }
        });
        const jwk = crypto.createPublicKey(publicKey).export({ format: "jwk" });
        const sshString = value => {
            const length = Buffer.alloc(4);
            length.writeUInt32BE(value.length);
            return Buffer.concat([length, value]);
        };
        const mpint = value => {
            const buffer = Buffer.from(value, "base64url");
            return sshString(buffer[0] & 0x80 ? Buffer.concat([Buffer.from([0]), buffer]) : buffer);
        };
        const encodedKey = Buffer.concat([
            sshString(Buffer.from("ssh-rsa")),
            mpint(jwk.e),
            mpint(jwk.n)
        ]).toString("base64");

        return { publicKey: `ssh-rsa ${encodedKey}`, privateKey };
    }

    /**
     * Constructs API keys with custom service prefixes and entropy lengths.
     * @param {Object} [options={}] - Options ({ prefix, byteLength, encoding })
     * @returns {{apiKey: string, secret: string, hashedKey: string}} Key details
     */
    static generateApiKey(options = {}) {
        const { prefix = "sk_", byteLength = 32, encoding = "base64url" } = options;

        const rawBytes = crypto.randomBytes(byteLength);
        const secret = rawBytes.toString(encoding);
        const apiKey = `${prefix}${secret}`;
        const hashedKey = crypto.createHash("sha256").update(apiKey).digest("hex");

        return { apiKey, secret, hashedKey };
    }

    /**
     * Validates an incoming API key against a stored SHA-256 hash in constant time.
     * @param {string} incomingApiKey - Incoming API key
     * @param {string} storedHashedKey - Expected SHA-256 hash
     * @returns {boolean} True if key matches
     */
    static verifyApiKey(incomingApiKey, storedHashedKey) {
        if (!incomingApiKey || !storedHashedKey) return false;
        const computedHash = crypto.createHash("sha256").update(incomingApiKey).digest("hex");
        return this.timingSafeEqual(computedHash, storedHashedKey);
    }

    /**
     * Generates a signed JWT with symmetric or asymmetric algorithms.
     * @param {Object} tokenEnvelope - Token envelope ({ header, payload })
     * @param {string|Buffer} secretOrPrivateKey - Key or secret
     * @param {string} [algorithm='RS256'] - JWT algorithm (HS256, RS256, ES256, etc.)
     * @returns {string} Compact signed JWT string
     */
    static generateJWT(tokenEnvelope, secretOrPrivateKey, algorithm = "RS256") {
        const { header = {}, payload = {} } = tokenEnvelope;

        const jwtHeader = { alg: algorithm, typ: "JWT", ...header };
        const encodedHeader = this.base64urlEncode(jwtHeader);
        const encodedPayload = this.base64urlEncode(payload);
        const signatureInput = `${encodedHeader}.${encodedPayload}`;

        let signature = "";

        if (algorithm.startsWith("HS")) {
            const hashAlg = algorithm === "HS512" ? "sha512" : "sha256";
            signature = crypto
                .createHmac(hashAlg, secretOrPrivateKey)
                .update(signatureInput)
                .digest("base64url");
        } else if (algorithm.startsWith("ES")) {
            const hashAlg = algorithm === "ES384" ? "sha384" : algorithm === "ES512" ? "sha512" : "sha256";
            signature = crypto.sign(hashAlg, Buffer.from(signatureInput), {
                key: secretOrPrivateKey,
                dsaEncoding: "ieee-p1363"
            }).toString("base64url");
        } else {
            const hashAlg = algorithm.startsWith("ES") ? "sha256" : (algorithm === "RS512" ? "sha512" : "sha256");
            const signer = crypto.createSign(hashAlg);
            signer.update(signatureInput);
            signer.end();
            signature = signer.sign(secretOrPrivateKey, "base64url");
        }

        return `${signatureInput}.${signature}`;
    }

    /**
     * Verifies and decodes a signed JWT token.
     * @param {string} token - Signed JWT string
     * @param {string|Buffer} secretOrPublicKey - Key or secret
     * @param {string} [algorithm='RS256'] - JWT algorithm
     * @returns {Object|null} Decoded payload object or null if invalid
     */
    static verifyJWT(token, secretOrPublicKey, algorithm = "RS256") {
        try {
            const parts = token.split(".");
            if (parts.length !== 3) return null;

            const [headerB64, payloadB64, signatureB64] = parts;
            const signatureInput = `${headerB64}.${payloadB64}`;

            let isValid = false;

            if (algorithm.startsWith("HS")) {
                const hashAlg = algorithm === "HS512" ? "sha512" : "sha256";
                const expectedSignature = crypto
                    .createHmac(hashAlg, secretOrPublicKey)
                    .update(signatureInput)
                    .digest("base64url");
                isValid = this.timingSafeEqual(signatureB64, expectedSignature);
            } else if (algorithm.startsWith("ES")) {
                const hashAlg = algorithm === "ES384" ? "sha384" : algorithm === "ES512" ? "sha512" : "sha256";
                isValid = crypto.verify(hashAlg, Buffer.from(signatureInput), {
                    key: secretOrPublicKey,
                    dsaEncoding: "ieee-p1363"
                }, Buffer.from(signatureB64, "base64url"));
            } else {
                const hashAlg = algorithm.startsWith("ES") ? "sha256" : (algorithm === "RS512" ? "sha512" : "sha256");
                const verifier = crypto.createVerify(hashAlg);
                verifier.update(signatureInput);
                verifier.end();
                isValid = verifier.verify(secretOrPublicKey, signatureB64, "base64url");
            }

            if (!isValid) return null;

            const payload = this.base64urlDecode(payloadB64);
            if (payload && payload.exp && (payload.exp * 1000) < Date.now()) {
                return null;
            }

            return payload;
        } catch {
            return null;
        }
    }

    /**
     * High-level token decoder and verifier.
     * Decodes JWT payload directly or verifies signature when secret is supplied.
     * Normalized method to prevent module-level execution errors.
     *
     * @param {string} token - Token string to decode
     * @param {string|Buffer} [secretOrPublicKey] - Optional secret/key for verification
     * @param {string} [algorithm='RS256'] - JWT algorithm
     * @returns {Object|null} Decoded payload or null
     */
    static decodeToken(token, secretOrPublicKey, algorithm = "RS256") {
        if (!token || typeof token !== "string") return null;
        if (secretOrPublicKey) {
            return this.verifyJWT(token, secretOrPublicKey, algorithm);
        }
        const parts = token.split(".");
        const payloadSegment = parts.length === 3 ? parts[1] : parts[0];
        return this.base64urlDecode(payloadSegment, true);
    }

    /**
     * Alias for verifyJWT for normalized authentication module contracts.
     */
    static verifyToken(token, secretOrPublicKey, algorithm = "RS256") {
        return this.verifyJWT(token, secretOrPublicKey, algorithm);
    }

    /**
     * Alias for generateJWT for normalized authentication module contracts.
     */
    static generateToken(tokenEnvelope, secretOrPrivateKey, algorithm = "RS256") {
        return this.generateJWT(tokenEnvelope, secretOrPrivateKey, algorithm);
    }

    /**
     * AES-256-GCM Authenticated Symmetric Encryption.
     * @param {any} payload - Plaintext payload string or object
     * @param {string|Buffer} secretKey - Passphrase or 32-byte key buffer
     * @returns {{ciphertext: string, iv: string, tag: string}} Encrypted envelope
     */
    static encrypt(payload, secretKey) {
        const key = Buffer.isBuffer(secretKey) && secretKey.length === 32
            ? secretKey
            : crypto.createHash("sha256").update(String(secretKey)).digest();
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);

        const data = typeof payload === "object" && !Buffer.isBuffer(payload)
            ? JSON.stringify(payload)
            : String(payload);

        let ciphertext = cipher.update(data, "utf8", "base64url");
        ciphertext += cipher.final("base64url");
        const tag = cipher.getAuthTag().toString("base64url");

        return {
            ciphertext,
            iv: iv.toString("base64url"),
            tag
        };
    }

    /**
     * AES-256-GCM Authenticated Symmetric Decryption.
     * @param {{ciphertext: string, iv: string, tag: string}} envelope - Encrypted envelope
     * @param {string|Buffer} secretKey - Passphrase or 32-byte key buffer
     * @param {boolean} [parseJson=true] - Attempt JSON parsing if true
     * @returns {any} Decoded plaintext string or object
     */
    static decrypt(envelope, secretKey, parseJson = true) {
        try {
            const { ciphertext, iv, tag } = envelope;
            const key = Buffer.isBuffer(secretKey) && secretKey.length === 32
                ? secretKey
                : crypto.createHash("sha256").update(String(secretKey)).digest();

            const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(iv, "base64url"));
            decipher.setAuthTag(Buffer.from(tag, "base64url"));

            let plaintext = decipher.update(ciphertext, "base64url", "utf8");
            plaintext += decipher.final("utf8");

            return parseJson ? JSON.parse(plaintext) : plaintext;
        } catch {
            return null;
        }
    }

    /**
     * Generates a DER-encoded PKCS#10 Certificate Signing Request (CSR)
     * supporting single and multi-domain (SAN) configurations for Let's Encrypt / SSL.
     *
     * @param {string|crypto.KeyObject} privateKeyInput - Domain private key (PEM or KeyObject)
     * @param {string[]} domains - List of SAN domain names (primary domain first)
     * @returns {string} Base64URL-encoded DER CSR
     */
    static createCSR(privateKeyInput, domains) {
        const { subject, san } = certificateNames(domains);
        const signing = certificateSigningKey(privateKeyInput);
        const extensionRequest = derSequence([
            derOID("1.2.840.113549.1.9.14"),
            derSetOf([derSequence([san])])
        ]);
        const request = derSequence([
            derTag(0x02, Buffer.from([0])),
            subject,
            signing.spki,
            derSetOf([extensionRequest], 0xa0)
        ]);
        return signedSequence(request, signing).toString("base64url");
    }

    static normalizeCertificateIdentity(identity) {
        return normalizeCertificateIdentity(identity);
    }

    /**
     * Creates a self-signed TLS server certificate in PEM format using an RSA or EC key.
     * Validity dates are UTC Date objects, encoded at whole-second precision.
     */
    static createSelfSignedCertificate(privateKeyInput, identities, {
        notBefore = new Date(),
        notAfter = new Date(notBefore.getTime() + 365 * 24 * 60 * 60 * 1000)
    } = {}) {
        const { subject, san } = certificateNames(identities, "TLS certificate");
        const signing = certificateSigningKey(privateKeyInput);
        const validity = derSequence([derTime(notBefore), derTime(notAfter)]);
        if (Math.floor(notAfter.getTime() / 1000) <= Math.floor(notBefore.getTime() / 1000)) {
            throw new RangeError("Certificate expiration must follow its start time");
        }
        const extensions = derSequence([
            derExtension("2.5.29.19", derSequence([]), true), // Basic Constraints, CA defaults to false
            derExtension("2.5.29.15", derBitString(Buffer.from([signing.rsa ? 0xa0 : 0x80]), signing.rsa ? 5 : 7), true),
            derExtension("2.5.29.37", derSequence([derOID("1.3.6.1.5.5.7.3.1")])), // serverAuth
            san
        ]);
        const body = derSequence([
            derTag(0xa0, derTag(0x02, Buffer.from([2]))),
            derSerialNumber(),
            signing.algorithm,
            subject,
            validity,
            subject,
            signing.spki,
            derTag(0xa3, extensions)
        ]);
        const pem = signedSequence(body, signing).toString("base64").match(/.{1,64}/g).join("\n");
        return `-----BEGIN CERTIFICATE-----\n${pem}\n-----END CERTIFICATE-----\n`;
    }

    /**
     * Extracts expiration Date from a PEM Certificate using native Node X509 parser.
     * @param {string|Buffer} certPem - PEM-encoded certificate
     * @returns {Date|null} Expiration date object or null if invalid
     */
    static readCertificateExpiry(certPem) {
        try {
            const x509 = new crypto.X509Certificate(certPem);
            return new Date(x509.validTo);
        } catch {
            return null;
        }
    }

    /**
     * Converts a PEM string or KeyObject into a KeyObject.
     * @param {string|crypto.KeyObject} keyInput
     * @returns {crypto.KeyObject}
     */
    static parsePrivateKey(keyInput) {
        return typeof keyInput === "string" ? crypto.createPrivateKey(keyInput) : keyInput;
    }

    /**
     * Exports a public key derived from key input as a JWK object.
     * @param {string|crypto.KeyObject} keyInput
     * @returns {Object} JWK representation
     */
    static exportJwk(keyInput) {
        const key = typeof keyInput === "string" ? crypto.createPrivateKey(keyInput) : keyInput;
        const pubKey = crypto.createPublicKey(key);
        return pubKey.export({ format: "jwk" });
    }

    /**
     * Calculates RFC 7638 SHA-256 JWK Thumbprint
     * @param {Object} jwk - JWK key object
     * @returns {string} Base64URL encoded thumbprint
     */
    static getJwkThumbprint(jwk) {
        const orderedJwk = jwk.kty === "RSA"
            ? { e: jwk.e, kty: jwk.kty, n: jwk.n }
            : { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };

        const hashBuf = this.hash(JSON.stringify(orderedJwk), "sha256", "buffer");
        return this.base64urlEncode(hashBuf);
    }

    /**
     * Constructs a JWS signature object for ACME RFC 8555 protocol requests.
     * @param {Object} header - Protected header fields (nonce, url, kid/jwk)
     * @param {any} payload - Body payload string or object
     * @param {string|crypto.KeyObject} privateKey - Signing private key
     * @returns {string} Stringified JOSE JSON structure { protected, payload, signature }
     */
    static createJWS(header, payload, privateKey) {
        const key = typeof privateKey === "string" ? crypto.createPrivateKey(privateKey) : privateKey;
        const isEC = key.asymmetricKeyType === "ec";
        const alg = header.alg || (isEC ? "ES256" : "RS256");

        const fullHeader = { alg, ...header };
        const protectedHeader = this.base64urlEncode(fullHeader);
        const payloadString = payload !== "" ? this.base64urlEncode(payload) : "";

        const signInput = `${protectedHeader}.${payloadString}`;
        let signature;
        if (isEC) {
            signature = crypto.sign("sha256", Buffer.from(signInput), { key, dsaEncoding: "ieee-p1363" });
        } else {
            const signer = crypto.createSign("SHA256");
            signer.update(signInput);
            signer.end();
            signature = signer.sign(key);
        }
        const encodedSignature = this.base64urlEncode(signature);

        return JSON.stringify({
            protected: protectedHeader,
            payload: payloadString,
            signature: encodedSignature
        });
    }

    /**
     * Generates NIST P-256 (prime256v1) ECC key pairs for VAPID Web Push Notifications.
     * @returns {{ publicKey: string, privateKey: string }} Base64URL-encoded key pair
     */
    static generateVapidKeys() {
        const keyPair = crypto.generateKeyPairSync("ec", {
            namedCurve: "prime256v1",
            publicKeyEncoding: { type: "spki", format: "der" },
            privateKeyEncoding: { type: "pkcs8", format: "der" }
        });

        // Uncompressed EC point extraction (65 bytes)
        const pubDer = keyPair.publicKey;
        const uncompressedPoint = pubDer.subarray(pubDer.length - 65);

        return {
            publicKey: this.base64urlEncode(uncompressedPoint),
            privateKey: this.base64urlEncode(keyPair.privateKey)
        };
    }

    /**
     * Generates a VAPID token value for browser push notifications (RFC 8292).
     * Returns: "vapid t=<jwt>, k=<public_key>"
     *
     * @param {Object} options - VAPID options ({ audience, subject, expiration, publicKey })
     * @param {string|crypto.KeyObject} privateKey - VAPID private key
     * @returns {string} Formatted VAPID authorization string
     */
    static createVapidToken(options, privateKey) {
        const { audience, subject, expiration = Math.floor(Date.now() / 1000) + 43200, publicKey } = options;

        if (typeof privateKey === "string" && !privateKey.includes("BEGIN")) {
            privateKey = crypto.createPrivateKey({
                key: Buffer.from(privateKey, "base64url"),
                format: "der",
                type: "pkcs8"
            });
        }

        const jwt = this.generateJWT({
            header: { typ: "JWT", alg: "ES256" },
            payload: { aud: audience, sub: subject, exp: expiration }
        }, privateKey, "ES256");

        return `vapid t=${jwt}, k=${publicKey}`;
    }

    /**
     * Generates an OAuth 2.0 Client Assertion JWT (RFC 7523).
     * Standardized protocol used for service-to-service authentication across
     * Google Cloud, Salesforce, DocuSign, Okta, and enterprise OAuth 2.0 providers.
     *
     * @param {Object} options - Assertion details ({ issuer, subject, audience, scopes, expirationSeconds })
     * @param {string|crypto.KeyObject} privateKey - Signing private key
     * @param {string} [algorithm='RS256'] - Signing algorithm
     * @returns {string} Signed OAuth assertion JWT string
     */
    static createOAuthAssertion(options, privateKey, algorithm = "RS256") {
        const {
            issuer,
            subject = issuer,
            audience,
            scopes,
            expirationSeconds = 3600
        } = options;

        const now = Math.floor(Date.now() / 1000);
        const scopeString = Array.isArray(scopes) ? scopes.join(" ") : scopes;

        const payload = {
            iss: issuer,
            sub: subject,
            aud: audience,
            iat: now,
            exp: now + expirationSeconds
        };

        if (scopeString) {
            payload.scope = scopeString;
        }

        return this.generateJWT({
            header: { alg: algorithm, typ: "JWT" },
            payload
        }, privateKey, algorithm);
    }

    /**
     * Computes a standard Webhook signature string (Stripe, Twilio, GitHub).
     *
     * @param {string|Buffer|Object} payload - Raw incoming request body
     * @param {string} secret - Webhook signing secret key
     * @param {Object} [options={}] - Options ({ timestamp, algorithm, format })
     * @returns {string} Webhook signature string
     */
    static createWebhookSignature(payload, secret, options = {}) {
        const { timestamp = Math.floor(Date.now() / 1000), algorithm = "sha256", format = "stripe" } = options;
        const rawBody = typeof payload === "object" && !Buffer.isBuffer(payload) ? JSON.stringify(payload) : String(payload);

        if (format === "stripe") {
            const signatureInput = `${timestamp}.${rawBody}`;
            const signature = this.signHmac(signatureInput, secret, algorithm, "hex");
            return `t=${timestamp},v1=${signature}`;
        }

        if (format === "github") {
            const signature = this.signHmac(rawBody, secret, algorithm, "hex");
            return `sha256=${signature}`;
        }

        return this.signHmac(rawBody, secret, algorithm, "hex");
    }

    /**
     * Calculates an AWS SigV4 authorization signature string.
     *
     * @param {Object} requestDetails - Details ({ method, uri, queryParams, headers, payload, region, service })
     * @param {Object} credentials - Credentials ({ accessKeyId, secretAccessKey })
     * @returns {string} Full AWS SigV4 Authorization string
     */
    static createAwsSigV4Token(requestDetails, credentials) {
        const {
            method = "GET",
            uri = "/",
            queryParams = "",
            headers = {},
            payload = "",
            region = "us-east-1",
            service = "s3",
            isoDate = new Date().toISOString().replace(/[:-]|\.\d{3}/g, "")
        } = requestDetails;

        const dateStamp = isoDate.slice(0, 8);
        const hashedPayload = this.hash(payload, "sha256", "hex");

        const canonicalHeaders = Object.keys(headers)
            .map(k => `${k.toLowerCase()}:${headers[k].trim()}\n`)
            .sort()
            .join("");

        const signedHeaders = Object.keys(headers)
            .map(k => k.toLowerCase())
            .sort()
            .join(";");

        const canonicalRequest = [
            method.toUpperCase(),
            uri,
            queryParams,
            canonicalHeaders,
            signedHeaders,
            hashedPayload
        ].join("\n");

        const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
        const stringToSign = [
            "AWS4-HMAC-SHA256",
            isoDate,
            credentialScope,
            this.hash(canonicalRequest, "sha256", "hex")
        ].join("\n");

        const kDate = crypto.createHmac("sha256", `AWS4${credentials.secretAccessKey}`).update(dateStamp).digest();
        const kRegion = crypto.createHmac("sha256", kDate).update(region).digest();
        const kService = crypto.createHmac("sha256", kRegion).update(service).digest();
        const kSigning = crypto.createHmac("sha256", kService).update("aws4_request").digest();

        const signature = crypto.createHmac("sha256", kSigning).update(stringToSign).digest("hex");

        return `AWS4-HMAC-SHA256 Credential=${credentials.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
    }

    /**
     * Dynamic Transformation Pipeline (ASC Executor Integration)
     * Executes a chain of atomic cryptographic operations sequentially.
     *
     * @param {any} initialValue - Base input string, object, or buffer
     * @param {Array<Object>} pipelineSteps - Ordered list of dynamic operations
     * @returns {string|Buffer|Object} Final transformed token string or object
     */
    static transform(initialValue, pipelineSteps = []) {
        return pipelineSteps.reduce((acc, step) => {
            const { op, ...opts } = step;

            switch (op) {
                case "timestamp":
                    if (opts.format === "seconds") {
                        return Math.floor(Date.now() / 1000);
                    }
                    if (opts.format === "iso-basic") {
                        return new Date().toISOString().replace(/[:-]|\.\d{3}/g, "");
                    }
                    return Date.now();

                case "hash":
                    return this.hash(acc, opts.algorithm || "sha256", opts.digest || "hex");

                case "signHmac":
                    return this.signHmac(acc, opts.secret, opts.algorithm || "sha256", opts.digest || "hex");

                case "base64Encode":
                    return this.base64Encode(acc);

                case "base64urlEncode":
                    return this.base64urlEncode(acc);

                case "hexEncode":
                    return this.hexEncode(acc);

                case "encrypt":
                    return this.encrypt(acc, opts.secretKey);

                case "generateJWT":
                    return this.generateJWT(acc, opts.secretOrPrivateKey, opts.algorithm || "RS256");

                case "concat":
                case "format":
                    return `${opts.prefix || ""}${acc}${opts.suffix || ""}`;

                case "jsonStringify":
                    return JSON.stringify(acc);

                default:
                    if (typeof this[op] === "function") {
                        return this[op](acc, opts);
                    }
                    return acc;
            }
        }, initialValue);
    }
}

// Bind all static methods to KMS.prototype so instance calls work
Object.getOwnPropertyNames(KMS).forEach(prop => {
    if (typeof KMS[prop] === "function" && prop !== "length" && prop !== "name" && prop !== "prototype") {
        KMS.prototype[prop] = KMS[prop].bind(KMS);
    }
});

// Create a singleton instance containing class reference for hybrid object/instance/class usage
export const kms = new KMS();
kms.KMS = KMS;

// Attach static methods directly onto singleton instance for fail-safe property invocation
Object.getOwnPropertyNames(KMS).forEach(prop => {
    if (typeof KMS[prop] === "function" && prop !== "length" && prop !== "name" && prop !== "prototype") {
        kms[prop] = KMS[prop].bind(KMS);
    }
});

// Export all utility methods as named ESM exports for namespace imports (import * as kms)
export const {
    timingSafeEqual,
    base64urlEncode,
    base64urlDecode,
    base64UrlEncode,
    base64UrlDecode,
    base64Encode,
    hexEncode,
    hash,
    signHmac,
    generateKeyPair,
    generateApiKey,
    verifyApiKey,
    generateJWT,
    verifyJWT,
    decodeToken,
    verifyToken,
    generateToken,
    encrypt,
    decrypt,
    createCSR,
    createSelfSignedCertificate,
    readCertificateExpiry,
    parsePrivateKey,
    exportJwk,
    getJwkThumbprint,
    createJWS,
    generateVapidKeys,
    createVapidToken,
    createOAuthAssertion,
    createWebhookSignature,
    createAwsSigV4Token,
    transform
} = KMS;

// Default export provides hybrid singleton instance with bound functions and embedded Class reference
export default kms;
