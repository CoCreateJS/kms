import { createCipheriv, createDecipheriv, createHash, createPublicKey, randomBytes, randomUUID, sign as cryptoSign } from 'node:crypto';
import { kms as securityHelpers } from './node-kms.js';
import { encryptWebPush, validateWebPushPayload } from './server/web-push.js';

const TYPE = 'cryptographic';
const SUPPORTED_TYPES = ['cryptographic', 'key'];
const ALGORITHM = 'AES-256-GCM';
const KEY_BYTES = 32;
const IV_BYTES = 12;
const DEFAULT_ROTATION_DELAY = 60_000;
const MAX_TIMER_DELAY = 2_147_000_000;
const instances = new WeakMap();
const KEY_ARRAY = 'keys';
const ENCRYPTION_PURPOSE = 'envelope-encryption';
const DKIM_ALGORITHMS = ['rsa-sha256', 'ed25519-sha256'];
const domainName = value => typeof value === 'string' && value.length <= 253 && value.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
const selectorName = value => typeof value === 'string' && value.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(value);
const security = Object.freeze(Object.fromEntries(
    Object.entries({ ...securityHelpers, encryptWebPush, validateWebPushPayload })
        .filter(([name, helper]) => name !== 'KMS' && typeof helper === 'function')
));

const error = message => new Error(`[CoCreateKMS] ${message}`);
const internal = Symbol('managed operation');
const now = () => new Date().toISOString();

function json(value) {
    if (Array.isArray(value)) return `[${value.map(json).join(',')}]`;
    if (value && typeof value === 'object')
        return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${json(value[key])}`).join(',')}}`;
    return JSON.stringify(value);
}

function date(value) {
    return new Date(value).toISOString();
}

function context({ organizationId, host }) {
    if (!organizationId || !host) throw error('organizationId and host are required.');
    return { organizationId, host: host.toLowerCase() };
}

function versionUuid(scope, lineage, version) {
    const hex = createHash('sha256').update(json({ ...scope, lineage, version })).digest('hex');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-8${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function lifecycle(record) {
    if (record.destroyed || !record.key) return 'destroyed';
    if (record.deleted) return 'deleted';
    if (record.revoked) return 'revoked';
    if (record.expires && Date.parse(record.expires) <= Date.now()) return 'expired';
    if (Date.parse(record.activates) > Date.now() ||
        (record.verification?.required && record.verification.status !== 'verified')) return 'pending';
    return record.status === 'historical' ? 'historical' : 'active';
}

function metadata(record) {
    const { key, ...result } = record;
    if (key?.publicKey) result.key = { publicKey: key.publicKey };
    return { ...result, status: lifecycle(record) };
}

function dkimPublicRecord(record) {
    if (!record?.key?.publicKey || !DKIM_ALGORITHMS.includes(record.algorithm)) throw error('A managed DKIM key is required.');
    const der = createPublicKey(record.key.publicKey).export({ type: 'spki', format: 'der' });
    const key = record.algorithm === 'ed25519-sha256' ? der.subarray(-32) : der;
    return { uuid: record.uuid, version: record.version, algorithm: record.algorithm,
        domain: record.dkim.domain, selector: record.dkim.selector,
        record: `v=DKIM1; k=${record.algorithm === 'rsa-sha256' ? 'rsa' : 'ed25519'}; p=${key.toString('base64')}` };
}

function normalize(value) {
    const { _id, organizationId, host, parent, keyRoot, key, keyMaterial, publicKey, privateKey, ...record } = value;
    // Read legacy records while making `root` the canonical persisted lineage.
    const hasLineage = record.root != null && record.root !== 'object';
    if (!hasLineage) delete record.root; // legacy CoCreateDB tree marker
    record.root = record.root ?? keyRoot ?? key ?? record.uuid;
    record.key = keyRoot || hasLineage ? key : keyMaterial;
    if (record.algorithm === 'ECDSA-P256' && record.purpose === 'web-push-vapid') {
        Object.assign(record, {
            type: TYPE, purpose: 'vapid', identifier: 'notification.vapid',
            algorithm: 'ES256', root: record.uuid, version: 1,
            key: keyRoot || hasLineage ? key : { publicKey, privateKey }
        });
    }
    record.type = TYPE;
    if (record.algorithm === ALGORITHM) record.purpose ??= ENCRYPTION_PURPOSE;
    for (const field of ['activates', 'expires', 'revoked', 'deleted']) {
        const entry = record[field];
        if (entry && typeof entry === 'object' && !(entry instanceof Date))
            record[field] = field === 'activates' || field === 'expires'
                ? entry.on : entry.on && (entry.by ?? 'system');
        if (record[field] == null) delete record[field];
    }
    return record;
}

function rotationFields(rotation) {
    if (!rotation) return {};
    const { interval, delay, verify } = rotation;
    if (interval != null && (!Number.isFinite(interval) || interval <= 0))
        throw error('rotation.interval must be positive milliseconds.');
    if (delay != null && (!Number.isFinite(delay) || delay < 0))
        throw error('rotation.delay must be non-negative milliseconds.');
    return Object.fromEntries(Object.entries({ interval, delay, verify }).filter(([, value]) => value != null));
}

function encryptBytes(data, key, aad) {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv(ALGORITHM.toLowerCase(), key, iv);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(data), cipher.final()]);
    return { ciphertext: ciphertext.toString('base64url'), iv: iv.toString('base64url'), tag: cipher.getAuthTag().toString('base64url') };
}

function decryptBytes(envelope, key, aad) {
    const decipher = createDecipheriv(ALGORITHM.toLowerCase(), key, Buffer.from(envelope.iv, 'base64url'));
    decipher.setAAD(aad);
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64url'));
    return Buffer.concat([
        decipher.update(Buffer.from(envelope.ciphertext, 'base64url')),
        decipher.final()
    ]);
}

export function init(server) {
    if (instances.has(server)) return instances.get(server);
    const timers = new Map();
    let closed = false;

    async function crud(input, action, fields) {
        const response = await server.db.execute({
            ...context(input), execute: `db.object.${action}`, database: 'app', array: KEY_ARRAY, ...fields
        });
        const errors = [].concat(response?.error ?? []);
        if (!response || response.success === false || errors.length)
            throw error(errors.map(item => item?.message ?? item).join('; ') || `Database ${action} failed.`);
        return response.object ?? [];
    }

    async function authorize(input, action) {
        if (!input.userId && !input.apikey) return input;
        Object.assign(input, context(input), {
            api: 'kms', execute: `kms.${action}`, key: input.uuid ?? input.identifier
        });
        delete input.authorize;
        const authorization = await server.authorize.request(input);
        if (authorization.authorize !== true)
            throw Object.assign(error('Operation is not authorized.'), { code: 'AUTHORIZATION_DENIED' });
        return authorization;
    }

    function isManaged(record) {
        return SUPPORTED_TYPES.includes(record.type) &&
            (record.algorithm === ALGORITHM || record.type === TYPE &&
                ['ES256', 'ECDSA-P256', ...DKIM_ALGORITHMS].includes(record.algorithm));
    }

    async function query(input, query) {
        const records = await crud(input, 'read', { filter: { query, limit: 0 } });
        return records.filter(isManaged).map(normalize);
    }

    async function exact(input, legacy) {
        if (legacy) return (await query(input, { _id: input.uuid, algorithm: ALGORITHM }))[0];
        const [record] = await crud(input, 'read', { object: { uuid: input.uuid } });
        if (record?.uuid === input.uuid && isManaged(record)) return normalize(record);
    }

    async function versions(input, root) {
        const records = await query(input, { $or: [{ root }, { keyRoot: root }, { key: root }] });
        return records.filter(record => record.root === root);
    }

    async function lineage(input, record) {
        const records = await versions(input, record.root);
        if (!records.some(item => item.uuid === record.uuid)) records.push(record);
        // Include existing ObjectId lineages when rotating or reading a legacy AES key.
        const legacy = /^[a-f\d]{24}$/i.test(record.root);
        const root = legacy ? await exact({ ...input, uuid: record.root }, true) : undefined;
        if (root?.uuid) records.push(...await versions(input, root.uuid));
        else if (!legacy && !record.identifier && record.algorithm === ALGORITHM) {
            const [original] = await crud(input, 'read', { object: { uuid: record.root } });
            if (original?._id && isManaged(original)) records.push(...await versions(input, original._id));
        }
        records.sort((a, b) => b.version - a.version);
        if (!legacy || root?.uuid) await includeRecentVersions(input, root?.uuid ?? record.root, records);
        return records;
    }

    async function includeRecentVersions(input, root, records) {
        for (;;) {
            const uuid = versionUuid(context(input), root, records[0].version + 1);
            const next = await exact({ ...input, uuid });
            if (!next || next.root !== root) return;
            records.unshift(next);
        }
    }

    function schedule(input, record) {
        if (closed || !record.uuid) return;
        const scope = context(input);
        const id = json({ ...scope, uuid: record.uuid });
        clearTimeout(timers.get(id));
        timers.delete(id);
        if (!record.rotation?.interval || !['active', 'pending'].includes(lifecycle(record))) return;
        const uuid = record.uuid;
        const due = rotationDue(record);
        const timer = setTimeout(async () => {
            timers.delete(id);
            try {
                if (!closed) await rotate({ ...scope, uuid, [internal]: true });
            } catch (cause) {
                console.error('[CoCreateKMS] Automatic rotation failed.', cause);
                // Hold the reference and re-read on retry.
                if (!closed) {
                    const next = setTimeout(() => {
                        timers.delete(id);
                        if (closed) return;
                        rotate({ ...scope, uuid, [internal]: true }).catch(err =>
                            console.error('[CoCreateKMS] Automatic rotation retry failed.', err));
                    }, 30_000);
                    next.unref?.();
                    timers.set(id, next);
                }
            }
        }, Math.min(MAX_TIMER_DELAY, Math.max(1, due - Date.now())));
        timer.unref?.();
        timers.set(id, timer);
    }

    function rotationDue(record) {
        return Math.max(
            (Date.parse(record.rotation.started ?? record.created?.on ?? record.created ?? record.activates) || 0) + record.rotation.interval,
            Date.parse(record.activates) || 0
        );
    }

    async function read(input) {
        const options = input[internal] ?? {};
        if (!options.secret && !options.authorized) input = await authorize(input, input.material ? 'readMaterial' : 'read');
        let selected;
        if (input.uuid) {
            selected = await exact(input, options.legacy);
            if (selected && options.current) {
                const records = await lineage(input, selected);
                schedule(input, records[0]);
                selected = records.find(record => lifecycle(record) === 'active' &&
                    (!input.algorithm || record.algorithm === input.algorithm));
            }
        } else {
            const { identifier, type, purpose } = input;
            if (!identifier && !(type && purpose)) throw error('Provide uuid, identifier, or type and purpose.');
            const records = await query(input, identifier ? { identifier } : { type, purpose });
            if (identifier) {
                const rootUuid = versionUuid(context(input), identifier, 1);
                const root = await exact({ ...input, uuid: rootUuid });
                if (root && !records.some(record => record.uuid === rootUuid)) records.push(root);
            }
            if (identifier === 'notification.vapid' && !records.some(record => record.version === 1)) {
                const scope = context(input);
                const digest = createHash('sha256')
                    .update(json({ ...scope, purpose: 'web-push-vapid' })).digest('hex');
                const old = await exact({ ...input, uuid: `cocreate-kms-vapid-${digest}` });
                if (old) records.push(old);
            }
            // A classification may match multiple lineages.
            records.sort((a, b) => b.version - a.version);
            if (identifier && records.length) await includeRecentVersions(input, records[0].root, records);
            const latest = new Set();
            for (const record of records) {
                if (latest.has(record.root)) continue;
                latest.add(record.root);
                schedule(input, record);
            }
            const eligible = records.filter(record => lifecycle(record) === 'active' &&
                (!input.algorithm || record.algorithm === input.algorithm));
            if (!identifier) {
                const byLineage = new Map();
                for (const record of eligible)
                    if (!byLineage.has(record.root)) byLineage.set(record.root, record);
                return [...byLineage.values()].map(record => result(record, input, options));
            }
            selected = eligible[0];
        }
        if (selected && (!input.algorithm || selected.algorithm === input.algorithm))
            return result(selected, input, options);
        return null;
    }

    function result(record, input, options) {
        if (!input.material && !options.secret) return metadata(record);
        const status = lifecycle(record);
        if (['deleted', 'destroyed', 'pending'].includes(status) ||
            (status === 'expired' && input.allowExpired !== true) ||
            (status === 'revoked' && input.allowRevoked !== true))
            throw error(`Key version is ${status}.`);
        return { ...record, status };
    }

    async function create(input) {
        const scope = context(input);
        const { identifier, algorithm = ALGORITHM, type = TYPE, dkim } = input;
        const version = input[internal]?.version ?? 1;
        const root = input[internal]?.root;
        // New named lineages and each rotation candidate have a common UUID across workers.
        const uuid = root || identifier ? versionUuid(scope, root ?? identifier, version) : randomUUID();
        if (!root) input = await authorize({ ...input, uuid }, 'create');
        if (type !== TYPE) throw error('Managed keys must have type cryptographic.');
        const purpose = input.purpose ?? (algorithm === ALGORITHM ? ENCRYPTION_PURPOSE : undefined);
        const rotation = rotationFields(input.rotation);
        if (rotation.interval) rotation.started = now();
        if (typeof rotation.verify === 'function') rotation.verify = true;
        const activates = input.activates == null ? undefined : date(input.activates);
        const record = {
            uuid, type, algorithm, version, root: root ?? uuid, status: activates && Date.parse(activates) > Date.now()
                ? 'pending' : 'active',
            ...(identifier && { identifier }),
            ...(purpose && { purpose }),
            ...Object.fromEntries(['name', 'description', 'tags'].filter(field => input[field] != null)
                .map(field => [field, input[field]])),
            ...(Object.keys(rotation).length && { rotation }),
            ...(dkim && { dkim: { domain: dkim.domain.toLowerCase(), selector: dkim.selector } }),
            ...(activates && { activates }),
            ...(input.expires != null && { expires: date(input.expires) })
        };
        const verify = input.verify ?? input.rotation?.verify;
        if (verify) {
            const check = typeof verify === 'function' ? verify : server.kmsConfig?.verify;
            if (!check) throw error('Key verification requires a verification callback.');
            const verified = await check({ key: structuredClone(record), ...scope });
            if ((verified !== true && verified?.verified !== true) ||
                verified?.key && (verified.key.uuid ?? verified.key) !== uuid ||
                verified?.version != null && verified.version !== version)
                throw error('Key verification did not verify the requested version.');
            record.verification = { required: true, status: 'verified' };
        }
        if (DKIM_ALGORITHMS.includes(algorithm)) {
            if (purpose !== 'dkim' || !domainName(dkim?.domain) || !selectorName(dkim?.selector))
                throw error('DKIM keys require purpose "dkim", a valid domain, and a selector.');
            record.key = security.generateKeyPair(algorithm === 'rsa-sha256' ? 'rsa' : 'ed25519',
                algorithm === 'rsa-sha256' ? { modulusLength: 2048 } : undefined);
        } else if (dkim !== undefined) throw error('DKIM metadata requires a DKIM signing algorithm.');
        else if (algorithm === ALGORITHM) record.key = randomBytes(KEY_BYTES).toString('base64url');
        else if (algorithm === 'ES256') record.key = security.generateVapidKeys();
        else throw error(`Unsupported key algorithm: ${algorithm}`);
        const [saved] = await crud(input, 'create', { object: record });
        if (!saved) throw error('Database did not return the created key.');
        const created = normalize(saved);
        schedule(input, created);
        return metadata(created);
    }

    async function update(input) {
        if (!input.uuid) throw error('uuid is required.');
        input = await authorize(input, input[internal]?.action ?? 'update');
        const record = await exact(input);
        if (!record) throw error('Managed key not found.');
        const $set = { root: record.root, ...input[internal]?.fields };
        // Any persisted mutation also migrates the old lineage alias.
        const $unset = { keyRoot: true };
        if (input[internal]?.action === 'destroy') {
            Object.assign($unset, { keyMaterial: true, publicKey: true, privateKey: true });
        }
        for (const field of ['name', 'description', 'tags', 'activates', 'expires']) {
            if (!Object.hasOwn(input, field)) continue;
            if (input[field] == null) $unset[field] = true;
            else $set[field] = ['activates', 'expires'].includes(field) ? date(input[field]) : input[field];
        }
        if (Object.hasOwn(input, 'rotation')) {
            if (input.rotation == null) $unset.rotation = true;
            else {
                const rotation = rotationFields(input.rotation);
                for (const field of ['interval', 'delay', 'verify']) {
                    if (!Object.hasOwn(input.rotation, field)) continue;
                    if (field === 'interval' && rotation.interval != null) $set['rotation.started'] = now();
                    if (rotation[field] == null) $unset[`rotation.${field}`] = true;
                    else $set[`rotation.${field}`] = typeof rotation[field] === 'function' ? true : rotation[field];
                }
            }
        }
        const [saved] = await crud(input, 'update', {
            object: { uuid: input.uuid, $update: { $set, $unset } },
            filter: { query: { uuid: input.uuid, $or: [
                { type: { $in: SUPPORTED_TYPES }, algorithm: ALGORITHM },
                { type: TYPE, algorithm: { $in: ['ES256', 'ECDSA-P256'] } }
            ] }, limit: 1 }
        });
        if (!saved || !isManaged(saved)) throw error('Managed key not found.');
        const updatedRecord = normalize(saved);
        schedule(input, updatedRecord);
        return metadata(updatedRecord);
    }

    async function rotate(input) {
        input = await authorize(input, 'rotate');
        const selected = await read({ ...input, material: false, [internal]: { authorized: true } });
        if (!selected) throw error('Managed key not found.');
        const [latest] = await lineage(input, selected);
        if (input[internal] === true) {
            if (latest.uuid !== input.uuid) {
                schedule(input, latest);
                return metadata(latest);
            }
            if (!latest.rotation?.interval || !['active', 'pending'].includes(lifecycle(latest))) return metadata(latest);
            if (Date.now() < rotationDue(latest)) {
                schedule(input, latest);
                return metadata(latest);
            }
        }
        const root = /^[a-f\d]{24}$/i.test(latest.root)
            ? (await exact({ ...input, uuid: latest.root }, true))?.uuid : latest.root;
        if (!root) throw error('Key lineage root UUID is missing.');
        const version = latest.version + 1;
        const delay = input.delay ?? latest.rotation?.delay ?? DEFAULT_ROTATION_DELAY;
        if (!Number.isFinite(delay) || delay < 0) throw error('delay must be non-negative milliseconds.');
        const candidate = {
            ...context(input), userId: input.userId, apikey: input.apikey,
            identifier: latest.identifier, purpose: latest.purpose, algorithm: latest.algorithm,
            name: latest.name, description: latest.description, tags: latest.tags,
            dkim: latest.dkim,
            rotation: latest.rotation, expires: latest.expires,
            activates: delay ? Date.now() + delay : undefined, verify: input.verify,
            [internal]: { root, version }
        };
        try {
            return await create(candidate);
        } catch (cause) {
            if (!/duplicate identity|UUID already exists/i.test(cause.message)) throw cause;
            const winner = await read({ ...context(input), uuid: versionUuid(context(input), root, version) });
            if (!winner) throw cause;
            return winner;
        }
    }

    async function signDkim(input = {}) {
        if (!DKIM_ALGORITHMS.includes(input.algorithm) || !Buffer.isBuffer(input.data) ||
            !domainName(input.domain) || !selectorName(input.selector)) throw error('Invalid DKIM signing request.');
        input = await authorize({ ...input, key: input.uuid ?? input.identifier }, 'signDkim');
        const record = await read({ ...input, material: true, algorithm: input.algorithm,
            [internal]: { secret: true, current: true } });
        if (!record || record.purpose !== 'dkim' || record.algorithm !== input.algorithm ||
            record.dkim?.domain !== input.domain.toLowerCase() || record.dkim?.selector !== input.selector)
            throw error('DKIM key scope or algorithm does not match the signing request.');
        return cryptoSign(input.algorithm === 'rsa-sha256' ? 'RSA-SHA256' : null, input.data, record.key.privateKey);
    }

    async function readDkimPublicKey(input = {}) {
        if (!domainName(input.domain) || !selectorName(input.selector)) throw error('Invalid DKIM key scope.');
        const record = await read({ ...input, material: false, purpose: 'dkim' });
        if (!record || record.dkim?.domain !== input.domain.toLowerCase() || record.dkim?.selector !== input.selector)
            return null;
        return dkimPublicRecord(record);
    }

    function mark(input, action, field, value) {
        return update({ ...context(input), uuid: input.uuid, userId: input.userId, apikey: input.apikey,
            [internal]: { action, fields: { [field]: value, status: field === 'key' ? 'destroyed' : field } }
        });
    }

    async function encrypt(input = {}) {
        input = await authorize(input, 'encrypt');
        if (!Object.hasOwn(input, 'data')) throw error('data is required.');
        const key = await read({ ...input, material: false, algorithm: ALGORITHM, [internal]: { secret: true, current: true } });
        if (!key) throw error('No eligible encryption key was found.');
        const keyMaterial = Buffer.from(key.key, 'base64url');
        if (keyMaterial.length !== KEY_BYTES) throw error('Stored key material is invalid.');
        const dek = randomBytes(KEY_BYTES);
        let plaintext, encoding;
        if (Buffer.isBuffer(input.data)) { plaintext = input.data; encoding = 'buffer'; }
        else if (typeof input.data === 'string') { plaintext = Buffer.from(input.data); encoding = 'string'; }
        else {
            const serialized = JSON.stringify(input.data);
            if (serialized === undefined) throw error('data must be JSON serializable.');
            plaintext = Buffer.from(serialized);
            encoding = 'json';
        }
        const metadataBase = {
            format: 2,
            key: key.uuid,
            version: key.version,
            algorithm: ALGORITHM,
            encoding,
            context: input.context ?? null
        };
        const aad = Buffer.from(json(metadataBase));
        try {
            const encrypted = encryptBytes(plaintext, dek, aad);
            const wrapped = encryptBytes(dek, keyMaterial, Buffer.from(json({ key: metadataBase.key, version: key.version, purpose: 'wrap-DEK' })));
            const wrappedDEK = Buffer.from(JSON.stringify(wrapped)).toString('base64url');
            return {
                data: encrypted.ciphertext,
                metadata: { ...metadataBase, iv: encrypted.iv, tag: encrypted.tag, wrappedDEK }
            };
        } finally {
            dek.fill(0);
            keyMaterial.fill(0);
        }
    }

    async function decrypt(input = {}) {
        const metadata = input.metadata;
        if (typeof input.data !== 'string' || !metadata?.key) throw error('data and metadata.key are required.');
        input = await authorize({ ...input, uuid: metadata.key }, 'decrypt');
        if (![1, 2].includes(metadata.format) || metadata.algorithm !== ALGORITHM)
            throw error('Unsupported encryption metadata.');
        const key = await read({ ...input, material: false, uuid: metadata.key, algorithm: ALGORITHM,
            [internal]: { secret: true, legacy: metadata.format === 1 }
        });
        if (!key) throw error(`Key version not found: ${metadata.key}`);
        if (key.version !== metadata.version) throw error('Key version does not match encryption metadata.');
        const keyMaterial = Buffer.from(key.key, 'base64url');
        const wrapAad = Buffer.from(json({ key: metadata.key, version: key.version, purpose: 'wrap-DEK' }));
        const wrappedDEK = JSON.parse(Buffer.from(metadata.wrappedDEK, 'base64url').toString('utf8'));
        let dek, plaintext;
        try {
            dek = decryptBytes(wrappedDEK, keyMaterial, wrapAad);
            const metadataBase = {
                format: metadata.format,
                key: metadata.key,
                version: metadata.version,
                algorithm: metadata.algorithm,
                encoding: metadata.encoding,
                context: metadata.context ?? null
            };
            plaintext = decryptBytes({ ciphertext: input.data, iv: metadata.iv, tag: metadata.tag }, dek, Buffer.from(json(metadataBase)));
            if (metadata.encoding === 'buffer') return { data: Buffer.from(plaintext) };
            if (metadata.encoding === 'json') return { data: JSON.parse(plaintext.toString('utf8')) };
            return { data: plaintext.toString('utf8') };
        } finally {
            keyMaterial.fill(0);
            dek?.fill(0);
            plaintext?.fill(0);
        }
    }

    const api = {
        security, create, read, update, rotate, encrypt, decrypt, signDkim, readDkimPublicKey,
        delete: input => mark(input, 'delete', 'deleted', input.userId ?? input.by ?? 'system'),
        revoke: input => mark(input, 'revoke', 'revoked', input.userId ?? input.by ?? 'system'),
        setExpiration(input) {
            if (!Object.hasOwn(input, 'expires')) throw error('expires is required.');
            return update({ ...context(input), uuid: input.uuid, userId: input.userId,
                apikey: input.apikey, expires: input.expires, [internal]: { action: 'setExpiration' } });
        },
        destroy(input) {
            if (!input.uuid || input.confirm !== input.uuid || input.dependenciesCleared !== true)
                throw error('destroy requires confirm equal to the version UUID and dependenciesCleared: true.');
            return mark(input, 'destroy', 'key', null);
        },
        close() {
            closed = true;
            for (const timer of timers.values()) clearTimeout(timer);
            timers.clear();
            instances.delete(server);
        }
    };
    instances.set(server, api);
    return api;
}

export default { init };
