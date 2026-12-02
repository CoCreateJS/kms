import {createJOSE} from './jose.js';
// Portable KMS primitives. No Node imports; requires Web Crypto (secure context in browsers).
const enc = new TextEncoder();
const bytes = value => typeof value === 'string' ? enc.encode(value) : value instanceof Uint8Array ? value : value instanceof ArrayBuffer ? new Uint8Array(value) : (() => { throw new TypeError('Expected string or bytes'); })();
const b64 = value => { const a = bytes(value); let s = ''; for (let i=0;i<a.length;i+=8192) s += String.fromCharCode(...a.subarray(i,i+8192)); return btoa(s); };
const unb64 = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
export const encoding = Object.freeze({
    base64Encode: b64, base64Decode: unb64,
    base64urlEncode: value => b64(value).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,''),
    base64urlDecode: value => { if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) throw new TypeError('Invalid base64url'); const decoded=unb64(value.replaceAll('-','+').replaceAll('_','/') + '='.repeat((4-value.length%4)%4)); if (b64(decoded).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')!==value) throw new TypeError('Invalid base64url'); return decoded; },
    hexEncode: value => Array.from(bytes(value), b => b.toString(16).padStart(2,'0')).join(''),
    hexDecode: value => { if (typeof value !== 'string' || value.length%2 || !/^[0-9a-f]*$/i.test(value)) throw new TypeError('Invalid hex'); return Uint8Array.from(value.match(/../g) || [], x => parseInt(x,16)); }
});
const hashName = name => ({sha256:'SHA-256',sha384:'SHA-384',sha512:'SHA-512'})[String(name).toLowerCase().replaceAll('-','')] || (()=>{throw new RangeError('Unsupported hash')})();
const algName = name => String(name).toLowerCase();
const rsaAlg = {name:'RSA-PSS',hash:'SHA-256'};
const isCryptoKey = value => value && typeof value === 'object' && typeof value.type === 'string' && value.algorithm && Array.isArray(value.usages);
export function createKMS(webcrypto) {
    if (!webcrypto?.subtle || !webcrypto?.getRandomValues) throw new Error('Web Crypto is required');
    const {subtle} = webcrypto;
    const randomBytes = length => { if (!Number.isSafeInteger(length) || length<1 || length>65536) throw new RangeError('Invalid random length'); return webcrypto.getRandomValues(new Uint8Array(length)); };
    const aesKey = async (key, algorithm, usage) => {
        const expected = algorithm === 'aes-128-gcm' ? 128 : algorithm === 'aes-256-gcm' ? 256 : null;
        if (!expected) throw new RangeError('Unsupported AES-GCM key algorithm');
        if (isCryptoKey(key)) {
            if (key.algorithm.name !== 'AES-GCM' || key.algorithm.length !== expected || !key.usages.includes(usage))
                throw new TypeError(`CryptoKey must be an AES-${expected}-GCM key with ${usage} usage`);
            return key;
        }
        const raw = bytes(key);
        if (raw.length * 8 !== expected) throw new RangeError('Invalid AES key length');
        return subtle.importKey('raw', raw, 'AES-GCM', false, [usage]);
    };
    const hash = async (data,{algorithm='sha256',encoding:format='hex'}={}) => { const result=new Uint8Array(await subtle.digest(hashName(algorithm),bytes(data))); return format==='bytes'?result:format==='hex'?encoding.hexEncode(result):format==='base64url'?encoding.base64urlEncode(result):(()=>{throw new RangeError('Invalid output encoding')})(); };
    const hmac = async (data,key,{algorithm='sha256',encoding:format='hex'}={}) => { const name=hashName(algorithm); const k=await subtle.importKey('raw',bytes(key),{name:'HMAC',hash:name},false,['sign']); const result=new Uint8Array(await subtle.sign('HMAC',k,bytes(data))); return format==='bytes'?result:format==='hex'?encoding.hexEncode(result):format==='base64url'?encoding.base64urlEncode(result):(()=>{throw new RangeError('Invalid output encoding')})(); };
    const generateKey = async ({algorithm='aes-256-gcm',extractable=true}={}) => { const a=algName(algorithm); if (a==='aes-256-gcm'||a==='aes-128-gcm') return randomBytes(a==='aes-256-gcm'?32:16); if (a==='hmac-sha256'||a==='hmac-sha384'||a==='hmac-sha512') return randomBytes(32); throw new RangeError('Unsupported key algorithm'); };
    const generateCryptoKey = async ({algorithm='aes-256-gcm',extractable=false,usages=['encrypt','decrypt']}={}) => { const a=algName(algorithm),length=a==='aes-256-gcm'?256:a==='aes-128-gcm'?128:null; if(!length) throw new RangeError('Unsupported CryptoKey algorithm'); return subtle.generateKey({name:'AES-GCM',length},extractable,usages); };
    const generateKeyPair = async ({algorithm='ed25519',modulusLength=3072,extractable=true}={}) => { const a=algName(algorithm); if(a==='ed25519') return subtle.generateKey('Ed25519',extractable,['sign','verify']); if(a==='rsa'||a==='rsa-pss-sha256') { if(!Number.isSafeInteger(modulusLength)||modulusLength<2048) throw new RangeError('RSA modulusLength must be >=2048'); return subtle.generateKey({...rsaAlg,modulusLength,publicExponent:new Uint8Array([1,0,1])},extractable,['sign','verify']); } throw new RangeError('Unsupported key pair algorithm'); };
    const encrypt = async (data,key,{algorithm='aes-256-gcm',aad,iv}={}) => { const a=algName(algorithm); if(!['aes-256-gcm','aes-128-gcm'].includes(a)) throw new RangeError('Unsupported encryption algorithm'); if(iv!==undefined) throw new RangeError('GCM nonces are generated internally'); const nonce=randomBytes(12); const k=await aesKey(key,a,'encrypt'); const output=new Uint8Array(await subtle.encrypt({name:'AES-GCM',iv:nonce,tagLength:128,...(aad===undefined?{}:{additionalData:bytes(aad)})},k,bytes(data))); return {algorithm:a,iv:encoding.base64urlEncode(nonce),ciphertext:encoding.base64urlEncode(output.subarray(0,-16)),tag:encoding.base64urlEncode(output.subarray(-16))}; };
    const decrypt = async (envelope,key,{aad}={}) => { const a=algName(envelope?.algorithm); if(!['aes-256-gcm','aes-128-gcm'].includes(a)) throw new RangeError('Unsupported encryption algorithm'); const iv=encoding.base64urlDecode(envelope.iv),tag=encoding.base64urlDecode(envelope.tag),ciphertext=encoding.base64urlDecode(envelope.ciphertext); if(iv.length!==12||tag.length!==16) throw new RangeError('Invalid GCM envelope'); const k=await aesKey(key,a,'decrypt'); const combined=new Uint8Array(ciphertext.length+16); combined.set(ciphertext);combined.set(tag,ciphertext.length); return new Uint8Array(await subtle.decrypt({name:'AES-GCM',iv,tagLength:128,...(aad===undefined?{}:{additionalData:bytes(aad)})},k,combined)); };
    const deriveBits = async (material,{salt,info,length=256,hash='sha256'}={}) => {
        const digestSize = {sha256:8160,sha384:12240,sha512:16320}[String(hash).toLowerCase().replaceAll('-','')];
        if (!digestSize) throw new RangeError('Unsupported HKDF hash');
        if (!Number.isSafeInteger(length) || length < 1 || length > digestSize) throw new RangeError(`HKDF length must be 1..${digestSize} bits for ${hash}`);
        const key = isCryptoKey(material) ? material : await subtle.importKey('raw', bytes(material), 'HKDF', false, ['deriveBits']);
        if (key.algorithm.name !== 'HKDF' || !key.usages.includes('deriveBits')) throw new TypeError('HKDF CryptoKey with deriveBits usage required');
        return new Uint8Array(await subtle.deriveBits({name:'HKDF',hash:hashName(hash),salt:salt === undefined ? new Uint8Array(0) : bytes(salt),info:info === undefined ? new Uint8Array(0) : bytes(info)},key,length));
    };
    const deriveKey = async (material,{salt,info,hash='sha256',algorithm='aes-256-gcm',extractable=false,usages=['encrypt','decrypt']}={}) => {
        const name=algName(algorithm),length=name==='aes-256-gcm'?256:name==='aes-128-gcm'?128:null;
        if(!length) throw new RangeError('Unsupported derived key algorithm');
        const key=isCryptoKey(material)?material:await subtle.importKey('raw',bytes(material),'HKDF',false,['deriveKey']);
        if(key.algorithm.name!=='HKDF'||!key.usages.includes('deriveKey')) throw new TypeError('HKDF CryptoKey with deriveKey usage required');
        return subtle.deriveKey({name:'HKDF',hash:hashName(hash),salt:salt===undefined?new Uint8Array(0):bytes(salt),info:info===undefined?new Uint8Array(0):bytes(info)},key,{name:'AES-GCM',length},extractable,usages);
    };
    const wrap = async (material,key,{algorithm='aes-256-gcm',aad}={}) => {
        if(isCryptoKey(material)) throw new TypeError('wrap accepts raw key bytes; use storage-specific CryptoKey cloning for non-extractable keys');
        return encrypt(bytes(material),key,{algorithm,aad});
    };
    const unwrap = async (envelope,key,{aad,format='bytes',algorithm='aes-256-gcm',usages=['encrypt','decrypt'],extractable=false}={}) => {
        const raw=await decrypt(envelope,key,{aad});
        if(format==='bytes') return raw;
        if(format==='cryptoKey') return subtle.importKey('raw',raw,{name:'AES-GCM'},extractable,usages);
        throw new RangeError('format must be bytes or cryptoKey');
    };
    const envelopeEncrypt = async (data,key,{algorithm='aes-256-gcm',aad}={}) => {
        const dataKey=await generateKey({algorithm});
        const encrypted=await encrypt(data,dataKey,{algorithm,aad});
        const wrappedKey=await wrap(dataKey,key,{algorithm,aad});
        return {format:1,algorithm,encrypted,wrappedKey};
    };
    const envelopeDecrypt = async (envelope,key,{aad}={}) => {
        if(envelope?.format!==1||!envelope.encrypted||!envelope.wrappedKey) throw new TypeError('Invalid envelope encryption value');
        if(envelope.algorithm!==envelope.encrypted.algorithm||envelope.algorithm!==envelope.wrappedKey.algorithm) throw new TypeError('Envelope algorithms do not match');
        const dataKey=await unwrap(envelope.wrappedKey,key,{aad,algorithm:envelope.algorithm});
        return decrypt(envelope.encrypted,dataKey,{aad});
    };
    const sign = async (data,key,{algorithm='ed25519',encoding:format='base64url'}={}) => { const a=algName(algorithm),params=a==='ed25519'?'Ed25519':a==='rsa-pss-sha256'?{name:'RSA-PSS',saltLength:32}:null; if(!params) throw new RangeError('Unsupported signing algorithm'); const result=new Uint8Array(await subtle.sign(params,key,bytes(data))); return format==='bytes'?result:format==='base64url'?encoding.base64urlEncode(result):(()=>{throw new RangeError('Invalid signature encoding')})(); };
    const verify = async (data,signature,key,{algorithm='ed25519',encoding:format='base64url'}={}) => { const a=algName(algorithm),params=a==='ed25519'?'Ed25519':a==='rsa-pss-sha256'?{name:'RSA-PSS',saltLength:32}:null; if(!params) throw new RangeError('Unsupported signing algorithm'); return subtle.verify(params,key,typeof signature==='string'&&format==='base64url'?encoding.base64urlDecode(signature):bytes(signature),bytes(data)); };
    const exportKey = async (key,{format='jwk'}={}) => { if(!['jwk','spki','pkcs8','raw'].includes(format)) throw new RangeError('Invalid key format'); return subtle.exportKey(format,key); };
    const importKey = async (material,{algorithm='ed25519',format='jwk',usage,extractable=true}={}) => { const a=algName(algorithm),hmac=a==='hmac-sha256'||a==='hmac-sha384'||a==='hmac-sha512',aes=a==='aes-256-gcm'||a==='aes-128-gcm',params=a==='ed25519'?'Ed25519':a==='rsa-pss-sha256'?rsaAlg:hmac?{name:'HMAC',hash:hashName(a.slice(5))}:aes?'AES-GCM':null; if(!params) throw new RangeError('Unsupported key algorithm'); const usages=usage===undefined?(aes?['encrypt','decrypt']:hmac?['sign','verify']:['verify']):Array.isArray(usage)?usage:[usage]; return subtle.importKey(format,material,params,extractable,usages); };
    const crypto=Object.freeze({hash,hmac,randomBytes,generateKey,generateCryptoKey,generateKeyPair,deriveBits,deriveKey,wrap,unwrap,envelopeEncrypt,envelopeDecrypt,encrypt,decrypt,sign,verify,importKey,exportKey});
    const aes=Object.freeze({generateKey:options=>generateKey({...options,algorithm:options?.algorithm??'aes-256-gcm'}),generateCryptoKey:options=>generateCryptoKey({...options,algorithm:options?.algorithm??'aes-256-gcm'}),encrypt:(data,key,options={})=>encrypt(data,key,{...options,algorithm:options.algorithm??'aes-256-gcm'}),decrypt});
    const sha256=Object.freeze({hash:(data,options={})=>hash(data,{...options,algorithm:'sha256'})});
    const ed25519=Object.freeze({generateKeyPair:()=>generateKeyPair({algorithm:'ed25519'}),sign:(data,key,options={})=>sign(data,key,{...options,algorithm:'ed25519'}),verify:(data,sig,key,options={})=>verify(data,sig,key,{...options,algorithm:'ed25519'})});
    const rsa=Object.freeze({generateKeyPair:options=>generateKeyPair({...options,algorithm:'rsa'}),pss:Object.freeze({sign:(data,key,options={})=>sign(data,key,{...options,algorithm:'rsa-pss-sha256'}),verify:(data,sig,key,options={})=>verify(data,sig,key,{...options,algorithm:'rsa-pss-sha256'})})});
    const hkdf=Object.freeze({deriveBits,deriveKey});
    const wrapping=Object.freeze({wrap,unwrap});
    const envelope=Object.freeze({encrypt:envelopeEncrypt,decrypt:envelopeDecrypt});
    return Object.freeze({crypto,aes,hkdf,wrapping,envelope,sha256,ed25519,rsa,encoding,...createJOSE(webcrypto,encoding)});
}
