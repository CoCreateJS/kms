import {webcrypto} from 'node:crypto';
import {createKMS} from './core/index.js';
import managed, {init} from './index.js'; // Existing KMS implementation (unchanged)
import {createClientKeyAccessServer,createWebAuthnServer} from './server/index.js';
import kms from './node-kms.js';
const standalone=createKMS(webcrypto);
export const {crypto,aes,hkdf,wrapping,envelope,sha256,ed25519,rsa,encoding,jwt,jws,jwk}=standalone;
export {init};
export {kms};
export {createWebAuthnServer};
export {createClientKeyAccessServer};
export default Object.freeze({...managed,...standalone,createWebAuthnServer,createClientKeyAccessServer,kms});
