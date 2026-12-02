import {createKMS} from './core/index.js';
import {createWebAuthn} from './client/webauthn.js';
import {createClientKeyManager} from './client/key-manager.js';
const kms=createKMS(globalThis.crypto);
export const webauthn=createWebAuthn();
export {createWebAuthn,createClientKeyManager};
export const {crypto,aes,hkdf,wrapping,envelope,sha256,ed25519,rsa,encoding,jwt,jws,jwk}=kms;
export default Object.freeze({...kms,webauthn,createWebAuthn,createClientKeyManager});
