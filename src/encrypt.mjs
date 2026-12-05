// The ERC-8803 encryption envelope. A sender encapsulates a shared secret to the
// account ML-KEM public key, then seals the data under that secret with
// AES-256-GCM. The payload is scheme ++ encapsulation ++ nonce ++ ciphertext ++
// tag. Only the account holder, who holds the ML-KEM secret key, can open it.
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { encryptionScheme } from './schemes.mjs';
import { decodeCredential } from './credential.mjs';

const concat = (...parts) => { let n = 0; for (const p of parts) n += p.length; const o = new Uint8Array(n); let i = 0; for (const p of parts) { o.set(p, i); i += p.length; } return o; };

export const encryptToCredential = (credential, data) => {
  const { scheme, publicKey } = decodeCredential(credential);
  const s = encryptionScheme(scheme);
  const enc = s.impl.encapsulate(publicKey);
  const encapsulation = enc.cipherText ?? enc.ciphertext;
  const sharedSecret = enc.sharedSecret ?? enc.sharedKey;
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', Buffer.from(sharedSecret), nonce);
  const ciphertext = concat(cipher.update(data), cipher.final());
  const tag = cipher.getAuthTag();
  return concat(Uint8Array.of(scheme), encapsulation, nonce, ciphertext, tag);
};

export const decrypt = (schemeByte, secretKey, payload) => {
  const s = encryptionScheme(schemeByte);
  if (payload[0] !== schemeByte) throw new Error('payload scheme does not match key');
  let o = 1;
  const encapsulation = payload.subarray(o, o + s.encapsulation); o += s.encapsulation;
  const nonce = payload.subarray(o, o + 12); o += 12;
  const tag = payload.subarray(payload.length - 16);
  const ciphertext = payload.subarray(o, payload.length - 16);
  const sharedSecret = s.impl.decapsulate(encapsulation, secretKey);
  const decipher = createDecipheriv('aes-256-gcm', Buffer.from(sharedSecret), nonce);
  decipher.setAuthTag(tag);
  return concat(decipher.update(ciphertext), decipher.final());
};
