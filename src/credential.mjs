// The self describing encodings. A credential is scheme ++ publicKey. A
// signature carried in a user operation or a typed data check is scheme ++
// signature. Both carry one scheme byte in front, so a reader dispatches on a
// named scheme rather than on a length.
import { signatureScheme, encryptionScheme, isSignatureScheme } from './schemes.mjs';

const concat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; };

export const encodeCredential = (schemeByte, publicKey) => {
  const s = isSignatureScheme(schemeByte) ? signatureScheme(schemeByte) : encryptionScheme(schemeByte);
  if (publicKey.length !== s.publicKey) throw new Error(`${s.name} public key must be ${s.publicKey} bytes`);
  return concat(Uint8Array.of(schemeByte), publicKey);
};

export const decodeCredential = (bytes) => {
  const schemeByte = bytes[0];
  const publicKey = bytes.subarray(1);
  const s = isSignatureScheme(schemeByte) ? signatureScheme(schemeByte) : encryptionScheme(schemeByte);
  if (publicKey.length !== s.publicKey) throw new Error(`${s.name} public key must be ${s.publicKey} bytes`);
  return { scheme: schemeByte, publicKey };
};

export const encodeSignature = (schemeByte, signature) => {
  const s = signatureScheme(schemeByte);
  if (signature.length !== s.signature) throw new Error(`${s.name} signature must be ${s.signature} bytes`);
  return concat(Uint8Array.of(schemeByte), signature);
};

export const decodeSignature = (bytes) => {
  const schemeByte = bytes[0];
  const signature = bytes.subarray(1);
  const s = signatureScheme(schemeByte);
  if (signature.length !== s.signature) throw new Error(`${s.name} signature must be ${s.signature} bytes`);
  return { scheme: schemeByte, signature };
};
