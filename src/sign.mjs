import { signatureScheme } from './schemes.mjs';
import { encodeSignature, decodeSignature } from './credential.mjs';

// Sign the 32 byte digest directly, pure variant with empty context, so the precompile checks pubkey ++ sig ++ digest.
export const sign = (schemeByte, digest, secretKey) => {
  if (digest.length !== 32) throw new Error('digest must be 32 bytes');
  const raw = signatureScheme(schemeByte).impl.sign(digest, secretKey);
  return encodeSignature(schemeByte, raw);
};

export const verify = (schemeByte, publicKey, digest, encodedSignature) => {
  if (digest.length !== 32) throw new Error('digest must be 32 bytes');
  const { scheme, signature } = decodeSignature(encodedSignature);
  if (scheme !== schemeByte) return false;
  return signatureScheme(schemeByte).impl.verify(signature, digest, publicKey);
};
