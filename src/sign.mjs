// Signing and verifying over a 32 byte digest, which is the user operation hash
// of ERC-8801 or the EIP-712 hash of ERC-8802. The pure variant with an empty
// context string is used, so the digest is signed as the message, which is what
// the precompile verifies as pubkey ++ signature ++ digest.
import { signatureScheme } from './schemes.mjs';
import { encodeSignature, decodeSignature } from './credential.mjs';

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
