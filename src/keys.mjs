import { signatureScheme, encryptionScheme, isSignatureScheme } from './schemes.mjs';

export const generateKey = (schemeByte, seed) => {
  const s = isSignatureScheme(schemeByte) ? signatureScheme(schemeByte) : encryptionScheme(schemeByte);
  const kp = seed ? s.impl.keygen(seed) : s.impl.keygen();
  return { scheme: schemeByte, publicKey: kp.publicKey, secretKey: kp.secretKey };
};
