// Key generation for a scheme byte. Returns the raw public and secret keys of
// the underlying scheme, at the fixed sizes the registry records.
import { signatureScheme, encryptionScheme, isSignatureScheme } from './schemes.mjs';

export const generateKey = (schemeByte, seed) => {
  const s = isSignatureScheme(schemeByte) ? signatureScheme(schemeByte) : encryptionScheme(schemeByte);
  const kp = seed ? s.impl.keygen(seed) : s.impl.keygen();
  return { scheme: schemeByte, publicKey: kp.publicKey, secretKey: kp.secretKey };
};
