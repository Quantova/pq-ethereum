// The scheme registry shared by the post quantum account, typed data, encryption
// and capability standards. A scheme is named by a single byte. A signature
// scheme maps to a verification precompile and fixed key and signature sizes. An
// encryption scheme maps to an ML-KEM parameter set and fixed key and
// encapsulation sizes. Every scheme here is a NIST standardised post quantum
// algorithm.
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256s,
} from '@noble/post-quantum/slh-dsa.js';
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

// The reserved byte for any classical scheme a contract still uses.
export const CLASSICAL = 0x00;

export const SIGNATURE_SCHEMES = {
  0x01: { name: 'ML-DSA-44', impl: ml_dsa44, publicKey: 1312, signature: 2420 },
  0x02: { name: 'ML-DSA-65', impl: ml_dsa65, publicKey: 1952, signature: 3309 },
  0x03: { name: 'ML-DSA-87', impl: ml_dsa87, publicKey: 2592, signature: 4627 },
  0x11: { name: 'SLH-DSA-SHA2-128s', impl: slh_dsa_sha2_128s, publicKey: 32, signature: 7856 },
  0x12: { name: 'SLH-DSA-SHA2-192s', impl: slh_dsa_sha2_192s, publicKey: 48, signature: 16224 },
  0x13: { name: 'SLH-DSA-SHA2-256s', impl: slh_dsa_sha2_256s, publicKey: 64, signature: 29792 },
};

export const ENCRYPTION_SCHEMES = {
  0x21: { name: 'ML-KEM-512', impl: ml_kem512, publicKey: 800, encapsulation: 768 },
  0x22: { name: 'ML-KEM-768', impl: ml_kem768, publicKey: 1184, encapsulation: 1088 },
  0x23: { name: 'ML-KEM-1024', impl: ml_kem1024, publicKey: 1568, encapsulation: 1568 },
};

export const isSignatureScheme = (b) => Object.prototype.hasOwnProperty.call(SIGNATURE_SCHEMES, b);
export const isEncryptionScheme = (b) => Object.prototype.hasOwnProperty.call(ENCRYPTION_SCHEMES, b);
export const isPostQuantum = (b) => isSignatureScheme(b) || isEncryptionScheme(b);

export const signatureScheme = (b) => {
  const s = SIGNATURE_SCHEMES[b];
  if (!s) throw new Error(`unknown signature scheme byte 0x${b.toString(16)}`);
  return s;
};

export const encryptionScheme = (b) => {
  const s = ENCRYPTION_SCHEMES[b];
  if (!s) throw new Error(`unknown encryption scheme byte 0x${b.toString(16)}`);
  return s;
};
