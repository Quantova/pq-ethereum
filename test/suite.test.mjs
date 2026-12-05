import { randomBytes } from 'node:crypto';
import {
  SIGNATURE_SCHEMES, ENCRYPTION_SCHEMES, isPostQuantum,
  generateKey, encodeCredential, decodeCredential, sign, verify,
  encryptToCredential, decrypt,
} from '../src/index.mjs';

let pass = 0, fail = 0;
const ok = (n, c) => { if (c) { pass++; } else { fail++; console.error('  FAIL', n); } };
const digest = () => Uint8Array.from(randomBytes(32));

// Signature schemes: keygen, credential roundtrip, sign, verify, reject tampering.
for (const b of Object.keys(SIGNATURE_SCHEMES).map(Number)) {
  const s = SIGNATURE_SCHEMES[b];
  const k = generateKey(b);
  ok(`${s.name} pk size`, k.publicKey.length === s.publicKey);
  const cred = encodeCredential(b, k.publicKey);
  ok(`${s.name} credential roundtrip`, decodeCredential(cred).scheme === b && decodeCredential(cred).publicKey.length === s.publicKey);
  const d = digest();
  const sig = sign(b, d, k.secretKey);
  ok(`${s.name} signature size`, sig.length === s.signature + 1 && sig[0] === b);
  ok(`${s.name} verify valid`, verify(b, k.publicKey, d, sig) === true);
  const bad = Uint8Array.from(sig); bad[5] ^= 1;
  ok(`${s.name} reject tampered sig`, verify(b, k.publicKey, d, bad) === false);
  ok(`${s.name} reject wrong digest`, verify(b, k.publicKey, digest(), sig) === false);
  ok(`${s.name} isPostQuantum`, isPostQuantum(b));
}

// Encryption schemes: keygen, encrypt to credential, decrypt, reject tampering.
for (const b of Object.keys(ENCRYPTION_SCHEMES).map(Number)) {
  const s = ENCRYPTION_SCHEMES[b];
  const k = generateKey(b);
  ok(`${s.name} ek size`, k.publicKey.length === s.publicKey);
  const cred = encodeCredential(b, k.publicKey);
  const data = new TextEncoder().encode('sealed bid 42 ether, nonce ' + s.name);
  const payload = encryptToCredential(cred, data);
  ok(`${s.name} payload scheme + sizes`, payload[0] === b && payload.length === 1 + s.encapsulation + 12 + data.length + 16);
  const out = decrypt(b, k.secretKey, payload);
  ok(`${s.name} decrypt roundtrip`, Buffer.from(out).equals(Buffer.from(data)));
  const tampered = Uint8Array.from(payload); tampered[tampered.length - 1] ^= 1;
  let rejected = false; try { decrypt(b, k.secretKey, tampered); } catch { rejected = true; }
  ok(`${s.name} reject tampered payload`, rejected);
}

console.log(`\npq-ethereum reference library: ${pass}/${pass + fail} passed`);
if (fail > 0) process.exit(1);
