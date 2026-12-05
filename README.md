# pq-ethereum

Reference tooling for the post quantum account, signing and encryption standards on Ethereum. One library implements the standards so a wallet, a dapp or a framework adds post quantum support by importing it rather than by rolling its own.

## The standards

- EIP-8800, precompiles for SLH-DSA verification.
- ERC-8801, the post quantum account, which authenticates a user operation with a post quantum signature.
- ERC-8802, post quantum typed data signatures over the EIP-712 hash through the ERC-1271 interface.
- ERC-8803, post quantum encryption to an account under an ML-KEM public key.
- ERC-8804, the cryptographic capability declaration a contract publishes about itself.

All five share one scheme byte registry, so a scheme is named the same way across the account, the signing, the encryption and the discovery.

## The library

The JavaScript library runs today. It generates keys, builds the self describing credential and signature encodings, signs over a digest and seals data with the ML-KEM envelope, for the module lattice and the hash based families. The verification on chain depends on the precompiles of EIP-8355 and EIP-8800, so the Solidity in `contracts` is the on chain reference that those precompiles complete.

```
npm install
npm test
```

```js
import { generateKey, encodeCredential, sign, verify, encryptToCredential, decrypt } from '@quantovainc/pq-ethereum';

// A post quantum account on ML-DSA-65.
const key = generateKey(0x02);
const credential = encodeCredential(0x02, key.publicKey);
const signature = sign(0x02, digest32, key.secretKey);
const valid = verify(0x02, key.publicKey, digest32, signature);

// Encryption to an account on ML-KEM-768.
const enc = generateKey(0x22);
const payload = encryptToCredential(encodeCredential(0x22, enc.publicKey), data);
const plaintext = decrypt(0x22, enc.secretKey, payload);
```

## Schemes

| Byte | Scheme | Use |
| - | - | - |
| `0x01` `0x02` `0x03` | ML-DSA-44, 65, 87 | signature |
| `0x11` `0x12` `0x13` | SLH-DSA-SHA2-128s, 192s, 256s | signature |
| `0x21` `0x22` `0x23` | ML-KEM-512, 768, 1024 | encryption |

## Contracts

`contracts` holds the Solidity reference. `PQVerifier` dispatches a signature to the precompile for a scheme. `PostQuantumAccount` implements ERC-8801, ERC-8802, ERC-8803 and ERC-8804 over that verifier. The precompile addresses are placeholders until EIP-8355 and EIP-8800 are scheduled.

## License

Apache-2.0.
