# GPS-Cryptography — ZK-Friendly Sponge Hash, Merkle Proofs & Float-Free Duplex AEAD

**240-constraint BN254 zero-knowledge hash (`GPS-Sponge`), ZK Merkle inclusion (`GPSMerkleProof`), and 512-bit float-free duplex-sponge authenticated encryption (`GPS-AEAD`) built from Geometric Prime Square (GPS-240) resonator math.**

[![Release v1.1.0](https://img.shields.io/badge/release-v1.1.0-blue)](https://github.com/rathodudayy/gps-cryptography/releases/tag/v1.1.0)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![ORCID](https://img.shields.io/badge/ORCID-0009--0005--5042--4586-brightgreen)](https://orcid.org/0009-0005-5042-4586)

> **Research Notice:** All primitives in this repository are **experimental cryptographic research prototypes** exploring deterministic GPS-240 ($\varphi(240) = 64 = 8^2$) round-constant structures in ZK-SNARKs and float-free ARX cryptography. They have **not** undergone multi-year public cryptanalysis and must **not** replace audited production standards (AES-256-GCM, ChaCha20-Poly1305, SHA-3, BLAKE3, or Poseidon).

**Author:** Udaybhansinh Rathod  
**Mathematical Foundation:** Geometric Prime Square (GPS) Trilogy — [Paper I](https://doi.org/10.5281/zenodo.25553144) · [Paper II](https://doi.org/10.5281/zenodo.25553326) · [Paper III](https://doi.org/10.5281/zenodo.25556585)  
**Companion ZK Math Suites:** [`rathodudayy/gps-zk-math`](https://github.com/rathodudayy/gps-zk-math) · [`rathodudayy/glog-zk`](https://github.com/rathodudayy/glog-zk)

---

## Real-World Use Cases

* **Privacy-Preserving ZK Membership & Identity Proofs (`GPSMerkleProof`):** Prove a secret leaf belongs to an allowlist, credential tree, or rollup state root in **`241` R1CS constraints per level** (~`1,928` constraints for a 256-leaf depth-8 tree) instead of ~`200,000+` constraints with SHA-256.
* **ZK-SNARK State & ZK-ML Commitments (`GPS-Sponge`):** Commit to private model weights, intermediate tensors, or `Glog-ZK` entropy vectors inside Circom / Groth16 / PLONK over BN254 using only **`240` non-linear constraints** per 2-to-1 hash.
* **Float-Free Authenticated Encryption (`GPS-AEAD`):** Encrypt messages with **256-bit key**, **128-bit nonce**, arbitrary **Associated Data (AAD)**, and **128-bit constant-time tag verification** using pure integer Add-Rotate-XOR (`uint64`) operations — ideal for deterministic WASM, embedded, and sandboxed runtimes.
* **Transparent Round-Constant Generation (`GPS-240`):** Every round constant is derived deterministically from the `64 = 8²` coprime residues modulo `240` ($\operatorname{lcm}(10, 48)$) and quadratic chamber squares, eliminating opaque magic constants.

---

## Comparison Against Conventional Primitives

| Primitive | Target Problem | Constraint / State Cost | Key Properties |
| --- | --- | --- | --- |
| **SHA-256 (in Circom)** | ZK 2-to-1 Hash | ~25,000+ R1CS constraints | Bitwise-heavy in prime fields |
| **`GPS-Sponge` (This Repo)** | ZK 2-to-1 Hash (`BN254`) | **`240` non-linear R1CS** | $x^5$ S-box, branch-4 MDS ($\det = 4$), `64` rounds |
| **`GPSMerkleProof(d)`** | ZK Merkle Inclusion | **`241 × d` non-linear R1CS** | Verified depth-8 (`256`-leaf) tree |
| **`GPS-AEAD`** | Authenticated Encryption | `512`-bit duplex sponge | `256`-bit key, `128`-bit nonce & constant-time tag |

---

## Quick Start & Code Examples

### 1. Run All Cryptanalysis, AEAD & Merkle Verification Tests

```bash
node test/cryptanalysis_audit.js
node test/verify_aead_merkle.js
```

### 2. Authenticated Encryption (`GPS-AEAD` in `js/gps_aead.js`)

```javascript
const { encryptAEAD, decryptAEAD } = require('./js/gps_aead');

const key = new Uint8Array(32).fill(1);
const nonce = new Uint8Array(16).fill(2);
const aad = Buffer.from('packet-header-v1');
const plaintext = Buffer.from('Confidential payload');

const { ciphertext, tag } = encryptAEAD(key, nonce, plaintext, aad);
const recovered = decryptAEAD(key, nonce, ciphertext, tag, aad); // null if tampered
```

### 3. ZK Merkle Tree & Proof (`js/gps_merkle.js` & `circuits/gps_merkle.circom`)

```javascript
const { GPSMerkleTree } = require('./js/gps_merkle');

const tree = new GPSMerkleTree(8, [1000n, 1001n, 1002n, 1003n]);
const proof = tree.getProof(2);
console.log('Valid:', GPSMerkleTree.verifyProof(proof)); // true
```

```circom
include "circuits/gps_merkle.circom";
// Instantiates GPSMerkleProof(8) over BN254 (~241 R1CS constraints/level)
```

---

## Verified Benchmarks & Audit Results

| Check | Result | File |
| --- | --- | --- |
| **GPS-Sponge Algebraic & MDS** | `gcd(5, p-1) = 1`, branch-4 MDS (`det = 4`), `53.54%` 1-bit flip | [`test/cryptanalysis_audit.js`](test/cryptanalysis_audit.js) |
| **GPS-240-ARX SAC (`1,000 × 256` bits)** | Mean **`0.50042`**, range `[0.4470, 0.5420]` | [`test/cryptanalysis_audit.js`](test/cryptanalysis_audit.js) |
| **GPS-AEAD Roundtrip** | `8/8` lengths (`0..128` bytes, aligned & unaligned) passed | [`test/verify_aead_merkle.js`](test/verify_aead_merkle.js) |
| **GPS-AEAD Tamper Rejection** | `4/4` tamper vectors (ciphertext, tag, AAD, nonce) rejected | [`test/verify_aead_merkle.js`](test/verify_aead_merkle.js) |
| **Depth-8 Merkle Tree (`256` leaves)** | Inclusion & leaf-tamper rejection verified | [`test/verify_aead_merkle.js`](test/verify_aead_merkle.js) |
| **Node.js BigInt Throughput** | `29,240` hashes/sec (`5,000` in `171 ms`) | [`test/cryptanalysis_audit.js`](test/cryptanalysis_audit.js) |

---

## References

1. U. Rathod, *The Geometric Prime Square Framework (Papers I–III)*, Zenodo, 2026. [doi:10.5281/zenodo.25553144](https://doi.org/10.5281/zenodo.25553144) · [25553326](https://doi.org/10.5281/zenodo.25553326) · [25556585](https://doi.org/10.5281/zenodo.25556585)
2. L. Grassi et al., *Poseidon: A New Hash Function for Zero-Knowledge Proof Systems*, USENIX Security, 2021.
3. C. Dobraunig et al., *Ascon v1.2: Lightweight Authenticated Encryption and Hashing*, Journal of Cryptology / NIST SP 800-232, 2021.
4. G. Bertoni et al., *Cryptographic Sponge Functions*, Keccak Team, 2011.
