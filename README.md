# GPS-Cryptography — ZK-Friendly Sponge, Merkle Proofs & Float-Free Duplex AEAD

> **Research Notice:** All primitives in this repository are **experimental cryptographic research prototypes** exploring deterministic GPS-240 ($\varphi(240) = 64 = 8^2$) round-constant structures in ZK-SNARKs and float-free ARX cryptography. They have **not** undergone multi-year public cryptanalysis and must **not** replace audited production standards (AES-256-GCM, ChaCha20-Poly1305, SHA-3, BLAKE3, or Poseidon).

**Author:** Udaybhansinh Rathod ([ORCID: 0009-0005-5042-4586](https://orcid.org/0009-0005-5042-4586))  
**Companion ZK Math Suites:** [`rathodudayy/gps-zk-math`](https://github.com/rathodudayy/gps-zk-math) · [`rathodudayy/glog-zk`](https://github.com/rathodudayy/glog-zk)

---

## Components

### 1. `GPS-Sponge` & `GPSMerkleProof` — 240-Constraint BN254 ZK Hash & Merkle Inclusion
* **Files:** [`circuits/gps_sponge.circom`](circuits/gps_sponge.circom) · [`circuits/gps_merkle.circom`](circuits/gps_merkle.circom) · [`js/gps_sponge.js`](js/gps_sponge.js) · [`js/gps_merkle.js`](js/gps_merkle.js)
* **Design:** Width `t = 3` (`rate = 2`, `capacity = 1`) over BN254 $F_r$, invertible $x^5$ S-box (`gcd(5, p-1) = 1`), zero-multiplication branch-4 MDS matrix $\begin{pmatrix} 2 & 1 & 1 \\ 1 & 2 & 1 \\ 1 & 1 & 2 \end{pmatrix}$, and `64` Hades rounds (`8` full + `56` partial = **`240` non-linear R1CS constraints**).
* **ZK Merkle Tree:** `GPSMerkleProof(levels)` verifies membership in `241` non-linear constraints per tree level.

### 2. `GPS-AEAD` & `GPS-240-ARX` — 512-Bit Float-Free Duplex-Sponge Authenticated Encryption
* **Files:** [`js/gps_aead.js`](js/gps_aead.js) · [`js/gps240_arx.js`](js/gps240_arx.js)
* **Design:** Ascon-style duplex-sponge AEAD (`512`-bit state, `128`-bit rate, `384`-bit capacity) with **256-bit key**, **128-bit nonce**, arbitrary **Associated Data (AAD)**, domain separation, and **128-bit constant-time authentication tag**.

---

## Verified Test & Cryptanalysis Results

| Check | Result | File |
| --- | --- | --- |
| **GPS-Sponge Algebraic & MDS** | `gcd(5, p-1) = 1`, branch-4 MDS (`det = 4`), `53.54%` 1-bit flip | [`test/cryptanalysis_audit.js`](test/cryptanalysis_audit.js) |
| **GPS-240-ARX SAC (`1,000 × 256` bits)** | Mean **`0.50042`**, range `[0.4470, 0.5420]` | [`test/cryptanalysis_audit.js`](test/cryptanalysis_audit.js) |
| **GPS-AEAD Roundtrip** | `8/8` lengths (`0..128` bytes, aligned & unaligned) passed | [`test/verify_aead_merkle.js`](test/verify_aead_merkle.js) |
| **GPS-AEAD Tamper Rejection** | `4/4` tamper vectors (ciphertext, tag, AAD, nonce) rejected | [`test/verify_aead_merkle.js`](test/verify_aead_merkle.js) |
| **Depth-8 Merkle Tree (`256` leaves)** | Inclusion & leaf-tamper rejection verified | [`test/verify_aead_merkle.js`](test/verify_aead_merkle.js) |

## Quick Verification

```bash
node test/cryptanalysis_audit.js
node test/verify_aead_merkle.js
```
