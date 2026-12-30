# GPS-Crypto — Experimental ZK-Friendly Sponge (`GPS-Sponge`) & 512-Bit ARX Primitive (`GPS-240-ARX`)

> **Research Notice:** Both primitives in this repository are **experimental research prototypes** built to explore deterministic GPS-240 ($\varphi(240) = 64 = 8^2$) round-constant structures in ZK-SNARKs and float-free ARX cryptography. They have **not** undergone multi-year public cryptanalysis and must **not** replace audited production standards (AES-256, ChaCha20, SHA-3, BLAKE3, or Poseidon).

**Author:** Udaybhansinh Rathod ([ORCID: 0009-0005-5042-4586](https://orcid.org/0009-0005-5042-4586))  
**Companion ZK Math Suite:** [`rathodudayy/gps-zk-math`](https://github.com/rathodudayy/gps-zk-math) · [`rathodudayy/glog-zk`](https://github.com/rathodudayy/glog-zk)

---

## Components

### 1. `GPS-Sponge` — 240-Constraint ZK 2-to-1 Hash over BN254 (`circuits/gps_sponge.circom`, `js/gps_sponge.js`)
* **Width `t = 3`** (`rate = 2`, `capacity = 1`) over BN254 scalar field $F_r$.
* **S-Box:** $x^5 \bmod p$ (`gcd(5, p-1) = 1`, invertible, `3` R1CS constraints per S-box).
* **MDS Linear Layer:** Branch-4 matrix $\begin{pmatrix} 2 & 1 & 1 \\ 1 & 2 & 1 \\ 1 & 1 & 2 \end{pmatrix}$ ($\det = 4 \neq 0$, zero field multiplications).
* **Hades Round Schedule:** `8` full rounds + `56` partial rounds = **`64` rounds** driven by the `64 = 8²` coprime slots of `240`.
* **Total R1CS Cost:** **`240` non-linear constraints**.

### 2. `GPS-240-ARX` — 512-Bit Float-Free Stream Cipher & Hash (`js/gps240_arx.js`)
* **512-bit state** (`8 × uint64`) using pure Add-Rotate-XOR (`ARX`) quarter-rounds `{32, 24, 16, 11}`.
* **Zero floating-point operations**, branchless constant-time integer arithmetic, `64` GPS-240 resonator round constants.

---

## Verified Cryptanalysis & Audit Results (`node test/cryptanalysis_audit.js`)

| Check | Result | Target / Ideal |
| --- | --- | --- |
| **GPS-Sponge S-box & MDS** | `gcd(5, p-1) = 1`, branch number `4` (`det = 4`) | Invertible + MDS |
| **GPS-Sponge 1-bit flip** | `136 / 254` output bits flipped (`53.54%`) | `~50%` |
| **GPS-240-ARX SAC (`1,000 × 256` bits)** | Mean **`0.50042`**, range `[0.4470, 0.5420]` | Ideal `0.50000` |
| **GPS-240-ARX Keystream 1-bit key flip** | `129 / 256` bits flipped (`50.39%`) | `~50%` |
| **Node.js BigInt Throughput** | `29,412` hashes/sec (`5,000` in `170 ms`) | Reference JS |

## Run Audit

```bash
node test/cryptanalysis_audit.js
```
