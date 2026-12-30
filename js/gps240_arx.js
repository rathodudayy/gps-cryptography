/*
 * GPS-240-ARX: Experimental 512-Bit Float-Free ARX Stream Cipher & Hash
 * Author: Udaybhansinh Rathod (ORCID: 0009-0005-5042-4586)
 *
 * Experimental research prototype (NOT vetted for production security over AES/ChaCha20/BLAKE3).
 * Architecture:
 *   - 8 x 64-bit state (512 bits) using pure uint64 BigInt / BigUint64Array arithmetic
 *   - 240 Universal Resonator round constants (phi(240) = 64 = 8^2 coprime slots)
 *   - Branchless quarter-round ARX (64-bit Add, Rotate, XOR) + cross-lane permutation
 */

const MASK64 = 0xffffffffffffffffn;

function rotl64(x, r) {
  return ((x << BigInt(r)) | (x >> BigInt(64 - r))) & MASK64;
}

// 64 coprime slots mod 240 expanded via golden-ratio odd multipliers into 64-bit constants
const SLOTS_240 = [];
for (let x = 1; x < 240; x++) {
  if (x % 2 !== 0 && x % 3 !== 0 && x % 5 !== 0) SLOTS_240.push(BigInt(x));
}
const ARX_CONSTS = SLOTS_240.map((s, i) =>
  ((s * 0x9e3779b97f4a7c15n) ^ (BigInt(i + 16) * BigInt(i + 16) * 0xbf58476d1ce4e5b9n)) & MASK64
);

function qr(st, a, b, c, d) {
  st[a] = (st[a] + st[b]) & MASK64; st[d] = rotl64(st[d] ^ st[a], 32);
  st[c] = (st[c] + st[d]) & MASK64; st[b] = rotl64(st[b] ^ st[c], 24);
  st[a] = (st[a] + st[b]) & MASK64; st[d] = rotl64(st[d] ^ st[a], 16);
  st[c] = (st[c] + st[d]) & MASK64; st[b] = rotl64(st[b] ^ st[c], 11);
}

/**
 * 16-round (8 double-rounds) 512-bit GPS-240-ARX permutation.
 */
function permute512(state8) {
  const st = state8.slice();
  for (let r = 0; r < 8; r++) {
    // Inject GPS-240 resonator constants
    for (let j = 0; j < 8; j++) {
      st[j] = (st[j] + ARX_CONSTS[r * 8 + j]) & MASK64;
    }
    // Column quarter-rounds
    qr(st, 0, 1, 2, 3);
    qr(st, 4, 5, 6, 7);
    // Diagonal cross-lane quarter-rounds
    qr(st, 0, 5, 2, 7);
    qr(st, 4, 1, 6, 3);
  }
  return st;
}

/**
 * Experimental 256-bit keystream block (4 x 64-bit) from 256-bit key + 128-bit nonce + counter.
 */
function keystreamBlock(key4, nonce2, counter) {
  const init = [
    0x6170786533322d62n, // domain tag
    key4[0] & MASK64, key4[1] & MASK64, key4[2] & MASK64, key4[3] & MASK64,
    nonce2[0] & MASK64, nonce2[1] & MASK64, BigInt(counter) & MASK64
  ];
  const out = permute512(init);
  return [
    (out[0] ^ init[0]) & MASK64,
    (out[1] ^ init[1]) & MASK64,
    (out[2] ^ init[2]) & MASK64,
    (out[3] ^ init[3]) & MASK64
  ];
}

/**
 * Experimental 256-bit sponge hash of an arbitrary Uint8Array.
 */
function gpsHash256(bytes) {
  const st = [0n, 0n, 0n, 0n, 0n, 0n, 0n, 0n];
  // Absorb 32 bytes (4 x 64-bit) per block with 10*1 padding
  const padded = new Uint8Array(bytes.length + 1 + ((32 - ((bytes.length + 1) % 32)) % 32));
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  padded[padded.length - 1] |= 0x01;

  const dv = new DataView(padded.buffer);
  for (let off = 0; off < padded.length; off += 32) {
    for (let j = 0; j < 4; j++) {
      st[j] ^= dv.getBigUint64(off + j * 8, true);
    }
    const next = permute512(st);
    for (let j = 0; j < 8; j++) st[j] = next[j];
  }
  return [st[0], st[1], st[2], st[3]];
}

module.exports = { permute512, keystreamBlock, gpsHash256 };
