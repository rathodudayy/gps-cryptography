/*
 * GPS-AEAD: Experimental 512-Bit Duplex-Sponge Authenticated Encryption (AEAD)
 * Author: Udaybhansinh Rathod (ORCID: 0009-0005-5042-4586)
 *
 * Experimental research prototype (NOT a replacement for AES-GCM / ChaCha20-Poly1305 / Ascon).
 * Construction:
 *   - 512-bit state (8 x uint64) using GPS-240-ARX permutation (64 resonator constants)
 *   - Rate = 128 bits (2 x uint64 = 16 bytes), Capacity = 384 bits (6 x uint64)
 *   - 256-bit Key, 128-bit Nonce, 128-bit Authentication Tag, arbitrary AAD & Plaintext
 *   - Domain separation bit (bit 0 of lane 7) between AAD and Plaintext phases
 *   - Constant-time tag comparison on decryption (zeroize plaintext on failure)
 */

const { permute512 } = require('./gps240_arx');

const MASK64 = 0xffffffffffffffffn;
const IV_AEAD = 0x4750532d41454144n; // "GPS-AEAD"

function bytesToWords64(bytes) {
  const words = [];
  for (let i = 0; i < bytes.length; i += 8) {
    let w = 0n;
    for (let b = 0; b < 8 && i + b < bytes.length; b++) {
      w |= BigInt(bytes[i + b]) << BigInt(b * 8);
    }
    words.push(w);
  }
  return words;
}

function xorBlock16(st, block, len) {
  for (let i = 0; i < len; i++) {
    const lane = i >> 3;
    const shift = BigInt((i & 7) * 8);
    st[lane] ^= BigInt(block[i]) << shift;
  }
  if (len < 16) {
    const lane = len >> 3;
    const shift = BigInt((len & 7) * 8);
    st[lane] ^= 0x80n << shift;
  }
}

function readBlock16(st, len) {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    const lane = i >> 3;
    const shift = BigInt((i & 7) * 8);
    out[i] = Number((st[lane] >> shift) & 0xffn);
  }
  return out;
}

function initState(key32, nonce16) {
  const kw = bytesToWords64(key32);
  const nw = bytesToWords64(nonce16);
  let st = [IV_AEAD, kw[0], kw[1], kw[2], kw[3], nw[0], nw[1], 0n];
  st = permute512(st);
  // Key-xor finalization of init (Ascon-style)
  st[4] ^= kw[0]; st[5] ^= kw[1]; st[6] ^= kw[2]; st[7] ^= kw[3];
  return st;
}

/**
 * Encrypt plaintext with associated data aad using 32-byte key and 16-byte nonce.
 * Returns { ciphertext: Uint8Array, tag: Uint8Array(16) }.
 */
function encryptAEAD(key32, nonce16, plaintext, aad = new Uint8Array(0)) {
  if (key32.length !== 32) throw new Error('Key must be 32 bytes');
  if (nonce16.length !== 16) throw new Error('Nonce must be 16 bytes');
  const kw = bytesToWords64(key32);
  let st = initState(key32, nonce16);

  // 1. Absorb AAD (16-byte rate)
  if (aad.length > 0) {
    for (let off = 0; off < aad.length; off += 16) {
      const len = Math.min(16, aad.length - off);
      xorBlock16(st, aad.subarray(off, off + len), len);
      st = permute512(st);
    }
    if (aad.length % 16 === 0) {
      st[0] ^= 0x80n;
      st = permute512(st);
    }
  }
  // Domain separator
  st[7] ^= 1n;

  // 2. Absorb & Squeeze Plaintext -> Ciphertext
  const ct = new Uint8Array(plaintext.length);
  for (let off = 0; off < plaintext.length; off += 16) {
    const len = Math.min(16, plaintext.length - off);
    const ptChunk = plaintext.subarray(off, off + len);
    xorBlock16(st, ptChunk, len);
    ct.set(readBlock16(st, len), off);
    if (off + 16 < plaintext.length || len === 16) {
      st = permute512(st);
    }
  }
  if (plaintext.length % 16 === 0) {
    st[0] ^= 0x80n;
  }

  // 3. Finalize & Extract 128-bit Tag
  st[2] ^= kw[0]; st[3] ^= kw[1]; st[4] ^= kw[2]; st[5] ^= kw[3];
  st = permute512(st);
  const tag = new Uint8Array(16);
  const t0 = (st[6] ^ kw[0]) & MASK64;
  const t1 = (st[7] ^ kw[1]) & MASK64;
  for (let b = 0; b < 8; b++) {
    tag[b] = Number((t0 >> BigInt(b * 8)) & 0xffn);
    tag[8 + b] = Number((t1 >> BigInt(b * 8)) & 0xffn);
  }
  return { ciphertext: ct, tag };
}

/**
 * Decrypt and verify 128-bit tag in constant time.
 * Returns plaintext Uint8Array on valid tag, or null on authentication failure.
 */
function decryptAEAD(key32, nonce16, ciphertext, tag, aad = new Uint8Array(0)) {
  if (key32.length !== 32) throw new Error('Key must be 32 bytes');
  if (nonce16.length !== 16) throw new Error('Nonce must be 16 bytes');
  if (tag.length !== 16) return null;

  const kw = bytesToWords64(key32);
  let st = initState(key32, nonce16);

  if (aad.length > 0) {
    for (let off = 0; off < aad.length; off += 16) {
      const len = Math.min(16, aad.length - off);
      xorBlock16(st, aad.subarray(off, off + len), len);
      st = permute512(st);
    }
    if (aad.length % 16 === 0) {
      st[0] ^= 0x80n;
      st = permute512(st);
    }
  }
  st[7] ^= 1n;

  const pt = new Uint8Array(ciphertext.length);
  for (let off = 0; off < ciphertext.length; off += 16) {
    const len = Math.min(16, ciphertext.length - off);
    const ks = readBlock16(st, len);
    for (let i = 0; i < len; i++) {
      pt[off + i] = ciphertext[off + i] ^ ks[i];
    }
    xorBlock16(st, pt.subarray(off, off + len), len);
    if (off + 16 < ciphertext.length || len === 16) {
      st = permute512(st);
    }
  }
  if (ciphertext.length % 16 === 0) {
    st[0] ^= 0x80n;
  }

  st[2] ^= kw[0]; st[3] ^= kw[1]; st[4] ^= kw[2]; st[5] ^= kw[3];
  st = permute512(st);
  const exp = new Uint8Array(16);
  const t0 = (st[6] ^ kw[0]) & MASK64;
  const t1 = (st[7] ^ kw[1]) & MASK64;
  for (let b = 0; b < 8; b++) {
    exp[b] = Number((t0 >> BigInt(b * 8)) & 0xffn);
    exp[8 + b] = Number((t1 >> BigInt(b * 8)) & 0xffn);
  }

  // Constant-time tag verification
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= (tag[i] ^ exp[i]);
  if (diff !== 0) {
    pt.fill(0);
    return null;
  }
  return pt;
}

module.exports = { encryptAEAD, decryptAEAD };
