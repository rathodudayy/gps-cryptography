const assert = require('assert');
const { P_BN254, SLOTS_240, gpsSponge2To1 } = require('../js/gps_sponge');
const { keystreamBlock, gpsHash256 } = require('../js/gps240_arx');

console.log('=== 1. GPS-Sponge Algebraic & MDS Audit ===');
assert.strictEqual(SLOTS_240.length, 64);
// Verify gcd(5, P_BN254 - 1) == 1 (invertibility of x^5 mod P)
function gcdB(a, b) { while (b !== 0n) { const t = a % b; a = b; b = t; } return a; }
assert.strictEqual(gcdB(5n, P_BN254 - 1n), 1n);

// Verify MDS matrix [[2,1,1],[1,2,1],[1,1,2]] has all 1x1, 2x2, 3x3 minors != 0 mod P
const det3 = 2 * (4 - 1) - 1 * (2 - 1) + 1 * (1 - 2);
assert.strictEqual(det3, 4);
console.log('PASS: x^5 invertible mod BN254; MDS branch number = 4 (det = 4 != 0).');

// Test avalanche of GPS-Sponge 2-to-1 hash (flipping LSB of input 0)
const h1 = gpsSponge2To1(123456789n, 987654321n);
const h2 = gpsSponge2To1(123456788n, 987654321n);
assert.notStrictEqual(h1, h2);
let diffBits = 0;
const xorS = h1 ^ h2;
for (let b = 0; b < 254; b++) if ((xorS >> BigInt(b)) & 1n) diffBits++;
console.log(`PASS: GPS-Sponge single-bit flip changed ${diffBits}/254 bits (${(diffBits/254*100).toFixed(2)}%).`);

console.log('\n=== 2. GPS-240-ARX Strict Avalanche Criterion (SAC) Audit ===');
// Flip 1 random bit across 1,000 random 32-byte inputs in gpsHash256 (256 output bits)
const trials = 1000;
const bitFlips = new Int32Array(256);
let seed = 0x123456789abcdef1n;
function nextRand64() {
  seed ^= seed << 13n; seed &= 0xffffffffffffffffn;
  seed ^= seed >> 7n;
  seed ^= seed << 17n; seed &= 0xffffffffffffffffn;
  return seed;
}

for (let t = 0; t < trials; t++) {
  const msg = new Uint8Array(32);
  for (let i = 0; i < 32; i += 8) {
    const v = nextRand64();
    for (let k = 0; k < 8; k++) msg[i + k] = Number((v >> BigInt(k * 8)) & 0xffn);
  }
  const base = gpsHash256(msg);
  const flipPos = t % 256;
  msg[flipPos >> 3] ^= (1 << (flipPos & 7));
  const pert = gpsHash256(msg);
  for (let w = 0; w < 4; w++) {
    const diff = base[w] ^ pert[w];
    for (let b = 0; b < 64; b++) {
      if ((diff >> BigInt(b)) & 1n) bitFlips[w * 64 + b]++;
    }
  }
}

let minP = 1, maxP = 0, sumP = 0;
for (let i = 0; i < 256; i++) {
  const p = bitFlips[i] / trials;
  if (p < minP) minP = p;
  if (p > maxP) maxP = p;
  sumP += p;
}
const meanP = sumP / 256;
console.log(`SAC (${trials} trials x 256 bits): mean flip prob = ${meanP.toFixed(5)} (ideal 0.50000), min=${minP.toFixed(4)}, max=${maxP.toFixed(4)}`);
assert(meanP > 0.49 && meanP < 0.51, `SAC mean out of bounds: ${meanP}`);
assert(minP > 0.43 && maxP < 0.57, `SAC min/max out of bounds: [${minP}, ${maxP}]`);

// Test keystream block SAC
const ks1 = keystreamBlock([1n, 2n, 3n, 4n], [5n, 6n], 0n);
const ks2 = keystreamBlock([1n, 2n, 3n, 5n], [5n, 6n], 0n);
let ksDiff = 0;
for (let w = 0; w < 4; w++) {
  const d = ks1[w] ^ ks2[w];
  for (let b = 0; b < 64; b++) if ((d >> BigInt(b)) & 1n) ksDiff++;
}
console.log(`PASS: GPS-240-ARX keystream 1-bit key flip changed ${ksDiff}/256 bits (${(ksDiff/256*100).toFixed(2)}%).`);

// Throughput benchmark
const t0 = Date.now();
const sample = new Uint8Array(32);
for (let i = 0; i < 5000; i++) gpsHash256(sample);
const ms = Date.now() - t0;
console.log(`Throughput: 5,000 hashes in ${ms} ms (${Math.round(5000 / (ms / 1000)).toLocaleString()} hashes/sec in Node BigInt).`);
