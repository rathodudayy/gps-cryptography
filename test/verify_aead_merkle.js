const assert = require('assert');
const { encryptAEAD, decryptAEAD } = require('../js/gps_aead');
const { GPSMerkleTree } = require('../js/gps_merkle');

console.log('=== 1. GPS-AEAD Authenticated Encryption & Tamper Tests ===');
const key = new Uint8Array(32);
const nonce = new Uint8Array(16);
for (let i = 0; i < 32; i++) key[i] = (i * 17 + 3) & 0xff;
for (let i = 0; i < 16; i++) nonce[i] = (i * 29 + 7) & 0xff;
const aad = Buffer.from('GPS-AEAD-v1-header-metadata');

for (const len of [0, 1, 15, 16, 17, 32, 63, 128]) {
  const pt = new Uint8Array(len);
  for (let i = 0; i < len; i++) pt[i] = (i * 13 + 5) & 0xff;
  const { ciphertext, tag } = encryptAEAD(key, nonce, pt, aad);
  const dec = decryptAEAD(key, nonce, ciphertext, tag, aad);
  assert(dec !== null, `Valid decryption returned null for len=${len}`);
  assert.deepStrictEqual(Buffer.from(dec), Buffer.from(pt), `Roundtrip mismatch at len=${len}`);
}
console.log('PASS: GPS-AEAD roundtrip verified across 8 lengths (0..128 bytes, aligned & unaligned).');

// Tamper rejection checks
const ptSample = Buffer.from('Secret payload for GPS-AEAD constant-time verification');
const { ciphertext: ct0, tag: tag0 } = encryptAEAD(key, nonce, ptSample, aad);

const badCt = new Uint8Array(ct0); badCt[5] ^= 0x01;
assert.strictEqual(decryptAEAD(key, nonce, badCt, tag0, aad), null, 'Failed to reject ciphertext tamper');

const badTag = new Uint8Array(tag0); badTag[0] ^= 0x80;
assert.strictEqual(decryptAEAD(key, nonce, ct0, badTag, aad), null, 'Failed to reject tag tamper');

const badAad = new Uint8Array(aad); badAad[0] ^= 0x01;
assert.strictEqual(decryptAEAD(key, nonce, ct0, tag0, badAad), null, 'Failed to reject AAD tamper');

const badNonce = new Uint8Array(nonce); badNonce[15] ^= 0x01;
assert.strictEqual(decryptAEAD(key, badNonce, ct0, tag0, aad), null, 'Failed to reject nonce tamper');

console.log('PASS: All 4 tamper vectors (ciphertext, tag, AAD, nonce) rejected cleanly.');

console.log('\n=== 2. GPS-Sponge Merkle Tree Proof Verification ===');
const leaves = Array.from({ length: 256 }, (_, i) => BigInt(1000 + i));
const tree = new GPSMerkleTree(8, leaves);
for (const idx of [0, 1, 77, 128, 255]) {
  const proof = tree.getProof(idx);
  assert.strictEqual(GPSMerkleTree.verifyProof(proof), true, `Valid Merkle proof failed at idx=${idx}`);
  const badProof = { ...proof, leaf: proof.leaf + 1n };
  assert.strictEqual(GPSMerkleTree.verifyProof(badProof), false, `Tampered leaf accepted at idx=${idx}`);
}
console.log('PASS: Depth-8 (256-leaf) GPS-Sponge Merkle inclusion & tamper rejection verified.');
