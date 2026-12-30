const { gpsSponge2To1 } = require('./gps_sponge');

class GPSMerkleTree {
  constructor(levels, leaves) {
    this.levels = levels;
    const size = 1 << levels;
    this.layers = [];
    const base = new Array(size).fill(0n);
    for (let i = 0; i < leaves.length && i < size; i++) base[i] = BigInt(leaves[i]);
    this.layers.push(base);

    for (let l = 0; l < levels; l++) {
      const prev = this.layers[l];
      const next = [];
      for (let i = 0; i < prev.length; i += 2) {
        next.push(gpsSponge2To1(prev[i], prev[i + 1]));
      }
      this.layers.push(next);
    }
    this.root = this.layers[levels][0];
  }

  getProof(index) {
    const pathElements = [];
    const pathIndices = [];
    let idx = index;
    for (let l = 0; l < this.levels; l++) {
      const isRight = idx & 1;
      const sibIdx = isRight ? idx - 1 : idx + 1;
      pathIndices.push(isRight);
      pathElements.push(this.layers[l][sibIdx]);
      idx >>= 1;
    }
    return { leaf: this.layers[0][index], root: this.root, pathElements, pathIndices };
  }

  static verifyProof({ leaf, root, pathElements, pathIndices }) {
    let cur = BigInt(leaf);
    for (let i = 0; i < pathElements.length; i++) {
      const s = pathIndices[i];
      if (s !== 0 && s !== 1) return false;
      cur = s === 0 ? gpsSponge2To1(cur, pathElements[i]) : gpsSponge2To1(pathElements[i], cur);
    }
    return cur === BigInt(root);
  }
}

module.exports = { GPSMerkleTree };
