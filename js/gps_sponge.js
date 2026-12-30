// GPS-Sponge Reference Implementation over BN254 Scalar Field Fr
const P_BN254 = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

function modP(x) {
  const r = x % P_BN254;
  return r >= 0n ? r : r + P_BN254;
}

function sbox5(x) {
  const x2 = (x * x) % P_BN254;
  const x4 = (x2 * x2) % P_BN254;
  return (x4 * x) % P_BN254;
}

// 64 coprime slots mod 240
const SLOTS_240 = [];
for (let x = 1; x < 240; x++) {
  if (x % 2 !== 0 && x % 3 !== 0 && x % 5 !== 0) SLOTS_240.push(BigInt(x));
}

const ROUND_CONSTANTS = SLOTS_240.map((s, rnd) => {
  const r = BigInt(rnd);
  return [
    modP(s * 1000000007n + (r + 16n) * (r + 16n)),
    modP(s * 1000000009n + (r + 17n) * (r + 17n)),
    modP(s * 1000000021n + (r + 18n) * (r + 18n))
  ];
});

function gpsSponge2To1(in0, in1) {
  let s0 = modP(BigInt(in0));
  let s1 = modP(BigInt(in1));
  let s2 = 0n;

  for (let rnd = 0; rnd < 64; rnd++) {
    const [c0, c1, c2] = ROUND_CONSTANTS[rnd];
    const a0 = (s0 + c0) % P_BN254;
    const a1 = (s1 + c1) % P_BN254;
    const a2 = (s2 + c2) % P_BN254;

    let b0, b1, b2;
    if (rnd < 4 || rnd >= 60) {
      b0 = sbox5(a0);
      b1 = sbox5(a1);
      b2 = sbox5(a2);
    } else {
      b0 = sbox5(a0);
      b1 = a1;
      b2 = a2;
    }

    const sum = (b0 + b1 + b2) % P_BN254;
    s0 = (sum + b0) % P_BN254;
    s1 = (sum + b1) % P_BN254;
    s2 = (sum + b2) % P_BN254;
  }
  return s0;
}

module.exports = { P_BN254, SLOTS_240, ROUND_CONSTANTS, gpsSponge2To1 };
