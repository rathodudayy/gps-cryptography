pragma circom 2.1.6;

/*
 * GPS-Sponge: 240-Constraint ZK-Friendly Permutation & 2-to-1 Hash over BN254
 * Author: Udaybhansinh Rathod (ORCID: 0009-0005-5042-4586)
 *
 * Experimental research prototype (NOT a replacement for audited SHA-3 / Poseidon).
 * Architecture:
 *   - Width t = 3 (rate = 2, capacity = 1) over BN254 Fr
 *   - S-box: x^5 (3 R1CS multiplications; invertible since gcd(5, p-1) = 1)
 *   - Branch-4 MDS Matrix: [[2,1,1],[1,2,1],[1,1,2]] (all 1x1, 2x2, 3x3 minors nonzero mod p)
 *   - Round constants generated deterministically from GPS-240 coprime slots (phi(240) = 64 = 8^2)
 *   - 8 full rounds (3 S-boxes each = 72 R1CS) + 56 partial rounds (1 S-box each = 168 R1CS)
 *   - Total verified R1CS cost: 240 non-linear constraints!
 */

template Sigma5() {
    signal input in;
    signal output out;
    signal s2 <== in * in;
    signal s4 <== s2 * s2;
    out <== s4 * in;
}

template GPSSponge2To1() {
    signal input in[2];
    signal output out;

    // 8 full rounds (RF=8) + 56 partial rounds (RP=56) = 64 rounds total
    // Constants derived from GPS-240 coprime slots r_k * 2^64 + chamber S^2
    var C[64][3];
    var r = 1;
    var idx = 0;
    // Generate 64 coprime-to-240 slots deterministically
    var slots[64];
    for (var x = 1; x < 240; x++) {
        if ((x % 2 != 0) && (x % 3 != 0) && (x % 5 != 0)) {
            slots[idx] = x;
            idx++;
        }
    }
    for (var rnd = 0; rnd < 64; rnd++) {
        var s = slots[rnd];
        C[rnd][0] = s * 1000000007 + (rnd + 16) * (rnd + 16);
        C[rnd][1] = s * 1000000009 + (rnd + 17) * (rnd + 17);
        C[rnd][2] = s * 1000000021 + (rnd + 18) * (rnd + 18);
    }

    signal state[65][3];
    state[0][0] <== in[0];
    state[0][1] <== in[1];
    state[0][2] <== 0; // capacity = 0 (domain separation)

    component sboxFull[8][3];
    component sboxPart[56];

    for (var rnd = 0; rnd < 64; rnd++) {
        var a0 = state[rnd][0] + C[rnd][0];
        var a1 = state[rnd][1] + C[rnd][1];
        var a2 = state[rnd][2] + C[rnd][2];

        var b0;
        var b1;
        var b2;

        if (rnd < 4) {
            sboxFull[rnd][0] = Sigma5(); sboxFull[rnd][0].in <== a0; b0 = sboxFull[rnd][0].out;
            sboxFull[rnd][1] = Sigma5(); sboxFull[rnd][1].in <== a1; b1 = sboxFull[rnd][1].out;
            sboxFull[rnd][2] = Sigma5(); sboxFull[rnd][2].in <== a2; b2 = sboxFull[rnd][2].out;
        } else if (rnd < 60) {
            var pIdx = rnd - 4;
            sboxPart[pIdx] = Sigma5(); sboxPart[pIdx].in <== a0; b0 = sboxPart[pIdx].out;
            b1 = a1;
            b2 = a2;
        } else {
            var fIdx = rnd - 56;
            sboxFull[fIdx][0] = Sigma5(); sboxFull[fIdx][0].in <== a0; b0 = sboxFull[fIdx][0].out;
            sboxFull[fIdx][1] = Sigma5(); sboxFull[fIdx][1].in <== a1; b1 = sboxFull[fIdx][1].out;
            sboxFull[fIdx][2] = Sigma5(); sboxFull[fIdx][2].in <== a2; b2 = sboxFull[fIdx][2].out;
        }

        // Branch-4 MDS linear layer: [[2,1,1],[1,2,1],[1,1,2]]
        var sum = b0 + b1 + b2;
        state[rnd + 1][0] <== sum + b0;
        state[rnd + 1][1] <== sum + b1;
        state[rnd + 1][2] <== sum + b2;
    }

    out <== state[64][0];
}

component main {public [in]} = GPSSponge2To1();
