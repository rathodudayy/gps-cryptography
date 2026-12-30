pragma circom 2.1.6;

include "./gps_sponge.circom";

/*
 * GPSMerkleProof: Zero-Knowledge Merkle Inclusion Proof using GPS-Sponge (240 R1CS/level)
 * Author: Udaybhansinh Rathod (ORCID: 0009-0005-5042-4586)
 *
 * Verifies membership of `leaf` in a binary Merkle tree of depth `levels`
 * using pathElements[levels] and pathIndices[levels] (0 = left, 1 = right).
 * Total non-linear R1CS cost: 241 * levels constraints (240 for GPS-Sponge + 1 mux).
 */

template DualMux() {
    signal input in[2];
    signal input s;
    signal output out[2];

    s * (1 - s) === 0;
    out[0] <== (in[1] - in[0]) * s + in[0];
    out[1] <== (in[0] - in[1]) * s + in[1];
}

template GPSMerkleProof(levels) {
    signal input leaf;
    signal input root;
    signal input pathElements[levels];
    signal input pathIndices[levels];

    component selectors[levels];
    component hashers[levels];

    signal cur[levels + 1];
    cur[0] <== leaf;

    for (var i = 0; i < levels; i++) {
        selectors[i] = DualMux();
        selectors[i].in[0] <== cur[i];
        selectors[i].in[1] <== pathElements[i];
        selectors[i].s <== pathIndices[i];

        hashers[i] = GPSSponge2To1();
        hashers[i].in[0] <== selectors[i].out[0];
        hashers[i].in[1] <== selectors[i].out[1];

        cur[i + 1] <== hashers[i].out;
    }

    root === cur[levels];
}

component main {public [root]} = GPSMerkleProof(8);
