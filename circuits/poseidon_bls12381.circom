pragma circom 2.1.9;

include "poseidon_bls12381_constants.circom";

// Poseidon over the BLS12-381 scalar field, reference instance
// poseidonperm_x5_255_3 of the Poseidon authors: t = 3, x^5, 8 full rounds,
// 57 partial rounds. Do NOT replace with circomlib's Poseidon: its constants
// are for the BN254 field, and it compiles for this field without any error.
template Pow5() {
    signal input in;
    signal output out;
    signal in2 <== in * in;
    signal in4 <== in2 * in2;
    out <== in4 * in;
}

template PoseidonPermutation3() {
    signal input in[3];
    signal output out[3];

    var RF = 8;
    var RP = 57;
    var RC[195] = POSEIDON_BLS12381_T3_RC();
    var M[3][3] = POSEIDON_BLS12381_T3_MDS();

    signal state[RF + RP + 1][3];
    signal afterSbox[RF + RP][3];
    state[0] <== in;
    for (var r = 0; r < RF + RP; r++) {
        for (var i = 0; i < 3; i++) {
            if (i == 0 || r < RF / 2 || r >= RF / 2 + RP) {
                afterSbox[r][i] <== Pow5()(state[r][i] + RC[3 * r + i]);
            } else {
                afterSbox[r][i] <== state[r][i] + RC[3 * r + i];
            }
        }
        for (var i = 0; i < 3; i++) {
            state[r + 1][i] <== M[i][0] * afterSbox[r][0]
                              + M[i][1] * afterSbox[r][1]
                              + M[i][2] * afterSbox[r][2];
        }
    }
    out <== state[RF + RP];
}

// Two-to-one hash: permute (0, left, right) and return the first element.
template PoseidonNode() {
    signal input left;
    signal input right;
    signal output out;
    signal state[3] <== PoseidonPermutation3()([0, left, right]);
    out <== state[0];
}
