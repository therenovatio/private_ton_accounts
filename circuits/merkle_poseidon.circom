pragma circom 2.1.9;

include "tagged_sha256.circom";
include "poseidon_bls12381.circom";

// Forces `in` (256 bits, most significant first) to encode a number below the
// field modulus. Without this, a value v and v + modulus would both be accepted.
// The caller must constrain `in` to be bits.
template AssertBelowModulus() {
    signal input in[256];

    var MAX = -1; // modulus - 1; its top bit is bit 254
    in[0] === 0;

    // Scan from the top. eq = 1 while all bits so far equal those of MAX;
    // less = 1 once the number is known to be smaller.
    signal eq[256];
    var less = 0;
    eq[0] <== 1;
    for (var i = 1; i < 256; i++) {
        if ((MAX >> (255 - i)) & 1 == 1) {
            eq[i] <== eq[i - 1] * in[i];
            less += eq[i - 1] - eq[i];
        } else {
            eq[i] <== eq[i - 1] * (1 - in[i]);
        }
    }
    less + eq[255] === 1;
}

// Field element to its unique 256-bit form, most significant bit first.
// circomlib's Num2Bits_strict is hard-wired to BN254, so it cannot be used here.
template FieldToBits256() {
    signal input in;
    signal output out[256];

    var sum = 0;
    out[0] <== 0; // the modulus has 255 bits
    for (var i = 1; i < 256; i++) {
        out[i] <-- (in >> (255 - i)) & 1;
        out[i] * (out[i] - 1) === 0;
        sum += out[i] * (1 << (255 - i));
    }
    sum === in;
    AssertBelowModulus()(out);
}

// Merkle root with Poseidon nodes. The 256-bit SHA-256 leaf enters the tree as
// node(first 128 bits, last 128 bits), because it does not fit one element.
// Index bit order is the same as in MerkleRootSha256.
template MerkleRootPoseidon(DEPTH) {
    signal input leaf[256];
    signal input indexBits[DEPTH];
    signal input siblings[DEPTH][1];
    signal output root[256];

    var hi = 0;
    var lo = 0;
    for (var i = 0; i < 128; i++) {
        hi = 2 * hi + leaf[i];
        lo = 2 * lo + leaf[128 + i];
    }

    signal cur[DEPTH + 1];
    signal swap[DEPTH];
    cur[0] <== PoseidonNode()(hi, lo);
    for (var d = 0; d < DEPTH; d++) {
        swap[d] <== indexBits[d] * (siblings[d][0] - cur[d]);
        cur[d + 1] <== PoseidonNode()(cur[d] + swap[d], siblings[d][0] - swap[d]);
    }
    root <== FieldToBits256()(cur[DEPTH]);
}
