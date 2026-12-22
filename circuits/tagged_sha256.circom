pragma circom 2.1.9;

include "sha256/sha256.circom";

// SHA-256(tag || in), where tag is a 128-bit constant (16 bytes, big-endian).
// All bit arrays in this project are in SHA-256 message order: byte 0 first,
// most significant bit of each byte first.
template TaggedSha256(TAG, N) {
    signal input in[N];
    signal output out[256];

    component h = Sha256(128 + N);
    for (var i = 0; i < 128; i++) {
        h.in[i] <== (TAG >> (127 - i)) & 1;
    }
    for (var i = 0; i < N; i++) {
        h.in[128 + i] <== in[i];
    }
    out <== h.out;
}

// Forces every element of `in` to be 0 or 1.
template AssertBits(N) {
    signal input in[N];
    for (var i = 0; i < N; i++) {
        in[i] * (in[i] - 1) === 0;
    }
}

// Domain tags: ASCII, right-padded with zero bytes to 16 bytes.
function TAG_WALLET() { return 0x7061612e77616c6c65742e7630000000; } // "paa.wallet.v0"
function TAG_KEY()    { return 0x7061612e6b65792e7630000000000000; } // "paa.key.v0"
function TAG_LEAF()   { return 0x7061612e6c6561662e76300000000000; } // "paa.leaf.v0"
function TAG_NODE()   { return 0x7061612e6e6f64652e76300000000000; } // "paa.node.v0"
