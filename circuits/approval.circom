pragma circom 2.1.9;

// UNAUDITED EXPERIMENT. Do not use with real funds.
//
// Proves: "I know the secrets of the policy whose leaf is `oldLeaf`, and I
// approve this change." It says nothing about where the leaf is stored: the
// batch circuit checks that later, and skips the change if it does not fit.
// Byte layouts are specified in docs/registry.md.

include "tagged_sha256.circom";

function TAG_APPROVE() { return 0x7061612e617070726f76652e76300000; } // "paa.approve.v0"

template Approval() {
    signal input pubHash; // the only public input

    signal input policySalt[256];
    signal input sk[256];
    signal input changeHash[256]; // opaque here; the registry computes it

    AssertBits(256)(policySalt);
    AssertBits(256)(sk);
    AssertBits(256)(changeHash);

    // keyCommit = SHA-256(tag || sk)
    component key = TaggedSha256(TAG_KEY(), 256);
    key.in <== sk;

    // oldLeaf = SHA-256(tag || policySalt || schemeId || keyCommit), schemeId = 0
    component leaf = TaggedSha256(TAG_LEAF(), 256 + 8 + 256);
    for (var i = 0; i < 256; i++) {
        leaf.in[i] <== policySalt[i];
        leaf.in[264 + i] <== key.out[i];
    }
    for (var i = 0; i < 8; i++) {
        leaf.in[256 + i] <== 0;
    }

    // pubHash = SHA-256(tag || oldLeaf || changeHash) mod 2^253
    component pub = TaggedSha256(TAG_APPROVE(), 512);
    for (var i = 0; i < 256; i++) {
        pub.in[i] <== leaf.out[i];
        pub.in[256 + i] <== changeHash[i];
    }
    var packed = 0;
    for (var i = 3; i < 256; i++) {
        packed = 2 * packed + pub.out[i];
    }
    pubHash === packed;
}
