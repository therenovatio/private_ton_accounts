pragma circom 2.1.9;

// UNAUDITED EXPERIMENT. Do not use with real funds.
//
// Proves: "I know the secret key of the policy stored in the registry slot that
// this wallet is committed to, and I approve this payment hash."
// Byte layouts are specified in docs/prototype.md.

include "bitify.circom";
include "tagged_sha256.circom";
include "merkle_sha256.circom";
include "merkle_poseidon.circom";

function NODE_SHA256()   { return 0; }
function NODE_POSEIDON() { return 1; }

// Signals per Merkle sibling: 256 bits for SHA-256, one element for Poseidon.
function SIBLING_WIDTH(NODE_HASH) {
    if (NODE_HASH == 0) { return 256; }
    return 1;
}

template Spend(DEPTH, NODE_HASH) {
    assert(DEPTH >= 1 && DEPTH <= 32);
    assert(NODE_HASH == NODE_SHA256() || NODE_HASH == NODE_POSEIDON());

    signal input pubHash; // the only public input

    signal input walletSalt[256];
    signal input slotIndex;
    signal input policySalt[256];
    signal input sk[256];
    signal input siblings[DEPTH][SIBLING_WIDTH(NODE_HASH)];
    signal input paymentHash[256];

    AssertBits(256)(walletSalt);
    AssertBits(256)(policySalt);
    AssertBits(256)(sk);
    AssertBits(256)(paymentHash);

    // One decomposition of slotIndex feeds both the wallet commitment and the
    // Merkle path, so the committed slot and the proven slot cannot differ.
    signal indexBits[DEPTH] <== Num2Bits(DEPTH)(slotIndex);

    // walletCommitment = SHA-256(tag || walletSalt || uint32(slotIndex))
    component wallet = TaggedSha256(TAG_WALLET(), 256 + 32);
    for (var i = 0; i < 256; i++) {
        wallet.in[i] <== walletSalt[i];
    }
    for (var i = 0; i < 32; i++) {
        if (i < DEPTH) {
            wallet.in[256 + 31 - i] <== indexBits[i];
        } else {
            wallet.in[256 + 31 - i] <== 0;
        }
    }

    // keyCommit = SHA-256(tag || sk)
    component key = TaggedSha256(TAG_KEY(), 256);
    key.in <== sk;

    // leaf = SHA-256(tag || policySalt || schemeId || keyCommit), schemeId = 0
    component leaf = TaggedSha256(TAG_LEAF(), 256 + 8 + 256);
    for (var i = 0; i < 256; i++) {
        leaf.in[i] <== policySalt[i];
        leaf.in[264 + i] <== key.out[i];
    }
    for (var i = 0; i < 8; i++) {
        leaf.in[256 + i] <== 0;
    }

    signal root[256];
    if (NODE_HASH == NODE_SHA256()) {
        root <== MerkleRootSha256(DEPTH)(leaf.out, indexBits, siblings);
    } else {
        root <== MerkleRootPoseidon(DEPTH)(leaf.out, indexBits, siblings);
    }

    // pubHash = SHA-256(root || walletCommitment || paymentHash) mod 2^253
    component pub = Sha256(768);
    for (var i = 0; i < 256; i++) {
        pub.in[i] <== root[i];
        pub.in[256 + i] <== wallet.out[i];
        pub.in[512 + i] <== paymentHash[i];
    }
    var packed = 0;
    for (var i = 3; i < 256; i++) {
        packed = 2 * packed + pub.out[i];
    }
    pubHash === packed;
}
