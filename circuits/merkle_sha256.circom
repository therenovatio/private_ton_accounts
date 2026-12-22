pragma circom 2.1.9;

include "tagged_sha256.circom";

// Merkle root with node = SHA-256("paa.node.v0" tag || left || right).
// indexBits[0] is the least significant slot bit and belongs to the leaf level:
// 0 means the current node is the left child, 1 means it is the right child.
// The caller must constrain leaf and indexBits to be bits.
template MerkleRootSha256(DEPTH) {
    signal input leaf[256];
    signal input indexBits[DEPTH];
    signal input siblings[DEPTH][256];
    signal output root[256];

    signal cur[DEPTH + 1][256];
    signal swap[DEPTH][256];
    component node[DEPTH];

    cur[0] <== leaf;
    for (var d = 0; d < DEPTH; d++) {
        AssertBits(256)(siblings[d]);
        node[d] = TaggedSha256(TAG_NODE(), 512);
        for (var i = 0; i < 256; i++) {
            swap[d][i] <== indexBits[d] * (siblings[d][i] - cur[d][i]);
            node[d].in[i] <== cur[d][i] + swap[d][i];
            node[d].in[256 + i] <== siblings[d][i] - swap[d][i];
        }
        cur[d + 1] <== node[d].out;
    }
    root <== cur[DEPTH];
}
