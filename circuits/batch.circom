pragma circom 2.1.9;

// UNAUDITED EXPERIMENT. Do not use with real funds.
//
// Proves: "applying the next k entries of the registry's queue, in order, moves
// the policy tree from oldRoot to newRoot." An entry whose old leaf is not the
// one stored in its slot is skipped. Nothing here is secret. The proof also names
// who gets the reward, so a copy of it pays the same receiver.
// Byte layouts are specified in docs/registry.md.

include "bitify.circom";
include "comparators.circom";
include "tagged_sha256.circom";
include "merkle_poseidon.circom";

function TAG_QUEUE() { return 0x7061612e71756575652e763000000000; } // "paa.queue.v0"
function TAG_BATCH() { return 0x7061612e62617463682e763000000000; } // "paa.batch.v0"

// A 256-bit leaf as the two 128-bit numbers that MerkleRootPoseidon hashes into
// the lowest node. Two leaves are equal exactly if both numbers are equal. The
// caller must constrain `leaf` to be bits.
template LeafHalves() {
    signal input leaf[256];
    signal output out[2];

    var hi = 0;
    var lo = 0;
    for (var i = 0; i < 128; i++) {
        hi = 2 * hi + leaf[i];
        lo = 2 * lo + leaf[128 + i];
    }
    out[0] <== hi;
    out[1] <== lo;
}

// Applies one queue entry to the tree with the given root.
//
// The prover must open the slot: `currentLeaf` and `siblings` must hash to
// `root`. Another opening of the same slot would be a Poseidon collision, so
// the prover cannot lie about the stored leaf, and `apply` follows from it.
template ApplyEntry(DEPTH) {
    assert(DEPTH >= 1 && DEPTH < 32);

    signal input root;
    signal input active; // must be constrained to a bit by the caller
    signal input slotBits[32]; // least significant bit first, constrained by the caller
    signal input oldLeaf[2];
    signal input newLeaf[2];
    signal input currentLeaf[2];
    signal input siblings[DEPTH];
    signal output newRoot;

    // A slot number outside the tree never matches. Its entry is skipped like
    // any other that does not fit, so no entry can block the queue.
    var highBits = 0;
    for (var i = DEPTH; i < 32; i++) {
        highBits += slotBits[i];
    }
    signal slotInTree <== IsZero()(highBits);

    signal sameHi <== IsEqual()([oldLeaf[0], currentLeaf[0]]);
    signal sameLo <== IsEqual()([oldLeaf[1], currentLeaf[1]]);
    signal sameLeaf <== sameHi * sameLo;
    signal matches <== sameLeaf * slotInTree;
    signal apply <== matches * active;

    signal nextLeaf[2];
    nextLeaf[0] <== currentLeaf[0] + apply * (newLeaf[0] - currentLeaf[0]);
    nextLeaf[1] <== currentLeaf[1] + apply * (newLeaf[1] - currentLeaf[1]);

    // Both roots use the same slot bits and the same siblings, so nothing but
    // this slot can change. If nextLeaf is currentLeaf, newRoot is root.
    signal current[DEPTH + 1];
    signal next[DEPTH + 1];
    signal currentSwap[DEPTH];
    signal nextSwap[DEPTH];
    current[0] <== PoseidonNode()(currentLeaf[0], currentLeaf[1]);
    next[0] <== PoseidonNode()(nextLeaf[0], nextLeaf[1]);
    for (var d = 0; d < DEPTH; d++) {
        currentSwap[d] <== slotBits[d] * (siblings[d] - current[d]);
        current[d + 1] <== PoseidonNode()(current[d] + currentSwap[d], siblings[d] - currentSwap[d]);
        nextSwap[d] <== slotBits[d] * (siblings[d] - next[d]);
        next[d + 1] <== PoseidonNode()(next[d] + nextSwap[d], siblings[d] - nextSwap[d]);
    }
    current[DEPTH] === root;
    newRoot <== next[DEPTH];
}

// N is the largest number of entries in one batch. The witness always contains
// N entries. Those after the first k are padding: they must open some slot of
// the final tree, but change neither the root nor the chain value.
template Batch(DEPTH, N) {
    assert(N >= 1 && N <= 255);

    signal input pubHash; // the only public input

    signal input oldRoot;
    signal input chainBefore[256];
    signal input k;
    signal input slotIndex[N];
    signal input oldLeaf[N][256];
    signal input newLeaf[N][256];
    signal input currentLeaf[N][2];
    signal input siblings[N][DEPTH];
    // Workchain (8 bits) and account id (256 bits). It has no meaning here: only
    // pubHash depends on it, and the registry takes the receiver from the message.
    signal input receiver[264];

    AssertBits(256)(chainBefore);
    AssertBits(264)(receiver);

    // 1 <= k <= N. LessThan needs both numbers below 2^8, hence kBits first.
    signal kBits[8] <== Num2Bits(8)(k);
    signal kIsAtMostN <== LessEqThan(8)([k, N]);
    kIsAtMostN === 1;
    signal active[N];
    for (var i = 0; i < N; i++) {
        active[i] <== LessThan(8)([i, k]);
    }
    active[0] === 1;

    signal root[N + 1];
    signal chain[N + 1][256];
    signal slotBits[N][32];
    signal oldHalves[N][2];
    signal newHalves[N][2];
    component link[N];
    root[0] <== oldRoot;
    chain[0] <== chainBefore;
    for (var e = 0; e < N; e++) {
        AssertBits(256)(oldLeaf[e]);
        AssertBits(256)(newLeaf[e]);
        // One decomposition feeds both the chain hash and the Merkle path.
        slotBits[e] <== Num2Bits(32)(slotIndex[e]);

        // chain' = SHA-256(tag || chain || uint32(slot) || oldLeaf || newLeaf)
        link[e] = TaggedSha256(TAG_QUEUE(), 256 + 32 + 256 + 256);
        for (var i = 0; i < 256; i++) {
            link[e].in[i] <== chain[e][i];
            link[e].in[288 + i] <== oldLeaf[e][i];
            link[e].in[544 + i] <== newLeaf[e][i];
        }
        for (var i = 0; i < 32; i++) {
            link[e].in[256 + i] <== slotBits[e][31 - i];
        }
        for (var i = 0; i < 256; i++) {
            chain[e + 1][i] <== chain[e][i] + active[e] * (link[e].out[i] - chain[e][i]);
        }

        oldHalves[e] <== LeafHalves()(oldLeaf[e]);
        newHalves[e] <== LeafHalves()(newLeaf[e]);
        root[e + 1] <== ApplyEntry(DEPTH)(
            root[e], active[e], slotBits[e], oldHalves[e], newHalves[e], currentLeaf[e], siblings[e]
        );
    }

    // pubHash = SHA-256(tag || oldRoot || newRoot || chainBefore || chainAfter
    //                   || uint32(k) || receiver) mod 2^253
    // The 181 bytes still fit into three SHA-256 blocks, which hold at most 183.
    signal oldRootBits[256] <== FieldToBits256()(root[0]);
    signal newRootBits[256] <== FieldToBits256()(root[N]);
    component pub = TaggedSha256(TAG_BATCH(), 4 * 256 + 32 + 264);
    for (var i = 0; i < 256; i++) {
        pub.in[i] <== oldRootBits[i];
        pub.in[256 + i] <== newRootBits[i];
        pub.in[512 + i] <== chainBefore[i];
        pub.in[768 + i] <== chain[N][i];
    }
    for (var i = 0; i < 32; i++) {
        if (i < 8) {
            pub.in[1024 + 31 - i] <== kBits[i];
        } else {
            pub.in[1024 + 31 - i] <== 0;
        }
    }
    for (var i = 0; i < 264; i++) {
        pub.in[1056 + i] <== receiver[i];
    }
    var packed = 0;
    for (var i = 3; i < 256; i++) {
        packed = 2 * packed + pub.out[i];
    }
    pubHash === packed;
}
