// TEST ONLY, not the registry. It shows that the three generated verifiers can
// be imported next to each other, and that TVM computes the same hashes as
// scripts/lib/registry.mjs. It has no state and handles no messages.
import "../../contracts/wallet-types"
import "../../build/verifier/groth16_verifier"
import "../../build/verifier/approval_verifier"
import "../../build/verifier/batch_verifier"

contract RegistryVerifiersTest {}

const TAG_CHANGE: uint128 = 0x7061612e6368616e67652e7630000000  // "paa.change.v0"
const TAG_APPROVE: uint128 = 0x7061612e617070726f76652e76300000 // "paa.approve.v0"
const TAG_QUEUE: uint128 = 0x7061612e71756575652e763000000000   // "paa.queue.v0"
const TAG_BATCH: uint128 = 0x7061612e62617463682e763000000000   // "paa.batch.v0"
const MASK_253 = (1 << 253) - 1

struct ChangePreimage {
    tag: uint128
    globalId: int32
    registry: address
    slotIndex: uint32
    oldLeaf: uint256
    newLeaf: uint256
    expiry: uint32
    proofSystemId: uint8
}

// SHA-256 over the joined bits of two builders.
@pure
fun sha256Of2(a: builder, b: builder): uint256
    asm "2 PUSHINT" "HASHEXT_SHA256"

fun onInternalMessage(_: InMessage) {}

get fun changeHash(globalId: int, registry: address, slotIndex: int, oldLeaf: uint256, newLeaf: uint256, expiry: int, proofSystemId: int): uint256 {
    val preimage: ChangePreimage = {
        tag: TAG_CHANGE,
        globalId: globalId as int32,
        registry,
        slotIndex: slotIndex as uint32,
        oldLeaf,
        newLeaf,
        expiry: expiry as uint32,
        proofSystemId: proofSystemId as uint8,
    };
    return preimage.toCell().hash();
}

get fun approvalPubHash(oldLeaf: uint256, changeHash: uint256): uint256 {
    val preimage = beginCell().storeUint(TAG_APPROVE, 128).storeUint(oldLeaf, 256).storeUint(changeHash, 256);
    return preimage.endCell().beginParse().bitsHash() & MASK_253;
}

get fun chainNext(chain: uint256, slotIndex: int, oldLeaf: uint256, newLeaf: uint256): uint256 {
    val preimage = beginCell()
        .storeUint(TAG_QUEUE, 128)
        .storeUint(chain, 256)
        .storeUint(slotIndex, 32)
        .storeUint(oldLeaf, 256)
        .storeUint(newLeaf, 256);
    return preimage.endCell().beginParse().bitsHash();
}

// 1448 bits do not fit in one cell, so two builders are hashed together.
get fun batchPubHash(oldRoot: uint256, newRoot: uint256, chainBefore: uint256, chainAfter: uint256, k: int, receiver: address): uint256 {
    val (workchain, accountId) = receiver.getWorkchainAndHash();
    return sha256Of2(
        beginCell().storeUint(TAG_BATCH, 128).storeUint(oldRoot, 256).storeUint(newRoot, 256),
        beginCell().storeUint(chainBefore, 256).storeUint(chainAfter, 256).storeUint(k, 32)
            .storeInt(workchain, 8).storeUint(accountId, 256)
    ) & MASK_253;
}

get fun verifySpend(proofCell: cell, pubHash: int): bool {
    val proof = Proof.fromCell(proofCell);
    return groth16VerifyArray(proof.a as slice, proof.b.load().b as slice, proof.c as slice, [pubHash]);
}

get fun verifyApproval(proofCell: cell, pubHash: int): bool {
    val proof = Proof.fromCell(proofCell);
    return approvalGroth16VerifyArray(proof.a as slice, proof.b.load().b as slice, proof.c as slice, [pubHash]);
}

get fun verifyBatch(proofCell: cell, pubHash: int): bool {
    val proof = Proof.fromCell(proofCell);
    return batchGroth16VerifyArray(proof.a as slice, proof.b.load().b as slice, proof.c as slice, [pubHash]);
}
