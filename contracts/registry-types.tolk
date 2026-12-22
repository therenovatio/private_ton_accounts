// Storage, messages and exit codes of the version-0 policy registry.
// UNAUDITED EXPERIMENT, no real funds. docs/registry.md describes every layout.
//
// This file has no entry points, so that other contracts can import it. The
// messages between the registry and a wallet are in wallet-types.tolk.
import "wallet-types"

const TAG_CHANGE: uint128 = 0x7061612e6368616e67652e7630000000  // "paa.change.v0"
const TAG_APPROVE: uint128 = 0x7061612e617070726f76652e76300000 // "paa.approve.v0"
const TAG_QUEUE: uint128 = 0x7061612e71756575652e763000000000   // "paa.queue.v0"
const TAG_BATCH: uint128 = 0x7061612e62617463682e763000000000   // "paa.batch.v0"
const MASK_253 = (1 << 253) - 1

// Both are fixed by the batch circuit that the verifier belongs to.
const SLOT_COUNT = 1 << 20
const MAX_BATCH = 2

// TON allows 65,536 cells for one account. A map with n values takes 2n - 1
// cells, so these two limits together stay below 48,000. Without them, a flood
// could make the registry too large to accept any message that adds data.
const MAX_WAITING_ENTRIES = 12000
const MAX_REMEMBERED_APPROVALS = 12000

// Upper bounds for the gas of one message, used to refuse a message that brings
// too little value. The attached value pays for the real gas in every case. They
// cover full lists and a message that drops 12 expired checkpoints.
const GAS_REGISTER = 45000
const GAS_APPROVE = 170000
const GAS_BATCH = 170000
const GAS_ATTEST = 35000
const GAS_PUBLISH = 35000

enum RegistryError {
    RootNotAccepted = 700
    NotEnoughValue = 701
    EmptyLeaf = 702
    TreeFull = 703
    QueueFull = 704
    UnknownSlot = 705
    ApprovalExpired = 706
    ExpiryTooFar = 707
    ApprovalAlreadyUsed = 708
    TooManyApprovals = 709
    InvalidApprovalProof = 710
    StaleBatch = 711
    InvalidBatchSize = 712
    BatchBeyondQueue = 713
    InvalidBatchProof = 714
    UnsupportedProofSystem = 715
    NothingToPublish = 716
    UnknownMessage = 0xFFFF
}

// ---------------------------------------------------------------- storage

struct RegistryStorage {
    formatVersion: uint8
    nextSlot: uint32
    root: uint256             // the policy tree after `queue.appliedCount` entries
    checkpointRoot: uint256   // the current checkpoint, which never expires
    checkpointTime: uint32    // when it became the current one
    replacedCheckpoints: map<uint256, uint32> // root -> refused from this time on
    queue: Cell<Queue>
    params: Cell<RegistryParams>
}

struct Queue {
    appliedCount: uint64      // entries that a batch has processed, since deployment
    appendedCount: uint64     // all entries, since deployment
    appliedChain: uint256     // chain value after `appliedCount` entries
    lastChain: uint256        // chain value after `appendedCount` entries
    // Number of a waiting entry (the first ever is 1) -> chain value after it.
    waiting: map<uint64, uint256>
    // Approvals that were used and have not expired. Sorted by expiry time.
    usedApprovals: map<UsedApproval, ()>
    usedApprovalCount: uint16
}

struct UsedApproval {
    expiry: uint32
    changeHash: uint256
}

// Never changes.
struct RegistryParams {
    proofSystemId: uint8
    checkpointInterval: uint32  // seconds
    gracePeriod: uint32         // seconds
    maxApprovalLifetime: uint32 // seconds
    registrationFee: coins
    updateFee: coins
    rewardPerEntry: coins
    forwardFee: coins           // contribution of each forwarded payment
    rentReserve: coins
    verifierKeys: Cell<VerifierKeyHashes>
}

struct VerifierKeyHashes {
    approval: uint256
    batch: uint256
}

fun RegistryStorage.load(): RegistryStorage {
    return RegistryStorage.fromCell(contract.getData());
}

fun RegistryStorage.save(self) {
    contract.setData(self.toCell());
}

// --------------------------------------------------------------- messages

// Anyone -> registry. The registry chooses the slot.
struct (0x50414140) RegisterLeaf {
    leaf: uint256
}

// Anyone -> registry. The proof shows that the owner of `oldLeaf` approves.
struct (0x50414141) ApproveChange {
    slotIndex: uint32
    oldLeaf: uint256
    newLeaf: uint256
    expiry: uint32
    proof: Cell<Proof>
}

// Anyone -> registry. Applies the next `k` waiting entries.
struct (0x50414142) ApplyBatch {
    appliedCount: uint64 // the registry's value when the proof was made
    k: uint8
    newRoot: uint256
    proof: Cell<Proof>
}

// Anyone -> registry. Every other message does the same as a side effect.
struct (0x50414143) PublishCheckpoint {}

// Registry -> sender of RegisterLeaf or ApproveChange, with the unused value.
struct (0x50414148) EntryQueued {
    entryNumber: uint64
    slotIndex: uint32
}

// Registry -> sender of ApplyBatch, with the reward and the unused value.
struct (0x50414149) BatchApplied {
    appliedCount: uint64
    reward: coins
}

// Registry -> sender of PublishCheckpoint, with the unused value.
struct (0x5041414a) CheckpointPublished {
    root: uint256
}

// ---------------------------------------------------------- hashed values

// The owner approves the representation hash of this cell.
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
