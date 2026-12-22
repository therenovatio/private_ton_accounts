// Storage, messages and exit codes of the version-0 wallet.
// UNAUDITED EXPERIMENT, no real funds. docs/wallet.md describes every layout.
//
// This file has no entry points, so that other contracts can import it.

// 16-byte domain tags: ASCII text, padded on the right with zero bytes.
const TAG_PAYMENT: uint128 = 0x7061612e7061792e7630000000000000 // "paa.pay.v0"
const TAG_GAS: uint128 = 0x7061612e6761732e7630000000000000     // "paa.gas.v0"

const PROOF_SYSTEM_GROTH16 = 0

// Send modes a payment may use: pay fees separately (1), ignore errors (2),
// remaining message value (64), whole balance (128).
const ALLOWED_SEND_MODES = 1 | 2 | 64 | 128
const MAX_ACTIONS = 255

// The registry's statement "this root is recent" is accepted for this long.
const MAX_ATTESTATION_AGE = 600 // seconds

// Path A may neither send more than this per message nor go below the reserve.
const MAX_FORWARD_VALUE = grams("0.5")
const MIN_RESERVE = grams("0.1")
// Upper bound for the gas of the external-message transaction of path A.
const EXTERNAL_GAS_BOUND = 15000

enum WalletError {
    InvalidProof = 400
    NotFromRegistry = 401
    AttestationTooOld = 402
    PaymentExpired = 403
    WrongPaymentCounter = 404
    InvalidActionList = 405
    TooManyActions = 406
    IgnoreErrorsRequired = 407
    UnsupportedSendMode = 408
    Groth16Disabled = 409
    ExitNotImplemented = 410
    WrongGasCounter = 411
    InvalidGasSignature = 412
    BalanceBelowReserve = 413
    ForwardValueTooHigh = 414
    UnsupportedProofSystem = 415
    GasRequestExpired = 416
    BalanceBelowApproved = 417
}

// ---------------------------------------------------------------- storage

struct WalletStorage {
    formatVersion: uint8
    groth16Disabled: bool
    gasCounter: uint32
    paymentCounter: uint32
    proofSystemId: uint8
    gasPublicKey: uint256
    walletCommitment: uint256
    registry: address
    fixed: Cell<FixedData>
}

// Never changes in version 0. Kept apart because it does not fit in one cell.
struct FixedData {
    verifierKeyHash: uint256
    exitKeyCommitment: uint256 // reserved, see ExitRequest
    exitCounter: uint32        // reserved, see ExitRequest
}

fun WalletStorage.load(): WalletStorage {
    return WalletStorage.fromCell(contract.getData());
}

fun WalletStorage.save(self) {
    contract.setData(self.toCell());
}

// --------------------------------------------------------------- messages

struct ProofB {
    b: bits768
}

struct Proof {
    a: bits384
    c: bits384
    b: Cell<ProofB>
}

// `outList` is a complete TVM c5 action list, as in Wallet V5. The wallet pays
// only while its balance is at least `minBalance`, which the owner approves too.
struct (0x00) PaymentAction {
    minBalance: coins
    outList: cell
}

struct (0x01) GasKeyChangeAction {
    newGasPublicKey: uint256
}

type SpendAction = PaymentAction | GasKeyChangeAction

struct SpendPayload {
    paymentCounter: uint32
    validUntil: uint32
    action: SpendAction
    proof: Cell<Proof>
}

// Any sender -> registry. The wallet itself is the sender in path A.
struct (0x50414131) AttestRequest {
    wallet: address
    root: uint256
    payload: Cell<SpendPayload>
}

// Registry -> wallet.
struct (0x50414132) AttestedSpend {
    checkedAt: uint32
    root: uint256
    payload: Cell<SpendPayload>
}

// Path A, external message -> wallet.
struct (0x50414133) GasKeyRequest {
    signature: bits512
    gasCounter: uint32
    validUntil: uint32
    forwardValue: coins
    root: uint256
    payload: Cell<SpendPayload>
}

// The emergency exit DOES NOT EXIST in version 0. Its opcode is reserved, and
// the wallet rejects every message that uses it.
struct (0x50414134) ExitRequest {
    rest: RemainingBitsAndRefs
}

// ---------------------------------------------------------- hashed values

// paymentHash is the representation hash of this cell.
struct PaymentPreimage {
    tag: uint128
    globalId: int32
    wallet: address
    paymentCounter: uint32
    validUntil: uint32
    proofSystemId: uint8
    verifierKeyHash: uint256
    action: SpendAction
}

// The gas key signs the representation hash of this cell.
struct GasRequestPreimage {
    tag: uint128
    globalId: int32
    wallet: address
    gasCounter: uint32
    validUntil: uint32
    forwardValue: coins
    root: uint256
    payload: Cell<SpendPayload>
}
