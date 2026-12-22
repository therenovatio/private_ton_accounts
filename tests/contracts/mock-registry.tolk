// TEST ONLY. Stands in for the policy registry, which does not exist yet: it
// has a fixed set of recent roots, no tree, no queue, no fees and no rent rules.
import "../../contracts/wallet-types"

struct MockStorage {
    recentRoots: map<uint256, bool>
}

contract MockRegistry {
    storage: MockStorage
    incomingMessages: AttestRequest
}

fun onInternalMessage(in: InMessage) {
    if (in.body.isEmpty()) {
        return; // deployment
    }
    val msg = AttestRequest.fromSlice(in.body);
    val storage = MockStorage.fromCell(contract.getData());
    assert (storage.recentRoots.exists(msg.root)) throw 700;

    val forward = createMessage({
        bounce: BounceMode.NoBounce,
        dest: msg.wallet,
        value: 0,
        body: AttestedSpend {
            checkedAt: blockchain.now(),
            root: msg.root,
            payload: msg.payload,
        },
    });
    forward.send(SEND_MODE_CARRY_ALL_REMAINING_MESSAGE_VALUE);
}
