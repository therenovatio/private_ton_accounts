// TEST ONLY. Sends a message that carries the initial state of another account,
// as someone who restores a frozen registry would do. The test creates the state.
struct SenderStorage {
    to: address
    value: coins
    stateInit: cell
}

contract StateSender {
    storage: SenderStorage
}

fun onInternalMessage(_in: InMessage) {
    val storage = SenderStorage.fromCell(contract.getData());
    // int_msg_info without bounce, the state in a reference and an empty body
    val message = beginCell()
        .storeUint(0x10, 6)
        .storeAddress(storage.to)
        .storeCoins(storage.value)
        .storeUint(0, 1 + 4 + 4 + 64 + 32)
        .storeUint(0b11, 2)
        .storeRef(storage.stateInit)
        .storeBool(false)
        .endCell();
    sendRawMessage(message, SEND_MODE_PAY_FEES_SEPARATELY);
}
