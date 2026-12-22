pragma circom 2.1.9;

// Test-only entry point for AssertBelowModulus.
include "../../circuits/merkle_poseidon.circom";

template Main() {
    signal input in[256];
    AssertBits(256)(in);
    AssertBelowModulus()(in);
}

component main = Main();
