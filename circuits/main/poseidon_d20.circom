pragma circom 2.1.9;

include "../spend.circom";

component main {public [pubHash]} = Spend(20, 1); // node hash: poseidon
