pragma circom 2.1.9;

include "../batch.circom";

component main {public [pubHash]} = Batch(20, 2); // tree depth 20, at most 2 entries
