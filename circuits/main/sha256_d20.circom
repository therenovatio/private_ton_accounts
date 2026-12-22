pragma circom 2.1.9;

include "../spend.circom";

component main {public [pubHash]} = Spend(20, 0); // node hash: sha256
