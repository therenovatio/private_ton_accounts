// Reference Poseidon over the BLS12-381 scalar field (t = 3, x^5, 8 full and
// 57 partial rounds). Constants come from the Grain LFSR generator in
// @noble/curves; tests/circuit.test.mjs checks the result against the test
// vector published by the Poseidon authors.
import { grainGenConstants, poseidon } from '@noble/curves/abstract/poseidon.js';
import { bls12_381 } from '@noble/curves/bls12-381.js';

const base = { Fp: bls12_381.fields.Fr, t: 3, roundsFull: 8, roundsPartial: 57, sboxPower: 5 };

export const constants = grainGenConstants(base);
export const permute = poseidon({ ...base, ...constants });
export const poseidonNode = (left, right) => permute([0n, left, right])[0];
