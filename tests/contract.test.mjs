// Runs a real proof through contracts/harness.tolk in a local TON sandbox.
// The first run performs the throwaway trusted setup, which is slow.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { createHash } from 'node:crypto';
import { bls12_381 } from '@noble/curves/bls12-381.js';
import { dummySpend, pubHash } from '../scripts/lib/paa.mjs';
import { compileHarness, compressProof, deployHarness, verifyBody } from '../scripts/lib/harness.mjs';
import { CIRCUITS, ensureSetup, exportVerifier, files, prove, readJson, verify, witness } from '../scripts/lib/zk.mjs';

const name = 'poseidon_d20';
const spend = dummySpend(CIRCUITS[name].hash, CIRCUITS[name].depth);
const INVALID_PROOF = 400;
const INVALID_POINT = 258;
let harness, proof, publicSignals, points;

const flip = (buf) => {
  const copy = Buffer.from(buf);
  copy[31] ^= 1;
  return copy;
};
const send = (changes = {}, p = points) => harness.send(verifyBody({ ...spend, ...changes }, p));
// The three highest bits of the hash, which pubHash must drop.
const droppedBits = ({ root, commitment, paymentHash }) =>
  createHash('sha256').update(root).update(commitment).update(paymentHash).digest()[0] >> 5;

before(async () => {
  await ensureSetup(name);
  await witness(name, spend);
  prove(name);
  proof = readJson(files(name).proof);
  publicSignals = readJson(files(name).publicSignals);
  points = await compressProof(proof, publicSignals);
  exportVerifier(name);
  harness = await deployHarness((await compileHarness()).code);
});
after(() => globalThis.curve_bls12381?.terminate());

test('snarkjs accepts the proof off-chain', async () => {
  assert.equal(await verify(name), true);
});

test('the contract computes the same pubHash as the reference implementation', async () => {
  assert.equal(await harness.pubHash(spend), spend.pubHash);
});

test('the contract drops exactly the top three bits of pubHash', async () => {
  // The proven spend must exercise this too, or the other tests cannot see it.
  assert.equal(droppedBits(spend), 0b111);
  const seen = new Set();
  for (let i = 0; seen.size < 8; i++) {
    const input = { ...spend, paymentHash: Buffer.alloc(32, i) };
    seen.add(droppedBits(input));
    assert.equal(await harness.pubHash(input), pubHash(input.root, input.commitment, input.paymentHash));
  }
});

test('a valid proof is accepted on-chain', async (t) => {
  const { exitCode, gasUsed } = await send();
  assert.equal(exitCode, 0);
  t.diagnostic(`gas used: ${gasUsed}`);
  console.log(`on-chain verification gas (${name}): ${gasUsed}`);
});

for (const field of ['paymentHash', 'root', 'commitment']) {
  test(`a proof is rejected when ${field} is changed`, async () => {
    assert.equal((await send({ [field]: flip(spend[field]) })).exitCode, INVALID_PROOF);
  });
}

test('a proof with a wrong (but valid) curve point is rejected', async () => {
  assert.equal((await send({}, { ...points, pi_a: points.pi_c })).exitCode, INVALID_PROOF);
});

// Compressed point encodings (big-endian x). The top bits of the first byte are
// flags: 0x80 = compressed, 0x40 = point at infinity.
const encode = (length, flags, x = 0) => {
  const point = Buffer.alloc(length);
  point[0] = flags;
  point[length - 1] = x;
  return point;
};
// Smallest x whose point is on the curve but outside the prime-order subgroup,
// and smallest x that is not on the curve at all.
function badX({ Point }, toField) {
  const { Fp, b } = { Fp: Point.Fp, b: Point.CURVE().b };
  const found = {};
  for (let x = 1; found.offCurve === undefined || found.offSubgroup === undefined; x++) {
    const fx = toField(x);
    let y;
    try {
      y = Fp.sqrt(Fp.add(Fp.mul(Fp.sqr(fx), fx), b));
    } catch {
      found.offCurve ??= x;
      continue;
    }
    if (!Point.fromAffine({ x: fx, y }).isTorsionFree()) found.offSubgroup ??= x;
  }
  return found;
}
const g1 = badX(bls12_381.G1, (x) => BigInt(x));
const g2 = badX(bls12_381.G2, (x) => ({ c0: BigInt(x), c1: 0n }));
for (const [point, length, x] of [['pi_a', 48, g1], ['pi_b', 96, g2], ['pi_c', 48, g1]]) {
  for (const [what, encoding] of [
    ['without the compression flag', encode(length, 0)],
    ['at infinity', encode(length, 0xc0)],
    ['that is not on the curve', encode(length, 0x80, x.offCurve)],
    ['outside the subgroup', encode(length, 0x80, x.offSubgroup)],
  ]) {
    test(`a proof with ${point} ${what} is rejected as malformed`, async () => {
      assert.equal((await send({}, { ...points, [point]: encoding })).exitCode, INVALID_POINT);
    });
  }
}
