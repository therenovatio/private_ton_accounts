// Tests for the two circuits of the registry and their reference implementation.
// The first run performs phase 2 of the throwaway setup for each circuit, and
// also phase 1 if no other test has done it yet, which is slow.
import assert from 'node:assert/strict';
import { cpSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { Address, beginCell, Cell, contractAddress, toNano } from '@ton/core';
import { Blockchain } from '@ton/sandbox';
import { readR1cs } from 'r1csfile';
import * as snarkjs from 'snarkjs';
import { undeterminedSignals } from '../scripts/lib/determinism.mjs';
import { compileTolk, compressProof, proofToCell } from '../scripts/lib/harness.mjs';
import { circuitInput, dummySpend, toBigInt } from '../scripts/lib/paa.mjs';
import {
  applyEntry, approvalInput, approvalPubHash, batchPubHash, buildBatch, chainNext, changeHash, dummyRegistry, EMPTY_CHAIN,
  EMPTY_ROOT, policyTree, registration,
} from '../scripts/lib/registry.mjs';
import {
  calculateWitness, compile, ensureCompiled, ensureSetup, exportRegistryVerifier, exportVerifier, files, hasSetup, prove, readJson,
  run, verify, witnessFromInput,
} from '../scripts/lib/zk.mjs';

const repo = fileURLToPath(new URL('../', import.meta.url));
const APPROVAL = 'approval';
const BATCH = 'batch_d20_n2';
const FIELD_MODULUS = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const flip = (buf) => {
  const copy = Buffer.from(buf);
  copy[31] ^= 1;
  return copy;
};

// As in circuit.test.mjs: names the constraint that rejected a witness, innermost
// template first. `dirs` holds the sources that the circuit was compiled from.
const SOURCES = [`${repo}circuits/`, `${repo}node_modules/circomlib/circuits/`];
function templateLines(dirs) {
  return new Map(dirs.flatMap((dir) => readdirSync(dir).filter((f) => f.endsWith('.circom')).flatMap((f) => {
    const source = readFileSync(dir + f, 'utf8');
    return [...source.matchAll(/^template (\w+)/gm)].map(([, template]) => [template, source.split('\n')]);
  })));
}
const honestLines = templateLines(SOURCES);
const rejectsAt = (promise, expected, lines = honestLines) =>
  assert.rejects(promise, ({ message }) => {
    assert.match(message, /Assert Failed/);
    const frames = [...message.matchAll(/Error in template (\w+)_\d+ line: (\d+)/g)].map(
      ([, template, line]) => `${template}: ${lines.get(template)?.[line - 1].trim()}`,
    );
    assert.deepEqual(frames.slice(0, expected.length), expected);
    return true;
  });

const d = dummyRegistry();
const batch = (changes = {}) => buildBatch({ ...d, ...changes });
const batchWitness = (input) => witnessFromInput(BATCH, input);
const acceptsBatch = async (b) => {
  await batchWitness(b.input);
  assert.equal((await snarkjs.wtns.exportJson(files(BATCH).wtns))[1], b.pubHash);
};
// A cheating prover computes a pubHash that fits the false claim, so that only
// the constraint that forbids the lie can fail, and not the comparison at the end.
const claim = (b, changes) => batchPubHash({ ...b, ...changes }).toString();
const WRONG_BATCH = ['Batch: pubHash === packed;'];
const WRONG_ROOT = ['ApplyEntry: current[DEPTH] === root;'];

before(() => [APPROVAL, BATCH].forEach(compile));
after(() => globalThis.curve_bls12381?.terminate());

// ---------------------------------------------------------------- approval

const change = changeHash(d.approval);
const approval = approvalInput(d.alice, change);

test('approval: a valid witness agrees with the reference implementation', async () => {
  await witnessFromInput(APPROVAL, approval);
  assert.equal((await snarkjs.wtns.exportJson(files(APPROVAL).wtns))[1], approvalPubHash(d.alice.leaf, change));
  assert.equal(await snarkjs.wtns.check(files(APPROVAL).r1cs, files(APPROVAL).wtns), true);
});

test('approval: rejects a wrong sk, policySalt or owner', async () => {
  const { pubHash } = approval;
  const { policySalt, sk } = d.alice;
  for (const secrets of [{ policySalt, sk: flip(sk) }, { policySalt: flip(policySalt), sk }, d.bob]) {
    await rejectsAt(witnessFromInput(APPROVAL, { ...approvalInput(secrets, change), pubHash }), ['Approval: pubHash === packed;']);
  }
});

test('approval: is bound to every field of the change', async () => {
  const { approval: a } = d;
  const others = {
    globalId: a.globalId + 1,
    registry: contractAddress(0, { code: new Cell(), data: new Cell() }),
    slotIndex: a.slotIndex + 1,
    oldLeaf: flip(a.oldLeaf),
    newLeaf: flip(a.newLeaf),
    expiry: a.expiry + 1,
    proofSystemId: 1,
  };
  for (const [field, value] of Object.entries(others)) {
    const pubHash = approvalPubHash(a.oldLeaf, changeHash({ ...a, [field]: value })).toString();
    await rejectsAt(witnessFromInput(APPROVAL, { ...approval, pubHash }), ['Approval: pubHash === packed;']);
  }
  const pubHash = approvalPubHash(flip(a.oldLeaf), change).toString();
  await rejectsAt(witnessFromInput(APPROVAL, { ...approval, pubHash }), ['Approval: pubHash === packed;']);
});

test('approval: rejects a value that is not a bit', async () => {
  for (const field of ['policySalt', 'sk', 'changeHash']) {
    await rejectsAt(witnessFromInput(APPROVAL, { ...approval, [field]: approval[field].with(7, 2) }), [
      'AssertBits: in[i] * (in[i] - 1) === 0;', `Approval: AssertBits(256)(${field});`,
    ]);
  }
});

// ------------------------------------------------------------------- batch

test('batch: accepts applied and skipped entries and agrees with the reference implementation', async () => {
  const { alice, aliceNew, bob, bobNew, carol, leaves } = d;
  const [first, second] = d.entries;
  const wrong = { ...second, oldLeaf: flip(second.oldLeaf) };
  const wrongFirstHalf = { ...second, oldLeaf: Buffer.concat([flip(bob.leaf).subarray(16), bob.leaf.subarray(16)]) };
  const cases = [
    ['two neighbours', [first, second], [true, true]],
    ['one entry', [first], [true]],
    ['the second does not match', [first, wrong], [true, false]],
    ['only the first half differs', [first, wrongFirstHalf], [true, false]],
    ['the first does not match', [wrong, first], [false, true]],
    ['none matches', [wrong, wrong], [false, false]],
    ['one after the other in one slot', [first, d.change(aliceNew, alice)], [true, true]],
    ['two changes from the same old leaf', [first, { ...first, newLeaf: carol.leaf }], [true, false]],
    ['registrations', [registration(2, bobNew.leaf), registration(2 ** 20 - 1, carol.leaf)], [true, true]],
    ['a registration in an occupied slot', [registration(alice.slotIndex, carol.leaf)], [false]],
  ];
  for (const [what, entries, applied] of cases) {
    const b = batch({ entries });
    assert.deepEqual(b.applied, applied, what);
    const expected = new Map(leaves);
    entries.forEach((e, i) => applied[i] && expected.set(e.slotIndex, e.newLeaf));
    assert.deepEqual(b.newRoot, policyTree(expected).root, what);
    await acceptsBatch(b);
  }
  assert.equal(await snarkjs.wtns.check(files(BATCH).r1cs, files(BATCH).wtns), true);
});

test('batch: starts from the empty tree and the empty queue', async () => {
  const start = { leaves: new Map(), chain: EMPTY_CHAIN };
  const entries = [registration(0, d.alice.leaf), registration(1, d.bob.leaf)];
  const both = batch({ ...start, entries });
  assert.deepEqual(both.oldRoot, EMPTY_ROOT);
  await acceptsBatch(both);
  // Two batches of one entry end in the same state as one batch of two.
  const first = batch({ ...start, entries: entries.slice(0, 1) });
  const second = batch({ leaves: first.leaves, chain: first.chainAfter, entries: entries.slice(1) });
  await acceptsBatch(first);
  await acceptsBatch(second);
  assert.deepEqual([second.newRoot, second.chainAfter], [both.newRoot, both.chainAfter]);
});

test('batch: an entry for a slot outside the tree is skipped and cannot block the queue', async () => {
  const [first] = d.entries;
  const highBits = Array.from({ length: 12 }, (_, i) => first.slotIndex + 2 ** (20 + i)); // each of them alone
  for (const slotIndex of [...highBits, 2 ** 32 - 1]) {
    const b = batch({ entries: [{ ...first, slotIndex }, first] });
    assert.deepEqual(b.applied, [false, true]);
    await acceptsBatch(b);
  }
});

test('batch: rejects a false public value', async () => {
  const b = batch();
  for (const field of ['oldRoot', 'newRoot', 'chainBefore', 'chainAfter']) {
    await rejectsAt(batchWitness({ ...b.input, pubHash: claim(b, { [field]: flip(b[field]) }) }), WRONG_BATCH);
  }
  await rejectsAt(batchWitness({ ...b.input, pubHash: claim(b, { k: 1 }) }), WRONG_BATCH);
  const swapped = batch({ entries: d.entries.toReversed() });
  await rejectsAt(batchWitness({ ...swapped.input, pubHash: claim(swapped, { chainAfter: b.chainAfter }) }), WRONG_BATCH);
});

test('batch: a proof is bound to every byte of the receiver of the reward', async () => {
  const b = batch();
  const { workChain, hash } = d.receiver;
  const others = [
    new Address(-1, hash), new Address(1, hash), new Address(-128, hash),
    ...Array.from({ length: 32 }, (_, i) => new Address(workChain, hash.map((byte, j) => (i === j ? byte ^ 1 : byte)))),
  ];
  for (const receiver of others) {
    // The witness of one receiver with the public value of the other, both ways.
    await rejectsAt(batchWitness({ ...b.input, pubHash: claim(b, { receiver }) }), WRONG_BATCH);
    await rejectsAt(batchWitness({ ...b.input, receiver: batch({ receiver }).input.receiver }), WRONG_BATCH);
  }
  // The circuit has no opinion about the address itself.
  for (const receiver of [others[0], new Address(0, Buffer.alloc(32)), new Address(-1, Buffer.alloc(32, 0xff))]) {
    await acceptsBatch(batch({ receiver }));
  }
});

test('batch: rejects another slot, old leaf or new leaf than the one in the queue', async () => {
  const b = batch();
  for (const e of [0, 1]) {
    for (const [field, value] of [['oldLeaf', flip(d.entries[e].oldLeaf)], ['newLeaf', flip(d.entries[e].newLeaf)], ['slotIndex', d.carol.slotIndex]]) {
      const changed = batch({ entries: d.entries.with(e, { ...d.entries[e], [field]: value }) });
      await rejectsAt(batchWitness({ ...changed.input, pubHash: claim(changed, { chainAfter: b.chainAfter }) }), WRONG_BATCH);
    }
  }
});

test('batch: a prover cannot claim another stored leaf to skip a matching entry or apply another one', async () => {
  const other = [d.carol.leaf.subarray(0, 16), d.carol.leaf.subarray(16)].map((half) => toBigInt(half).toString());
  const b = batch();
  const skipped = { newRoot: b.oldRoot };
  await rejectsAt(batchWitness({ ...b.input, pubHash: claim(b, skipped), currentLeaf: b.input.currentLeaf.with(0, other) }), WRONG_ROOT);
  await rejectsAt(batchWitness({ ...b.input, pubHash: claim(b, skipped) }), WRONG_BATCH);

  const wrong = batch({ entries: [{ ...d.entries[0], oldLeaf: d.carol.leaf }] });
  const forced = { newRoot: policyTree(new Map(d.leaves).set(d.alice.slotIndex, d.aliceNew.leaf)).root };
  await rejectsAt(batchWitness({ ...wrong.input, pubHash: claim(wrong, forced), currentLeaf: wrong.input.currentLeaf.with(0, other) }), WRONG_ROOT);
  await rejectsAt(batchWitness({ ...wrong.input, pubHash: claim(wrong, forced) }), WRONG_BATCH);
});

test('batch: rejects a wrong sibling at every level, also for padding', async () => {
  for (const b of [batch(), batch({ entries: [d.entries[0]] })]) {
    for (const e of [0, 1]) {
      for (let level = 0; level < 20; level++) {
        const siblings = b.input.siblings.with(e, b.input.siblings[e].with(level, '12345'));
        await rejectsAt(batchWitness({ ...b.input, siblings }), WRONG_ROOT);
      }
    }
  }
});

test('batch: entries after k change nothing', async () => {
  const entries = [d.entries[0]];
  const plain = batch({ entries });
  // The padding is an entry that would match if it were active.
  const tempting = batch({ entries, padding: d.entries[1] });
  assert.notDeepEqual(tempting.input.newLeaf, plain.input.newLeaf);
  assert.equal(tempting.pubHash, plain.pubHash);
  await acceptsBatch(tempting);
  // It cannot be smuggled into the root or into the chain value either.
  const both = batch();
  await rejectsAt(batchWitness({ ...tempting.input, pubHash: claim(plain, { newRoot: both.newRoot }) }), WRONG_BATCH);
  await rejectsAt(batchWitness({ ...tempting.input, pubHash: claim(plain, { chainAfter: both.chainAfter }) }), WRONG_BATCH);
});

test('batch: k must be between 1 and N', async () => {
  const b = batch();
  const idle = { newRoot: b.oldRoot, chainAfter: b.chainBefore, k: 0 };
  await rejectsAt(batchWitness({ ...b.input, k: 0, pubHash: claim(b, idle) }), ['Batch: active[0] === 1;']);
  await rejectsAt(batchWitness({ ...b.input, k: 3, pubHash: claim(b, { k: 3 }) }), ['Batch: kIsAtMostN === 1;']);
  for (const k of [256 + 2, FIELD_MODULUS - 1n]) {
    await rejectsAt(batchWitness({ ...b.input, k: k.toString() }), ['Num2Bits: lc1 === in;', 'Batch: signal kBits[8] <== Num2Bits(8)(k);']);
  }
});

test('batch: rejects values that are not bits, and a slot with more than 32 bits', async () => {
  const b = batch();
  const NOT_A_BIT = 'AssertBits: in[i] * (in[i] - 1) === 0;';
  await rejectsAt(batchWitness({ ...b.input, chainBefore: b.input.chainBefore.with(7, 2) }), [NOT_A_BIT, 'Batch: AssertBits(256)(chainBefore);']);
  for (const field of ['oldLeaf', 'newLeaf']) {
    for (const e of [0, 1]) {
      const value = b.input[field].with(e, b.input[field][e].with(7, 2));
      await rejectsAt(batchWitness({ ...b.input, [field]: value }), [NOT_A_BIT, `Batch: AssertBits(256)(${field}[e]);`]);
    }
  }
  for (const i of [0, 7, 8, 263]) {
    await rejectsAt(batchWitness({ ...b.input, receiver: b.input.receiver.with(i, 2) }), [NOT_A_BIT, 'Batch: AssertBits(264)(receiver);']);
  }
  const slotIndex = b.input.slotIndex.with(0, 2 ** 32 + d.alice.slotIndex);
  await rejectsAt(batchWitness({ ...b.input, slotIndex }), ['Num2Bits: lc1 === in;', 'Batch: slotBits[e] <== Num2Bits(32)(slotIndex[e]);']);
});

test('a replayed approval is skipped, unless the slot went back to its old leaf', async () => {
  const { alice, aliceNew } = d;
  const there = d.change(alice, aliceNew);
  const back = d.change(aliceNew, alice);
  const replayed = batch({ entries: [there, there] });
  assert.deepEqual(replayed.applied, [true, false]);
  await acceptsBatch(replayed);
  // The case that docs/registry.md warns about: reusing a leaf revives old approvals.
  const returned = batch({ entries: [there, back] });
  const revived = batch({ leaves: returned.leaves, chain: returned.chainAfter, entries: [there] });
  assert.deepEqual(revived.applied, [true]);
  assert.deepEqual(revived.leaves.get(alice.slotIndex), aliceNew.leaf);
  await acceptsBatch(revived);
});

test('applyEntry does not change its argument', () => {
  const before = new Map(d.leaves);
  assert.equal(applyEntry(d.leaves, d.entries[0]).applied, true);
  assert.deepEqual(d.leaves, before);
});

// ------------------------------------------------- free wires and lying provers

// Which wires of a witness can be changed, one at a time, without breaking a constraint?
async function freeWires(name, r1cs, input) {
  await witnessFromInput(name, input);
  const w = await snarkjs.wtns.exportJson(files(name).wtns);
  const { F, prime } = { F: r1cs.curve.Fr, prime: r1cs.prime };
  const mod = (x) => ((x % prime) + prime) % prime;
  const caught = new Uint8Array(w.length);
  for (const constraint of r1cs.constraints) {
    const terms = constraint.map((lc) => Object.entries(lc).map(([wire, k]) => [Number(wire), F.toObject(k)]));
    const [a, b, c] = terms.map((t) => mod(t.reduce((s, [wire, k]) => s + k * w[wire], 0n)));
    assert.equal(mod(a * b - c), 0n);
    const coefficients = new Map();
    terms.forEach((t, i) => {
      for (const [wire, k] of t) {
        if (caught[wire]) continue;
        if (!coefficients.has(wire)) coefficients.set(wire, [0n, 0n, 0n]);
        coefficients.get(wire)[i] = k;
      }
    });
    for (const [wire, [ka, kb, kc]] of coefficients) {
      const delta = w[wire] === 1n ? -1n : 1n; // flips a bit, else adds one
      if (mod((a + ka * delta) * (b + kb * delta) - (c + kc * delta)) !== 0n) caught[wire] = 1;
    }
  }
  const free = new Set();
  for (let wire = 1; wire < w.length; wire++) if (!caught[wire]) free.add(wire); // wire 0 is the constant 1
  return free;
}
const loadR1cs = (name) => readR1cs(files(name).r1cs, { loadConstraints: true, loadMap: false });

test('approval: no single wire of a valid witness can be changed', async () => {
  assert.deepEqual(await freeWires(APPROVAL, await loadR1cs(APPROVAL), approval), new Set());
});

test('batch: no single wire can be changed, except the unused inverse of a comparison', async () => {
  const r1cs = await loadR1cs(BATCH);
  const [first, second] = d.entries;
  const outside = 2 ** 20;
  // circomlib's IsZero leaves its helper value `inv` free when its input is 0.
  // That is harmless, because the output is then 1 for every `inv`. Here each of
  // the three comparisons per entry has input 0, and nothing else may be free.
  const matching = await freeWires(BATCH, r1cs, batch().input);
  assert.equal(matching.size, 3 * 2);
  // Here no comparison has input 0, so those wires are constrained as well.
  const nowhere = [first, second].map((e) => ({ ...e, slotIndex: e.slotIndex + outside, oldLeaf: d.carol.leaf }));
  assert.deepEqual(await freeWires(BATCH, r1cs, batch({ entries: nowhere }).input), new Set());
});

// The tests above change one signal at a time. These find signals that a prover
// could choose together with others, for example after `<--` instead of `<==`.
const undetermined = (name) => undeterminedSignals(`circuits/main/${name}.circom`, `${repo}build/unsimplified/`);

test('approval: the secret inputs determine every other signal', async () => {
  assert.deepEqual(await undetermined(APPROVAL), []);
});

test('batch: the inputs determine every other signal, except the inverse of a comparison', async () => {
  const signals = await undetermined(BATCH);
  assert.equal(signals.length, 3 * 2); // the same six as above
  for (const signal of signals) assert.match(signal, /^main\.ApplyEntry_\w+\[[01]\]\.(IsZero_\w+|IsEqual_\w+\.isz)\.inv$/);
});

// Compiles the real batch circuit with one line replaced, so that its witness
// generator lies about one signal. The constraints must stay exactly the same.
function lyingProver(id, file, honestLine, lyingLine) {
  const dir = `${repo}build/lying_${id}/`;
  mkdirSync(dir, { recursive: true });
  cpSync(`${repo}circuits`, `${dir}circuits`, { recursive: true });
  cpSync(`${repo}node_modules/circomlib/circuits`, `${dir}circomlib`, { recursive: true });
  const source = readFileSync(dir + file, 'utf8');
  assert.equal(source.split(honestLine).length, 2, 'expected exactly one such line');
  writeFileSync(dir + file, source.replace(honestLine, lyingLine));
  run('circom', [`${dir}circuits/main/${BATCH}.circom`, '--r1cs', '--wasm', '--O2', '--prime', 'bls12381', '-l', `${dir}circomlib`, '-o', dir]);
  assert.ok(readFileSync(`${dir}${BATCH}.r1cs`).equals(readFileSync(files(BATCH).r1cs)), 'only the witness generator may differ');
  const lines = templateLines([`${dir}circuits/`, `${dir}circomlib/`]);
  const calculate = (input) => calculateWitness(input, `${dir}${BATCH}_js/${BATCH}.wasm`, `${dir}w.wtns`);
  return { calculate, rejects: (input, ...where) => rejectsAt(calculate(input), where, lines) };
}

const honestApply = 'signal apply <== matches * active;';
const checkedApply = 'apply === matches * active;';
const oneSkipped = batch({ entries: [{ ...d.entries[0], oldLeaf: d.carol.leaf }] });

test('a lying prover cannot skip a matching entry', async () => {
  const prover = lyingProver('skip', 'circuits/batch.circom', honestApply, `signal apply <-- 0; ${checkedApply}`);
  await prover.calculate(oneSkipped.input); // control: here the lie is true
  const b = batch();
  await prover.rejects({ ...b.input, pubHash: claim(b, { newRoot: b.oldRoot }) }, `ApplyEntry: signal apply <-- 0; ${checkedApply}`);
});

test('a lying prover cannot apply an entry that does not match', async () => {
  const prover = lyingProver('apply', 'circuits/batch.circom', honestApply, `signal apply <-- 1; ${checkedApply}`);
  await prover.calculate(batch().input); // control
  const newRoot = policyTree(new Map(d.leaves).set(d.alice.slotIndex, d.aliceNew.leaf)).root;
  await prover.rejects({ ...oneSkipped.input, pubHash: claim(oneSkipped, { newRoot }) }, `ApplyEntry: signal apply <-- 1; ${checkedApply}`);
});

test('a lying prover cannot claim that two different leaves are equal', async () => {
  const prover = lyingProver('equal', 'circomlib/comparators.circom', 'inv <-- in!=0 ? 1/in : 0;', 'inv <-- 0;');
  await prover.calculate(batch().input); // control
  await prover.rejects(oneSkipped.input, 'IsZero: in*out === 0;', 'IsEqual: in[1] - in[0] ==> isz.in;');
});

test('a lying prover cannot use other siblings for the new root', async () => {
  const honest = 'nextSwap[d] <== slotBits[d] * (siblings[d] - next[d]);';
  const check = 'nextSwap[d] === slotBits[d] * (siblings[d] - next[d]);';
  const lie = `nextSwap[d] <-- slotBits[d] * (siblings[d] + 1 - next[d]); ${check}`;
  const prover = lyingProver('siblings', 'circuits/batch.circom', honest, lie);
  // Control: in slot 0 the node is always the left child, and the lie is never told.
  await prover.calculate(batch({ entries: [registration(0, d.alice.leaf)] }).input);
  await prover.rejects(batch().input, `ApplyEntry: ${lie}`);
});

test('a lying prover cannot add an entry after k to the chain value', async () => {
  const honest = 'chain[e + 1][i] <== chain[e][i] + active[e] * (link[e].out[i] - chain[e][i]);';
  const check = honest.replace('<==', '===');
  const lie = `chain[e + 1][i] <-- link[e].out[i]; ${check}`;
  const prover = lyingProver('chain', 'circuits/batch.circom', honest, lie);
  await prover.calculate(batch().input); // control
  const b = batch({ entries: [d.entries[0]], padding: d.entries[1] });
  await prover.rejects({ ...b.input, pubHash: claim(b, { chainAfter: batch().chainAfter }) }, `Batch: ${lie}`);
});

// ------------------------------------------------------- real proofs and TVM

test('real proofs verify off-chain and on TVM, next to the spend verifier', async (t) => {
  const SPEND = 'poseidon_d20';
  const spend = dummySpend('poseidon', 20);
  const b = batch();
  const pubHashes = { [SPEND]: spend.pubHash, [APPROVAL]: approvalPubHash(d.alice.leaf, change), [BATCH]: b.pubHash };
  const inputs = { [SPEND]: circuitInput('poseidon', spend), [APPROVAL]: approval, [BATCH]: b.input };
  const proofs = {};
  for (const name of Object.keys(inputs)) {
    await ensureSetup(name);
    await witnessFromInput(name, inputs[name]);
    prove(name);
    assert.equal(await verify(name), true);
    proofs[name] = proofToCell(await compressProof(readJson(files(name).proof), readJson(files(name).publicSignals)));
  }
  exportVerifier(SPEND);
  [APPROVAL, BATCH].forEach(exportRegistryVerifier);

  const chain = await Blockchain.create();
  const init = { code: await compileTolk('tests/contracts/registry-verifiers.tolk'), data: new Cell() };
  const address = contractAddress(0, init);
  await (await chain.treasury('sender')).send({ to: address, value: toNano('1'), init });
  const get = async (method, ...args) => {
    const stack = args.map((a) =>
      a instanceof Cell ? { type: 'cell', cell: a }
      : Buffer.isBuffer(a) ? { type: 'int', value: toBigInt(a) }
      : typeof a === 'object' ? { type: 'slice', cell: beginCell().storeAddress(a).endCell() }
      : { type: 'int', value: BigInt(a) });
    return chain.runGetMethod(address, method, stack);
  };

  await t.test('TVM computes the same hashes as the reference implementation', async () => {
    const int = async (...call) => (await get(...call)).stackReader.readBigNumber();
    const a = d.approval;
    assert.equal(await int('changeHash', a.globalId, a.registry, a.slotIndex, a.oldLeaf, a.newLeaf, a.expiry, 0), toBigInt(change));
    assert.equal(await int('approvalPubHash', a.oldLeaf, change), pubHashes[APPROVAL]);
    const [e] = d.entries;
    assert.equal(await int('chainNext', d.chain, e.slotIndex, e.oldLeaf, e.newLeaf), toBigInt(chainNext(d.chain, e)));
    assert.equal(await int('batchPubHash', b.oldRoot, b.newRoot, b.chainBefore, b.chainAfter, b.k, b.receiver), b.pubHash);
    const receiver = new Address(-1, d.receiver.hash); // a negative workchain has the same form everywhere
    assert.equal(await int('batchPubHash', b.oldRoot, b.newRoot, b.chainBefore, b.chainAfter, b.k, receiver), batchPubHash({ ...b, receiver }));
  });

  await t.test('each verifier accepts its own proof and no other', async () => {
    const methods = { [SPEND]: 'verifySpend', [APPROVAL]: 'verifyApproval', [BATCH]: 'verifyBatch' };
    for (const [name, method] of Object.entries(methods)) {
      for (const other of Object.keys(methods)) {
        const { stackReader, gasUsed } = await get(method, proofs[other], pubHashes[other]);
        assert.equal(stackReader.readBoolean(), other === name, `${method} with a proof for ${other}`);
        if (other === name) t.diagnostic(`${method}: ${gasUsed} gas as a getter`);
      }
      assert.equal((await get(method, proofs[name], pubHashes[name] ^ 1n)).stackReader.readBoolean(), false);
    }
  });
});

test('a real batch proof for one receiver does not verify for another', async () => {
  await ensureSetup(BATCH);
  const b = batch();
  await batchWitness(b.input);
  prove(BATCH);
  const { vkey, proof, publicSignals } = files(BATCH);
  assert.deepEqual(readJson(publicSignals), [b.pubHash.toString()]);
  const verifies = (receiver) => snarkjs.groth16.verify(readJson(vkey), [claim(b, { receiver })], readJson(proof));
  assert.equal(await verifies(d.receiver), true);
  assert.equal(await verifies(new Address(0, d.alice.leaf)), false);
  assert.equal(await verifies(new Address(-1, d.receiver.hash)), false);
});

test('keys that belong to other constraints than those of the circuit are not used', async () => {
  await ensureSetup(APPROVAL);
  const { setupInfo, sources } = files(APPROVAL);
  const info = readFileSync(setupInfo, 'utf8');
  try {
    writeFileSync(setupInfo, JSON.stringify({ ...JSON.parse(info), r1csSha256: 'of an earlier version' }));
    assert.equal(hasSetup(APPROVAL), false);
    assert.throws(() => prove(APPROVAL), /npm run setup -- approval/);
    assert.throws(() => exportRegistryVerifier(APPROVAL), /npm run setup -- approval/);
  } finally {
    writeFileSync(setupInfo, info);
  }
  assert.equal(hasSetup(APPROVAL), true);
  // A changed source file is noticed, although the compiled files still exist.
  const digest = readFileSync(sources, 'utf8');
  writeFileSync(sources, 'of an earlier version');
  ensureCompiled(APPROVAL);
  assert.equal(readFileSync(sources, 'utf8'), digest);
});

test('the test vectors in docs/registry.md are up to date', () => {
  const line = (label, value) => `${label.padEnd(24)}${value.toString('hex')}`;
  const number = (x) => x.toString(16).padStart(64, '0');
  const b = batch();
  const skipping = batch({ entries: [d.entries[0], { ...d.entries[1], oldLeaf: d.carol.leaf }] });
  const vectors = [
    line('empty root', EMPTY_ROOT),
    line('leaf A', d.alice.leaf),
    line('leaf B', d.bob.leaf),
    line('leaf C', d.carol.leaf),
    line("leaf A'", d.aliceNew.leaf),
    line("leaf B'", d.bobNew.leaf),
    '',
    'Approval',
    line('changeHash', change),
    line('approval pubHash', number(approvalPubHash(d.alice.leaf, change))),
    '',
    'Chain from an empty queue',
    line('chain after entry 1', chainNext(EMPTY_CHAIN, registration(0, d.alice.leaf))),
    '',
    'Batch 1, both entries applied',
    line('oldRoot', b.oldRoot),
    line('newRoot', b.newRoot),
    line('chainBefore', b.chainBefore),
    line('chain after entry 1', chainNext(b.chainBefore, d.entries[0])),
    line('chainAfter', b.chainAfter),
    line('batch pubHash', number(b.pubHash)),
    '',
    'Batch 2, second entry skipped',
    line('newRoot', skipping.newRoot),
    line('chainAfter', skipping.chainAfter),
    line('batch pubHash', number(skipping.pubHash)),
  ].join('\n');
  const doc = readFileSync(`${repo}docs/registry.md`, 'utf8');
  assert.ok(doc.includes(`\`\`\`\n${vectors}\n\`\`\``), `docs/registry.md must contain:\n${vectors}`);
});
