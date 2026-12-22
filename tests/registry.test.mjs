// Runs contracts/registry.tolk with real proofs in a local TON sandbox. Every
// message goes through RegistrySandbox.send, which also compares all stored data
// with a model and checks the balance to the nanoGRAM.
// All secrets are dummies. UNAUDITED EXPERIMENT, no real funds.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { after, before, test } from 'node:test';
import { Address, beginCell, Cell, Dictionary, fromNano, storeStateInit, toNano } from '@ton/core';
import { createShardAccount, internal } from '@ton/sandbox';
import { compileTolk } from '../scripts/lib/harness.mjs';
import { EMPTY_LEAF, toBigInt, toBytes32 } from '../scripts/lib/paa.mjs';
import { buildBatch, EMPTY_CHAIN, EMPTY_ROOT, registration } from '../scripts/lib/registry.mjs';
import {
  applyBatch, approveChange, checkParams, EXAMPLE_PARAMS, OP_REGISTRY, proofCell, publishCheckpoint, REGISTRY_CIRCUIT_NAMES,
  registerLeaf, registryKeyHashes, RegistryModel,
} from '../scripts/lib/registry-contract.mjs';
import { compileRegistry, dummyPolicy, NO_PROOF, NOW, prover, RegistrySandbox, withHighRent } from '../scripts/lib/registry-sandbox.mjs';
import { attestRequest } from '../scripts/lib/wallet.mjs';

const EXIT = {
  rootNotAccepted: 700, notEnoughValue: 701, emptyLeaf: 702, treeFull: 703, queueFull: 704, unknownSlot: 705,
  approvalExpired: 706, expiryTooFar: 707, approvalAlreadyUsed: 708, tooManyApprovals: 709, invalidApprovalProof: 710,
  staleBatch: 711, invalidBatchSize: 712, batchBeyondQueue: 713, invalidBatchProof: 714, unsupportedProofSystem: 715,
  nothingToPublish: 716, registrationsFull: 717, unknownMessage: 0xffff, cellUnderflow: 9, invalidPoint: 258, outOfGas: -14,
};
const LIMIT = 1750; // waiting entries, and also remembered approvals
const REGISTRATION_LIMIT = 875; // a registration is refused if so many entries wait
const SLOTS = 2 ** 20;
const YEAR = 365 * 24 * 3600;
const { checkpointInterval: INTERVAL, gracePeriod: GRACE, maxApprovalLifetime: LIFETIME } = EXAMPLE_PARAMS;
const [A, B, C, D, E] = [1, 2, 3, 4, 5].map(dummyPolicy);
const fakeHash = (i) => createHash('sha256').update(`fake ${i}`).digest();
const wallet = new Address(0, Buffer.alloc(32, 0x77)); // no contract lives here
const attest = (root, changes = {}) => attestRequest({ wallet, root, payload: Cell.EMPTY, ...changes });

let code;
before(async () => {
  code = await compileRegistry();
});
after(() => globalThis.curve_bls12381?.terminate());

const createWorld = (options) => RegistrySandbox.create({ code, ...options });
const report = (what, { gas }) => console.log(`gas, ${what}: ${gas}`);

function accepted(result) {
  assert.deepEqual([result.exitCode, result.actionCode, result.success], [0, 0, true]);
  return result;
}
// The message is refused, and its value returns to the sender without the gas.
// RegistrySandbox.send has checked that the registry lost and kept nothing.
function refused(result, exitCode) {
  assert.equal(result.exitCode, exitCode);
  assert.equal(result.sent.length, 1);
  assert.equal(result.sent[0].info.bounced, true);
  return result;
}
const readAnswer = (result) => result.answer.body.beginParse();

async function readState(world) {
  const s = await world.get('registryState');
  return {
    formatVersion: s.readNumber(), nextSlot: s.readNumber(), root: s.readBigNumber(), appliedCount: s.readNumber(),
    appendedCount: s.readNumber(), appliedChain: s.readBigNumber(), lastChain: s.readBigNumber(), usedApprovalCount: s.readNumber(),
  };
}
const rootOf = async (world) => (await readState(world)).root;
const isAccepted = async (world, root) => (await world.get('isRootAccepted', root)).readBoolean();

// Slots 0 and 1 hold A and B, and nothing waits.
async function withTwoPolicies(options) {
  const world = await createWorld(options);
  accepted(await world.register(A.leaf));
  accepted(await world.register(B.leaf));
  accepted(await world.send(await world.batch(2)));
  return world;
}

// ------------------------------------------------------------------ setup

test('a new registry reports its initial state and parameters', async () => {
  const world = await createWorld();
  assert.ok((await world.data()).equals(world.init.data));
  assert.deepEqual(await readState(world), {
    formatVersion: 0, nextSlot: 0, root: toBigInt(EMPTY_ROOT), appliedCount: 0, appendedCount: 0,
    appliedChain: toBigInt(EMPTY_CHAIN), lastChain: toBigInt(EMPTY_CHAIN), usedApprovalCount: 0,
  });
  const c = await world.get('checkpoints');
  assert.deepEqual([c.readBigNumber(), c.readNumber(), c.readCellOpt()], [toBigInt(EMPTY_ROOT), 0, null]);

  const p = await world.get('parameters');
  const read = {
    proofSystemId: p.readNumber(), checkpointInterval: p.readNumber(), gracePeriod: p.readNumber(), maxApprovalLifetime: p.readNumber(),
    registrationFee: p.readBigNumber(), updateFee: p.readBigNumber(), rewardPerEntry: p.readBigNumber(),
    forwardFee: p.readBigNumber(), rentReserve: p.readBigNumber(), approvalKeyHash: p.readBigNumber(), batchKeyHash: p.readBigNumber(),
    maxBatch: p.readNumber(),
  };
  const { approvalKeyHash, batchKeyHash } = registryKeyHashes();
  assert.deepEqual(read, {
    proofSystemId: 0, ...EXAMPLE_PARAMS, approvalKeyHash: toBigInt(approvalKeyHash), batchKeyHash: toBigInt(batchKeyHash), maxBatch: 2,
  });
  const embedded = await world.get('embeddedVerifierKeyHashes');
  assert.deepEqual([embedded.readBigNumber(), embedded.readBigNumber()], [read.approvalKeyHash, read.batchKeyHash]);
});

test('the deployment helper refuses parameters that would break the registry', () => {
  for (const bad of [
    { checkpointInterval: 0 }, { gracePeriod: 12 * INTERVAL + 1 }, { maxApprovalLifetime: 0 },
    { rewardPerEntry: EXAMPLE_PARAMS.updateFee + 1n }, { registrationFee: EXAMPLE_PARAMS.rewardPerEntry - 1n },
  ]) {
    assert.throws(() => checkParams({ ...EXAMPLE_PARAMS, ...bad }));
  }
});

// ----------------------------------------------------------- registration

test('registration assigns slots in order and answers with the slot and the unused value', async () => {
  const world = await createWorld();
  // The third sender registers a leaf that is already there. It gets its own slot.
  for (const [i, { leaf }] of [A, B, A].entries()) {
    const result = accepted(await world.register(leaf));
    const answer = readAnswer(result);
    assert.deepEqual([answer.loadUint(32), answer.loadUint(64), answer.loadUint(32)], [OP_REGISTRY.entryQueued, i + 1, i]);
    if (i === 0) report('registration', result);
  }
  const { nextSlot, appendedCount, appliedCount, root } = await readState(world);
  assert.deepEqual([nextSlot, appendedCount, appliedCount], [3, 3, 0]);
  assert.equal(root, toBigInt(EMPTY_ROOT), 'only a batch moves the root');
  const waiting = async (n) => (await world.get('waitingChainValue', n)).readBigNumberOpt();
  assert.deepEqual(await Promise.all([0, 1, 2, 3, 4].map(waiting)), [null, ...world.model.chain.slice(1).map(toBigInt), null]);
});

test('an empty leaf cannot be registered', async () => {
  const world = await createWorld();
  refused(await world.register(EMPTY_LEAF), EXIT.emptyLeaf);
});

test('the last slot can be registered, and then the tree is full', async () => {
  const world = await createWorld({ prepare: (model) => { model.nextSlot = SLOTS - 1; } });
  accepted(await world.register(A.leaf));
  refused(await world.register(B.leaf), EXIT.treeFull);
  accepted(await world.send(await world.batch(1)));
  assert.equal(world.model.leaves.get(SLOTS - 1), world.model.entries[0].newLeaf);
  // Policy changes still work.
  accepted(await world.send(await world.approval(SLOTS - 1, A, C)));
});

// --------------------------------------------------------- policy changes

test('an approved change is queued, and a batch applies it', async () => {
  const world = await createWorld();
  accepted(await world.register(A.leaf));
  accepted(await world.register(B.leaf));
  const both = accepted(await world.send(await world.batch(2)));
  report('batch with two entries', both);
  const answer = readAnswer(both);
  assert.deepEqual([answer.loadUint(32), answer.loadUint(64), answer.loadCoins()], [OP_REGISTRY.batchApplied, 2, toNano('0.04')]);

  const rootBefore = await rootOf(world);
  const approval = accepted(await world.send(await world.approval(0, A, C)));
  report('approval', approval);
  const queued = readAnswer(approval);
  assert.deepEqual([queued.loadUint(32), queued.loadUint(64), queued.loadUint(32)], [OP_REGISTRY.entryQueued, 3, 0]);
  assert.equal(await rootOf(world), rootBefore);

  report('batch with one entry', accepted(await world.send(await world.batch(1))));
  assert.notEqual(await rootOf(world), rootBefore);
  assert.deepEqual([...world.model.leaves], [[0, C.leaf], [1, B.leaf]]);
});

test('an approval is bound to the registry, the network and every field of the change', async () => {
  const world = await withTwoPolicies();
  const expiry = NOW + 1800;
  const attempts = {
    'another new leaf': { claim: { newLeaf: D.leaf } },
    'another slot': { claim: { slotIndex: 1 } },
    'another expiry time': { claim: { expiry: expiry + 1 } },
    'another old leaf': { claim: { oldLeaf: B.leaf } },
  };
  for (const [what, options] of Object.entries(attempts)) {
    refused(await world.send(await world.approval(0, A, C, options)), EXIT.invalidApprovalProof, what);
  }
  // The owner of slot 1 cannot approve a change of A, whatever slot it names.
  const thief = await world.approval(0, B, C, { terms: { oldLeaf: A.leaf } });
  refused(await world.send(thief), EXIT.invalidApprovalProof);

  const genuine = await world.approval(0, A, C);
  const testnet = await withTwoPolicies({ globalId: -3 });
  assert.ok(testnet.address.equals(world.address), 'the same address on both networks');
  refused(await testnet.send(genuine), EXIT.invalidApprovalProof);
  const other = await withTwoPolicies({ params: { gracePeriod: 601 } });
  assert.ok(!other.address.equals(world.address));
  refused(await other.send(genuine), EXIT.invalidApprovalProof);
  accepted(await world.send(genuine));
});

test('approvals with a wrong time, slot, leaf or proof are refused', async () => {
  const world = await withTwoPolicies();
  const change = { slotIndex: 0, oldLeaf: A.leaf, newLeaf: C.leaf, expiry: NOW + 1 };
  const send = (changes, proof = NO_PROOF) => world.send(approveChange({ ...change, ...changes }, proof));
  refused(await send({ expiry: NOW }), EXIT.approvalExpired);
  refused(await send({ expiry: NOW + LIFETIME + 1 }), EXIT.expiryTooFar);
  refused(await send({ slotIndex: 2 }), EXIT.unknownSlot);
  refused(await send({ slotIndex: SLOTS }), EXIT.unknownSlot);
  refused(await send({ newLeaf: EMPTY_LEAF }), EXIT.emptyLeaf);
  refused(await send({}), EXIT.invalidPoint);
  refused(await send({}, Cell.EMPTY), EXIT.cellUnderflow);
  // Both ends of the allowed time work.
  accepted(await world.send(await world.approval(0, A, C, { terms: { expiry: NOW + 1 } })));
  accepted(await world.send(await world.approval(1, B, D, { terms: { expiry: NOW + LIFETIME } })));
});

test('a change whose old leaf is stale is queued, paid for and skipped', async () => {
  const world = await withTwoPolicies();
  accepted(await world.send(await world.approval(0, A, C)));
  accepted(await world.send(await world.approval(0, A, D))); // the first change in the queue wins
  assert.deepEqual(world.model.nextBatch(2, world.user.address).applied, [true, false]);
  accepted(await world.send(await world.batch(2)));
  assert.equal(world.model.leaves.get(0), world.model.entries[2].newLeaf);

  // Nothing but skipped entries: the queue moves on, the root does not.
  accepted(await world.send(await world.approval(0, A, E)));
  const rootBefore = await rootOf(world);
  accepted(await world.send(await world.batch(1)));
  const state = await readState(world);
  assert.deepEqual([state.root, state.appliedCount], [rootBefore, 5]);
});

test('a used approval cannot be used again, even after the slot has returned to its old leaf', async () => {
  const world = await withTwoPolicies();
  const approval = await world.approval(0, A, C);
  accepted(await world.send(approval));
  refused(await world.send(approval), EXIT.approvalAlreadyUsed); // still in the queue
  await world.drain();
  refused(await world.send(approval), EXIT.approvalAlreadyUsed); // applied

  accepted(await world.send(await world.approval(0, C, A)));
  await world.drain();
  assert.ok(world.model.leaves.get(0).equals(A.leaf), 'slot 0 holds the old leaf again');
  // The circuit would apply the old change now, so only the contract stops it.
  const replay = { slotIndex: 0, oldLeaf: A.leaf, newLeaf: C.leaf };
  assert.deepEqual(buildBatch({ leaves: world.model.leaves, chain: EMPTY_CHAIN, entries: [replay], receiver: world.user.address }).applied, [true]);
  refused(await world.send(approval), EXIT.approvalAlreadyUsed);
  world.chain.now = NOW + 1799;
  refused(await world.send(approval), EXIT.approvalAlreadyUsed);
  world.chain.now = NOW + 1800;
  refused(await world.send(approval), EXIT.approvalExpired);

  // The next approval lets the registry forget the two expired ones.
  assert.equal((await readState(world)).usedApprovalCount, 2);
  accepted(await world.send(await world.approval(0, A, D)));
  assert.equal((await readState(world)).usedApprovalCount, 1);
  refused(await world.send(approval), EXIT.approvalExpired);
});

test('another proof for a used approval is refused too', async () => {
  const world = await withTwoPolicies();
  accepted(await world.send(await world.approval(0, A, C)));
  // The proof is not looked at, so its bytes make no difference.
  const again = approveChange({ slotIndex: 0, oldLeaf: A.leaf, newLeaf: C.leaf, expiry: NOW + 1800 }, NO_PROOF);
  refused(await world.send(again), EXIT.approvalAlreadyUsed);
});

// ---------------------------------------------------------------- batches

test('when two provers race, the second one is refused and gets its value back', async () => {
  const world = await createWorld();
  for (const { leaf } of [A, B, C]) accepted(await world.register(leaf));
  const first = await world.batch(2);
  const second = await world.batch(1); // made for the same state
  accepted(await world.send(first));
  report('late batch, refused', refused(await world.send(second), EXIT.staleBatch));
  refused(await world.send(first), EXIT.staleBatch);
  // Claiming the current position does not make the old proof valid.
  const { newRoot, k, input } = buildBatch({ leaves: new Map(), chain: EMPTY_CHAIN, entries: [registration(0, A.leaf)], receiver: world.user.address });
  const renumbered = applyBatch({ appliedCount: 2, k, newRoot, receiver: world.user.address }, await proofCell(REGISTRY_CIRCUIT_NAMES.batch, input, prover));
  refused(await world.send(renumbered), EXIT.invalidBatchProof);
  accepted(await world.send(await world.batch(1)));
});

test('batches can be proven ahead', async () => {
  const world = await createWorld();
  for (const { leaf } of [A, B, C, D]) accepted(await world.register(leaf));
  const receiver = world.user.address;
  const one = await world.batch(2);
  // The second proof starts from the state that the first batch will leave.
  const { leaves, chainAfter } = world.model.nextBatch(2, receiver);
  const next = buildBatch({ leaves, chain: chainAfter, entries: world.model.entries.slice(2), receiver });
  const two = applyBatch({ appliedCount: 2, ...next }, await proofCell(REGISTRY_CIRCUIT_NAMES.batch, next.input, prover));
  accepted(await world.send(one));
  accepted(await world.send(two));
});

test('a copied batch proof pays the receiver in the proof, whoever sends it', async () => {
  const world = await createWorld();
  for (const { leaf } of [A, B]) accepted(await world.register(leaf));
  const honest = await world.chain.treasury('honest prover');
  const copier = await world.chain.treasury('copier');
  const original = await world.batch(2, { receiver: honest.address });

  // The copier cannot put another receiver next to the proof.
  const otherWorkchain = new Address(-1, honest.address.hash);
  for (const receiver of [copier.address, otherWorkchain, new Address(0, Buffer.alloc(32))]) {
    const changed = await world.batch(2, { receiver: honest.address, claim: { receiver } });
    refused(await world.send(changed, { from: copier.address }), EXIT.invalidBatchProof);
  }

  // The exact copy works, but it works for the honest prover. RegistrySandbox.send
  // has checked that the copier gets back no more than the unused value.
  const before = await honest.getBalance();
  const result = accepted(await world.send(original, { from: copier.address }));
  assert.ok(result.answer.info.dest.equals(copier.address));
  assert.ok(result.answer.info.value.coins < toNano('1'), 'the copier only paid for the gas');
  assert.ok(result.payout.info.dest.equals(honest.address));
  const payout = result.payout.body.beginParse();
  assert.deepEqual([payout.loadUint(32), payout.loadUint(64), payout.remainingBits], [OP_REGISTRY.batchReward, 2, 0]);
  const received = await honest.getBalance() - before;
  assert.ok(received > toNano('0.039') && received < toNano('0.04'), `the reward, less message fees: ${fromNano(received)}`);
  refused(await world.send(original, { from: honest.address }), EXIT.staleBatch); // too late, but already paid
});

test('a reward can go to the masterchain, and a reward that cannot be delivered stays in the registry', async () => {
  const masterchain = new Address(-1, Buffer.alloc(32, 0x66));
  const world = await createWorld();
  accepted(await world.register(A.leaf));
  const { payout } = accepted(await world.send(await world.batch(1, { receiver: masterchain })));
  assert.ok(payout.info.dest.equals(masterchain));

  // No such workchain exists. Neither the reward nor the unused value goes astray.
  const other = await createWorld();
  accepted(await other.register(A.leaf));
  const body = await other.batch(1, { receiver: new Address(5, masterchain.hash) });
  const before = await other.balance();
  const { transactions } = await other.chain.sendMessage(internal({ from: other.user.address, to: other.address, value: toNano('1'), bounce: true, body }));
  const [tx] = await other.observe(transactions);
  const { computePhase, actionPhase } = tx.description;
  assert.deepEqual([computePhase.exitCode, actionPhase.success, actionPhase.skippedActions, tx.outMessagesCount], [0, true, 1, 1]);
  const [answer] = tx.outMessages.values();
  assert.ok(answer.info.dest.equals(other.user.address));
  assert.ok(answer.info.value.coins < toNano('1'));
  assert.equal(await other.balance(), before);
  assert.equal((await readState(other)).appliedCount, 1);
});

test('if the answer of a batch cannot be delivered, the batch still counts and the reward is paid', async () => {
  const world = await createWorld();
  accepted(await world.register(A.leaf));
  const body = await world.batch(1);
  const [before, value] = [await world.balance(), toNano('1')];
  // No such workchain exists, so the unused value cannot go back to this sender.
  const from = new Address(5, Buffer.alloc(32, 0x55));
  const { transactions } = await world.chain.sendMessage(internal({ from, to: world.address, value, bounce: true, body }));
  const [tx] = await world.observe(transactions);
  const { computePhase, actionPhase } = tx.description;
  assert.deepEqual([computePhase.exitCode, actionPhase.success, actionPhase.skippedActions, tx.outMessagesCount], [0, true, 1, 1]);
  assert.equal((await readState(world)).appliedCount, 1);
  const [payout] = tx.outMessages.values();
  assert.ok(payout.info.dest.equals(world.user.address));
  assert.equal(payout.body.beginParse().loadUint(32), OP_REGISTRY.batchReward);
  const { rewardPerEntry } = EXAMPLE_PARAMS;
  assert.equal(payout.info.value.coins + actionPhase.totalFwdFees, rewardPerEntry);
  assert.equal(await world.balance(), before + value - computePhase.gasFees - rewardPerEntry);
});

test('new entries do not invalidate an approval or a batch proof that is on its way', async () => {
  const world = await withTwoPolicies();
  const approval = await world.approval(1, B, D);
  accepted(await world.send(await world.approval(0, A, C)));
  const batch = await world.batch(1);
  accepted(await world.register(E.leaf));
  accepted(await world.send(await world.approval(0, C, E)));
  accepted(await world.send(batch)); // made before the last two entries
  accepted(await world.send(approval)); // made before all of them, and the root has moved
  await world.drain();
  assert.deepEqual([...world.model.leaves].sort(), [[0, E.leaf], [1, D.leaf], [2, E.leaf]]);
});

test('a batch must cover the real queue, in order', async () => {
  const world = await createWorld();
  const receiver = world.user.address;
  const empty = { appliedCount: 0, k: 1, newRoot: EMPTY_ROOT, receiver };
  refused(await world.send(applyBatch(empty, NO_PROOF)), EXIT.batchBeyondQueue); // empty queue
  accepted(await world.register(A.leaf));
  refused(await world.send(applyBatch({ ...empty, k: 0 }, NO_PROOF)), EXIT.invalidBatchSize);
  refused(await world.send(applyBatch({ ...empty, k: 3 }, NO_PROOF)), EXIT.invalidBatchSize);
  refused(await world.send(applyBatch({ ...empty, k: 2 }, NO_PROOF)), EXIT.batchBeyondQueue);
  refused(await world.send(applyBatch({ ...empty, appliedCount: 1 }, NO_PROOF)), EXIT.staleBatch);
  refused(await world.send(applyBatch(empty, NO_PROOF)), EXIT.invalidPoint);
  accepted(await world.register(B.leaf));

  // Valid proofs of a history that did not happen.
  const forge = async (entries, claim = {}) => {
    const b = buildBatch({ leaves: new Map(), chain: EMPTY_CHAIN, entries, receiver });
    return applyBatch({ appliedCount: 0, ...b, ...claim }, await proofCell(REGISTRY_CIRCUIT_NAMES.batch, b.input, prover));
  };
  const [a, b] = [registration(0, A.leaf), registration(1, B.leaf)];
  refused(await world.send(await forge([registration(0, D.leaf)])), EXIT.invalidBatchProof); // invented
  refused(await world.send(await forge([b])), EXIT.invalidBatchProof); // the first one is left out
  refused(await world.send(await forge([b, a])), EXIT.invalidBatchProof); // another order
  refused(await world.send(await forge([a], { k: 2 })), EXIT.invalidBatchProof); // counts more than it applies
  refused(await world.send(await forge([a, b], { k: 1 })), EXIT.invalidBatchProof); // counts fewer
  refused(await world.send(await forge([a, b], { newRoot: EMPTY_ROOT })), EXIT.invalidBatchProof);
  accepted(await world.send(await forge([a, b])));
});

test('a registry with an unknown proof system accepts no proof', async () => {
  const world = await createWorld({ params: { proofSystemId: 1 } });
  accepted(await world.register(A.leaf));
  refused(await world.send(await world.approval(0, A, C)), EXIT.unsupportedProofSystem);
  refused(await world.send(await world.batch(1)), EXIT.unsupportedProofSystem);
});

// ------------------------------------------------------------ checkpoints

test('checkpoints: one per interval, a replaced one lasts for the grace period, the current one forever', async () => {
  const world = await createWorld();
  for (const { leaf } of [A, B]) accepted(await world.register(leaf));
  accepted(await world.send(await world.batch(1)));
  const first = world.model.root;
  assert.ok(world.model.checkpointRoot.equals(first), 'the first batch is published at once');
  assert.ok(await isAccepted(world, EMPTY_ROOT), 'the empty tree was a checkpoint');

  world.chain.now = NOW + 1;
  accepted(await world.send(await world.batch(1)));
  const second = world.model.root;
  assert.equal(await rootOf(world), toBigInt(second));
  refused(await world.send(attest(second)), EXIT.rootNotAccepted); // not published yet
  world.chain.now = NOW + INTERVAL - 1;
  refused(await world.send(publishCheckpoint()), EXIT.nothingToPublish);
  refused(await world.send(attest(second)), EXIT.rootNotAccepted);

  world.chain.now = NOW + INTERVAL;
  assert.ok(await isAccepted(world, second), 'the next message would publish it');
  const publish = accepted(await world.send(publishCheckpoint()));
  report('publish a checkpoint', publish);
  assert.ok(readAnswer(publish).skip(32).loadBuffer(32).equals(second));
  refused(await world.send(publishCheckpoint()), EXIT.nothingToPublish);
  accepted(await world.send(attest(second)));
  accepted(await world.send(attest(first)));

  world.chain.now = NOW + INTERVAL + GRACE - 1;
  accepted(await world.send(attest(first)));
  refused(await world.send(attest(EMPTY_ROOT)), EXIT.rootNotAccepted); // replaced earlier
  world.chain.now = NOW + INTERVAL + GRACE;
  refused(await world.send(attest(first)), EXIT.rootNotAccepted);
  world.chain.now = NOW + YEAR;
  accepted(await world.send(attest(second)));
});

// Slot 0 changes from A to C at NOW, when the old root has just been published.
async function withPendingChange() {
  const world = await withTwoPolicies();
  const old = world.model.root;
  accepted(await world.send(await world.approval(0, A, C)));
  accepted(await world.send(await world.batch(1)));
  assert.ok(!world.model.root.equals(old) && world.model.checkpointRoot.equals(old), 'applied, but not due yet');
  return { world, old, due: NOW + INTERVAL };
}

test('in a quiet registry, the grace period of an old root runs from the time when the new one was due', async () => {
  for (const [silence, valid] of [[-1, true], [0, true], [GRACE - 1, true], [GRACE, false], [YEAR, false]]) {
    const { world, old, due } = await withPendingChange();
    world.chain.now = due + silence;
    assert.equal(await isAccepted(world, old), valid);
    // This is the first message since the change.
    const result = await world.send(attest(old));
    valid ? accepted(result) : refused(result, EXIT.rootNotAccepted);
    if (silence < 0) refused(await world.send(attest(world.model.root)), EXIT.rootNotAccepted);
    else accepted(await world.send(attest(world.model.root)));
  }
});

test('a request under an old root does not extend its grace period', async () => {
  const { world, old, due } = await withPendingChange();
  world.chain.now = due + GRACE - 1;
  accepted(await world.send(attest(old))); // publishes the new root, late
  assert.ok(world.model.checkpointRoot.equals(world.model.root));
  world.chain.now = due + GRACE;
  refused(await world.send(attest(old)), EXIT.rootNotAccepted);
});

test('the current checkpoint does not expire while no newer root was applied', async () => {
  const world = await withTwoPolicies();
  accepted(await world.send(await world.approval(0, A, C))); // waits, but no batch applies it
  world.chain.now = NOW + 5 * YEAR;
  const current = world.model.root;
  assert.ok(await isAccepted(world, current));
  accepted(await world.send(attest(current)));
  // A batch after such a silence is published at once. Only now does the time run.
  accepted(await world.send(await world.batch(1)));
  assert.ok(world.model.checkpointRoot.equals(world.model.root));
  world.chain.now += GRACE - 1;
  accepted(await world.send(attest(current)));
  world.chain.now += 1;
  refused(await world.send(attest(current)), EXIT.rootNotAccepted);
});

test('a root that was due stays valid for a grace period, also if a batch replaces it before anyone published it', async () => {
  const { world, old, due } = await withPendingChange();
  const middle = world.model.root;
  accepted(await world.register(D.leaf));
  const batch = await world.batch(1);
  world.chain.now = due + INTERVAL + 5;
  assert.ok(await isAccepted(world, middle));
  accepted(await world.send(batch)); // publishes both: the middle root, and then its own
  assert.ok(world.model.checkpointRoot.equals(world.model.root));
  const replacedAt = world.chain.now;
  world.chain.now = due + GRACE - 1;
  accepted(await world.send(attest(old)));
  world.chain.now = due + GRACE;
  refused(await world.send(attest(old)), EXIT.rootNotAccepted);
  world.chain.now = replacedAt + GRACE - 1;
  accepted(await world.send(attest(middle)));
  world.chain.now = replacedAt + GRACE;
  refused(await world.send(attest(middle)), EXIT.rootNotAccepted);
  accepted(await world.send(attest(world.model.root)));
});

test('it makes no difference to the accepted roots whether somebody publishes a root in time', async () => {
  // The time of the next message after the due time.
  for (const later of [INTERVAL / 2, GRACE - INTERVAL, GRACE - 1, GRACE, GRACE + 1]) {
    const outcomes = [];
    for (const publishInTime of [true, false]) {
      const { world, old, due } = await withPendingChange();
      if (publishInTime) {
        world.chain.now = due;
        accepted(await world.send(publishCheckpoint()));
      }
      world.chain.now = due + later;
      accepted(await world.register(D.leaf)); // publishes the root if nobody has
      const c = await world.get('checkpoints');
      const [current, since] = [c.readBigNumber(), c.readNumber()];
      assert.deepEqual([current, since], [toBigInt(world.model.root), due]);
      // The lists themselves can differ in expired roots, which are not accepted.
      const unexpired = [...world.model.replaced].filter(([, time]) => time > world.chain.now).sort();
      const roots = [EMPTY_ROOT, old, world.model.root];
      outcomes.push({ current, since, unexpired, accepted: await Promise.all(roots.map((root) => isAccepted(world, root))) });
    }
    assert.deepEqual(outcomes[0], outcomes[1], `${later} seconds after the due time`);
    // The empty tree was replaced one interval before the old root.
    assert.deepEqual(outcomes[0].accepted, [later < GRACE - INTERVAL, later < GRACE, true]);
  }
});

test('a batch that only skips entries does not restart the checkpoint interval', async () => {
  const world = await withTwoPolicies(); // publishes a checkpoint at NOW
  accepted(await world.send(await world.approval(0, D, E))); // slot 0 holds A, so this does not fit
  accepted(await world.send(await world.approval(0, A, C)));
  assert.deepEqual(world.model.nextBatch(2, world.user.address).applied, [false, true]);
  const readCheckpoint = async () => {
    const c = await world.get('checkpoints');
    return [c.readBigNumber(), c.readNumber(), c.readCellOpt()?.hash().toString('hex')];
  };
  const before = await readCheckpoint();
  assert.equal(before[1], NOW);

  world.chain.now = NOW + 1000;
  const root = await rootOf(world);
  accepted(await world.send(await world.batch(1)));
  assert.equal((await readState(world)).appliedCount, 3);
  assert.equal(await rootOf(world), root);
  assert.deepEqual(await readCheckpoint(), before);

  // The interval ended long ago, so the next real change is published at once.
  world.chain.now = NOW + 1001;
  accepted(await world.send(await world.batch(1)));
  assert.deepEqual((await readCheckpoint()).slice(0, 2), [toBigInt(world.model.root), NOW + 1001]);
  assert.notEqual(await rootOf(world), root);
});

test('a client can compute from the get-methods which root is due and how long a root is accepted', async () => {
  const { world, old, due } = await withPendingChange();
  // The rule in "Which root to use" of docs/registry.md.
  const usable = async (now) => {
    const { root } = await readState(world);
    const c = await world.get('checkpoints');
    const [current, since] = [c.readBigNumber(), c.readNumber()];
    const p = await world.get('parameters');
    const [interval, grace] = [p.skip(1).readNumber(), p.readNumber()];
    if (root === current) return { root, currentUntil: Infinity };
    return { root: now >= since + interval ? root : current, currentUntil: since + interval + grace };
  };
  for (const now of [NOW, due - 1, due, due + GRACE - 1, due + GRACE, due + YEAR]) {
    world.chain.now = now;
    const { root, currentUntil } = await usable(now);
    assert.equal(root, toBigInt(now < due ? old : world.model.root));
    assert.ok(await isAccepted(world, root));
    assert.equal(await isAccepted(world, old), now < currentUntil);
  }
  accepted(await world.send(publishCheckpoint()));
  assert.deepEqual(await usable(world.chain.now), { root: toBigInt(world.model.root), currentUntil: Infinity });
});

test('a request with a root that has just become due publishes it first', async () => {
  const world = await createWorld();
  for (const { leaf } of [A, B]) accepted(await world.register(leaf));
  accepted(await world.send(await world.batch(1)));
  accepted(await world.send(await world.batch(1)));
  world.chain.now = NOW + INTERVAL;
  report('forward that also publishes a checkpoint', accepted(await world.send(attest(world.model.root))));
  assert.ok(world.model.checkpointRoot.equals(world.model.root));
  report('forward', accepted(await world.send(attest(world.model.root))));
});

test('a root that comes back and is replaced again is valid for a new grace period', async () => {
  const world = await withTwoPolicies();
  const original = world.model.root;
  accepted(await world.send(await world.approval(0, A, C)));
  world.chain.now = NOW + INTERVAL;
  await world.drain(); // replaces the original
  accepted(await world.send(await world.approval(0, C, A)));
  world.chain.now = NOW + 2 * INTERVAL;
  await world.drain(); // the original is current again
  assert.ok(world.model.checkpointRoot.equals(original));
  accepted(await world.send(await world.approval(0, A, D)));
  world.chain.now = NOW + 2 * GRACE;
  accepted(await world.send(attest(original))); // long after its first expiry time
  await world.drain(); // replaces it for the second time
  world.chain.now = NOW + 3 * GRACE - 1;
  accepted(await world.send(attest(original)));
  world.chain.now = NOW + 3 * GRACE;
  refused(await world.send(attest(original)), EXIT.rootNotAccepted);
});

test('a flood of updates cannot push out a valid checkpoint', async () => {
  const gracePeriod = 4 * INTERVAL;
  const world = await createWorld({ params: { gracePeriod } });
  // Every checkpoint that the contract reports, with the time when it was replaced.
  const seen = [{ root: toBigInt(EMPTY_ROOT) }];
  const watch = async () => {
    const root = (await world.get('checkpoints')).readBigNumber();
    if (root === seen.at(-1).root) return;
    seen.at(-1).replacedAt = world.chain.now;
    seen.push({ root });
  };
  let largest = 0;
  // Two new roots per interval, together with every kind of message.
  for (let step = 0; step < 14; step++) {
    world.chain.now = NOW + (step * INTERVAL) / 2;
    accepted(await world.register(fakeHash(step)));
    await watch();
    accepted(await world.send(await world.batch(1)));
    await watch();
    await world.send(publishCheckpoint());
    accepted(await world.send(Cell.EMPTY));
    await watch();
    for (const { root, replacedAt } of seen) {
      const valid = replacedAt === undefined || world.chain.now < replacedAt + gracePeriod;
      assert.equal(await isAccepted(world, root), valid);
      const result = await world.send(attest(toBytes32(root)));
      valid ? accepted(result) : refused(result, EXIT.rootNotAccepted);
    }
    largest = Math.max(largest, world.model.replaced.size);
  }
  assert.equal(seen.length, 1 + 7, 'one checkpoint per interval, although there were 14 roots');
  assert.equal(largest, 4, 'the list is bounded by the grace period');
});

// --------------------------------------------------------------- forwards

test('a request with an accepted root is forwarded with its value', async () => {
  const world = await createWorld();
  const payload = beginCell().storeUint(7, 32).storeRef(beginCell().storeUint(8, 9).endCell()).endCell();
  const { sent } = accepted(await world.send(attest(EMPTY_ROOT, { payload }), { value: toNano('0.3') }));
  const [{ info, body }] = sent;
  assert.ok(info.dest.equals(wallet));
  assert.equal(info.bounce, false);
  assert.ok(info.value.coins > toNano('0.3') - EXAMPLE_PARAMS.forwardFee - toNano('0.002'));
  const s = body.beginParse();
  assert.deepEqual([s.loadUint(32), s.loadUint(32)], [0x50414132, NOW]);
  assert.ok(s.loadBuffer(32).equals(EMPTY_ROOT));
  assert.ok(s.loadRef().equals(payload));
});

test('a root that was never a checkpoint is refused, and the value returns', async () => {
  const world = await withTwoPolicies();
  accepted(await world.register(C.leaf));
  const { newRoot } = world.model.nextBatch(1, world.user.address); // correct, but not applied yet
  for (const root of [fakeHash(1), Buffer.alloc(32), newRoot]) {
    const value = toNano('0.3');
    const { sent } = refused(await world.send(attest(root), { value }), EXIT.rootNotAccepted);
    assert.ok(sent[0].info.dest.equals(world.user.address));
    assert.ok(sent[0].info.value.coins > value - toNano('0.001'));
  }
});

test('the value returns if the forward cannot be sent', async () => {
  const world = await createWorld();
  const result = await world.send(attest(EMPTY_ROOT, { wallet: new Address(5, wallet.hash) })); // no such workchain
  assert.deepEqual([result.exitCode, result.success, result.sent[0].info.bounced], [0, false, true]);
});

test('a request that names the registry itself changes nothing', async () => {
  const world = await createWorld();
  const { transactions } = await world.chain.sendMessage(
    internal({ from: world.user.address, to: world.address, value: toNano('0.3'), bounce: true, body: attest(EMPTY_ROOT, { wallet: world.address }) }),
  );
  const [first, second] = await world.observe(transactions);
  assert.deepEqual([first, second].map((t) => t.description.computePhase.exitCode), [0, EXIT.unknownMessage]);
  assert.ok((await world.data()).equals(world.init.data));
  assert.ok(await world.balance() > toNano('6.29'), 'the value stays, because a forward does not bounce');
});

// ------------------------------------------------------- value and reserve

// Every kind of message, with valid content for `world`.
async function oneOfEach(world) {
  return {
    registration: registerLeaf(E.leaf),
    update: await world.approval(0, A, C),
    batch: await world.batch(1),
    publish: publishCheckpoint(),
    forwardWithoutMessageFee: attest(world.model.checkpointRoot),
  };
}
// Something waits, and a new root is due as a checkpoint.
async function busyWorld(options) {
  const world = await withTwoPolicies(options);
  accepted(await world.register(C.leaf));
  await world.drain();
  accepted(await world.register(D.leaf));
  world.chain.now = NOW + INTERVAL;
  return world;
}

test('each message works with exactly the required value and is refused with 1 nanoGRAM less', async () => {
  const world = await busyWorld();
  const messages = await oneOfEach(world);
  const snapshot = world.chain.snapshot();
  const { model } = world;
  const reader = await world.get('requiredValues');
  for (const name of ['registration', 'update', 'batch', 'publish', 'forwardWithoutMessageFee']) {
    const value = reader.readBigNumber();
    console.log(`required value, ${name}: ${fromNano(value)} GRAM`);
    refused(await world.send(messages[name], { value: value - 1n }), EXIT.notEnoughValue);
    world.model = Object.assign(Object.create(RegistryModel.prototype), structuredCloneModel(model));
    accepted(await world.send(messages[name], { value }));
    await world.chain.loadFrom(snapshot);
    world.chain.now = NOW + INTERVAL;
    world.model = model;
  }
});
function structuredCloneModel(model) {
  const copy = (x) => (x instanceof Map ? new Map(x) : Array.isArray(x) ? [...x] : x);
  return Object.fromEntries(Object.entries(model).map(([k, v]) => [k, copy(v)]));
}

test('a forward must also cover the message fee of its request', async () => {
  const world = await createWorld();
  // A payload of 40 full cells, and the fee that a real sender pays for it.
  let payload = Cell.EMPTY;
  for (let i = 0; i < 40; i++) payload = beginCell().storeBuffer(Buffer.alloc(100, i)).storeRef(payload).endCell();
  const body = attest(EMPTY_ROOT, { payload });
  const { transactions } = await world.user.send({ to: world.address, value: toNano('1'), body });
  const [{ inMessage }] = await world.observe(transactions);
  const inForwardFee = inMessage.info.forwardFee;
  // The message carries what is left after the first third for the sending validators,
  // see originalForwardFee in the Tolk standard library.
  const { first } = messagePrices(world, BASECHAIN);
  const messageFee = (inForwardFee << 16n) / ((1n << 16n) - first);
  assert.ok(messageFee > toNano('0.001'));
  const value = (await world.get('requiredValues')).skip(4).readBigNumber() + messageFee;
  refused(await world.send(body, { value: value - 1n, inForwardFee }), EXIT.notEnoughValue);
  accepted(await world.send(body, { value, inForwardFee }));
});

const [MASTERCHAIN, BASECHAIN] = [24, 25]; // configuration parameters with message prices
function messagePrices(world, parameter) {
  const config = world.chain.config.beginParse().loadDictDirect(Dictionary.Keys.Int(32), Dictionary.Values.Cell());
  const s = config.get(parameter).beginParse().skip(8);
  return { lump: s.loadUintBig(64), first: s.skip(64 + 64 + 32).loadUintBig(16) };
}

test('a sender in the masterchain must cover the higher price of the answer', async () => {
  const world = await createWorld();
  const from = new Address(-1, Buffer.alloc(32, 0x55));
  const usual = (await world.get('requiredValues')).readBigNumber();
  const value = usual + messagePrices(world, MASTERCHAIN).lump - messagePrices(world, BASECHAIN).lump;
  assert.ok(value > usual);
  refused(await world.send(registerLeaf(A.leaf), { from, value: usual }), EXIT.notEnoughValue);
  refused(await world.send(registerLeaf(A.leaf), { from, value: value - 1n }), EXIT.notEnoughValue);
  const { answer } = accepted(await world.send(registerLeaf(A.leaf), { from, value }));
  assert.ok(answer.info.dest.equals(from));
});

test('unpaid rent never reduces the fee, whether the message pays it or not', async () => {
  const { registrationFee, forwardFee } = EXAMPLE_PARAMS;
  // Owes rent for some time and has no balance, but is not frozen yet.
  const indebted = async () => {
    const world = await createWorld();
    withHighRent(world.chain);
    await world.setBalance(0n);
    world.chain.now = NOW + YEAR / 10;
    return world;
  };
  for (const [body, fee, position] of [[registerLeaf(A.leaf), registrationFee, 0], [attest(EMPTY_ROOT), forwardFee, 4]]) {
    // The rent of a bounceable message is due before its value arrives, so it stays a debt.
    const bounceable = await indebted();
    const { tx } = accepted(await bounceable.send(body));
    assert.ok(tx.description.storagePhase.storageFeesDue > toNano('0.03'));
    assert.equal(await bounceable.balance(), fee);

    // Otherwise the message pays the rent first, and must bring that much more.
    const other = await indebted();
    const { debt } = accepted(await other.send(body, { bounce: false }));
    assert.ok(debt > toNano('0.03'));
    assert.equal(await other.balance(), fee);
    const required = (await other.get('requiredValues')).skip(position).readBigNumber();
    accepted(await (await indebted()).send(body, { bounce: false, value: required + debt }));
    const short = await (await indebted()).send(body, { bounce: false, value: required + debt - 1n });
    assert.equal(short.exitCode, EXIT.notEnoughValue);
  }
});

test('if a gas bound were too low, the message would be refused, and the fee would not shrink', async () => {
  const noBounds = await compileTolk('contracts/registry.tolk', (source) => source.replace(/^(const GAS_\w+ =) \d+$/gm, '$1 0'));
  const world = await RegistrySandbox.create({ code: noBounds });
  const required = await world.get('requiredValues');
  const [registration, forward] = [required.readBigNumber(), required.skip(3).readBigNumber()];
  for (const [body, value] of [[registerLeaf(A.leaf), registration], [attest(EMPTY_ROOT), forward]]) {
    const result = refused(await world.send(body, { value }), 0);
    assert.equal(result.success, false);
  }
});

test('an answer that cannot be delivered stays in the registry, and the change still counts', async () => {
  const world = await createWorld();
  // No such workchain exists, so no real sender is there. It makes the answer fail.
  const from = new Address(5, Buffer.alloc(32, 0x55));
  const [before, value] = [await world.balance(), toNano('1')];
  const { transactions } = await world.chain.sendMessage(internal({ from, to: world.address, value, bounce: true, body: registerLeaf(A.leaf) }));
  const [tx] = await world.observe(transactions);
  const { computePhase, actionPhase } = tx.description;
  assert.deepEqual([computePhase.exitCode, actionPhase.success, actionPhase.skippedActions, tx.outMessagesCount], [0, true, 1, 0]);
  assert.equal((await readState(world)).nextSlot, 1);
  assert.equal(await world.balance(), before + value - computePhase.gasFees);
});

test('a message with too little value for the gas changes nothing and costs the registry nothing', async () => {
  const world = await busyWorld();
  for (const [name, body] of Object.entries(await oneOfEach(world))) {
    for (const value of [1n, toNano('0.0001')]) {
      const result = await world.send(body, { value });
      assert.equal(result.success, false, name);
    }
  }
});

test('no message can take the balance below the rent reserve', async () => {
  const { rentReserve, rewardPerEntry } = EXAMPLE_PARAMS;
  for (const start of [rentReserve, rentReserve - toNano('4'), rentReserve + rewardPerEntry / 2n]) {
    const world = await busyWorld();
    const messages = Object.entries(await oneOfEach(world));
    await world.setBalance(start);
    const refusedForms = [
      registerLeaf(EMPTY_LEAF), approveChange({ slotIndex: 0, oldLeaf: A.leaf, newLeaf: C.leaf, expiry: NOW }, NO_PROOF),
      applyBatch({ appliedCount: 0, k: 1, newRoot: EMPTY_ROOT, receiver: world.user.address }, NO_PROOF), attest(fakeHash(1)),
      beginCell().storeUint(0x12345678, 32).endCell(),
    ];
    // The batch comes first, so that no other fee has been paid in yet.
    const order = [...messages.filter(([name]) => name === 'batch'), ...messages.filter(([name]) => name !== 'batch')];
    const floor = start < rentReserve ? start : rentReserve;
    for (const [name, body] of [...order, ...refusedForms.map((body) => ['refused', body])]) {
      const result = await world.send(body);
      // The batch has published the checkpoint, so `publish` finds nothing to do.
      if (!['refused', 'publish'].includes(name)) accepted(result);
      assert.ok(await world.balance() + result.rent >= floor, name);
      if (name === 'batch') {
        const reward = start > rentReserve ? start - rentReserve - result.rent : 0n;
        assert.equal(result.delta, -reward, 'the reward is what is left above the reserve');
        assert.equal(readAnswer(result).skip(96).loadCoins(), reward);
      }
    }
  }
});

test('rewards never exceed the fees that were paid in', async () => {
  const world = await createWorld({ balance: '5' });
  await world.setBalance(toNano('5'));
  for (const { leaf } of [A, B, C, D]) accepted(await world.register(leaf));
  await world.drain();
  const { registrationFee, rewardPerEntry } = EXAMPLE_PARAMS;
  assert.equal(await world.balance(), toNano('5') + 4n * (registrationFee - rewardPerEntry));
});

test('a refused message that is not bounceable leaves its value in the registry', async () => {
  const world = await createWorld();
  const result = await world.send(attest(fakeHash(1)), { bounce: false });
  assert.deepEqual([result.exitCode, result.sent.length], [EXIT.rootNotAccepted, 0]);
  assert.ok(result.delta > toNano('0.99'));
});

// --------------------------------------------------------- other messages

test('empty messages, comments and bounced messages only add to the balance', async () => {
  const world = await createWorld();
  const data = await world.data();
  for (const [body, options] of [
    [Cell.EMPTY], [beginCell().storeUint(0, 32).storeStringTail('for the rent').endCell()], [Cell.EMPTY, { bounce: false }],
    [registerLeaf(A.leaf), { bounced: true, bounce: false }], [Cell.EMPTY, { bounced: true, bounce: false }],
  ]) {
    accepted(await world.send(body, options));
    assert.ok((await world.data()).equals(data));
  }
});

test('unknown and malformed messages are refused', async () => {
  const world = await createWorld();
  const cell = (build) => build(beginCell()).endCell();
  for (const [exitCode, body] of [
    [EXIT.unknownMessage, cell((b) => b.storeUint(0x50414132, 32).storeUint(0, 256))], // the registry's own forward
    [EXIT.unknownMessage, cell((b) => b.storeUint(0xffffffff, 32))],
    [EXIT.unknownMessage, cell((b) => b.storeUint(0, 31))],
    [EXIT.cellUnderflow, cell((b) => b.storeUint(OP_REGISTRY.register, 32).storeUint(1, 255))],
    [EXIT.cellUnderflow, cell((b) => b.storeUint(OP_REGISTRY.approve, 32))],
    [EXIT.cellUnderflow, cell((b) => b.storeUint(OP_REGISTRY.applyBatch, 32))],
    [EXIT.cellUnderflow, cell((b) => b.storeUint(0x50414131, 32))],
  ]) {
    refused(await world.send(body), exitCode);
  }
  // Data after the last field is not read.
  accepted(await world.send(cell((b) => b.storeUint(OP_REGISTRY.register, 32).storeBuffer(A.leaf).storeUint(5, 7).storeRef(Cell.EMPTY))));
});

// ------------------------------------------------------------- full queue

function countCells(cell, seen = new Set()) {
  const hash = cell.hash().toString('hex');
  if (!seen.has(hash)) {
    seen.add(hash);
    cell.refs.forEach((ref) => countCells(ref, seen));
  }
  return seen.size;
}
function countBits(cell, seen = new Set()) {
  const hash = cell.hash().toString('hex');
  if (seen.has(hash)) return 0;
  seen.add(hash);
  return cell.refs.reduce((sum, ref) => sum + countBits(ref, seen), cell.bits.length);
}

// Fills both lists and adds 12 replaced checkpoints, by default expired ones. One
// place is left in each list unless `waiting` and `used` say something else.
const fillLists = (approvalExpiry, { waiting = LIMIT - 1, used = LIMIT - 1, replacedUntil = NOW - 1 } = {}) => (model) => {
  model.nextSlot = 5;
  model.append(registration(0, A.leaf)); // the first two are real, for the batch
  model.append(registration(1, B.leaf));
  while (model.entries.length < waiting) {
    model.entries.push(null);
    model.chain.push(fakeHash(model.entries.length));
  }
  for (let i = 0; i < used; i++) {
    const expiry = approvalExpiry - (i % 1000);
    model.used.set(expiry.toString(16).padStart(8, '0') + fakeHash(-i).toString('hex'), expiry);
  }
  for (let i = 0; i < 12; i++) model.replaced.set(fakeHash(i).toString('hex'), replacedUntil);
};

test('at the limit of waiting entries and approvals the registry still works, and it refuses more', async () => {
  const full = await createWorld({ prepare: fillLists(NOW + LIFETIME) });
  report('approval with full lists', accepted(await full.send(await full.approval(0, A, C))));
  refused(await full.register(C.leaf), EXIT.registrationsFull);
  report('batch with full lists that also publishes a checkpoint', accepted(await full.send(await full.batch(2))));
  refused(await full.send(await full.approval(0, A, D)), EXIT.tooManyApprovals);

  const almost = await createWorld({ prepare: fillLists(NOW + LIFETIME, { waiting: REGISTRATION_LIMIT - 1 }) });
  report('last registration with the other list full', accepted(await almost.register(C.leaf)));

  const expired = await createWorld({ prepare: fillLists(NOW) });
  report('approval with full lists that forgets two others', accepted(await expired.send(await expired.approval(0, A, C))));
  assert.equal((await readState(expired)).usedApprovalCount, LIMIT - 2);
});

// Reads the constants that `requiredValue` uses, so that lowering one below the
// worst case is noticed.
const typesSource = readFileSync(new URL('../contracts/registry-types.tolk', import.meta.url), 'utf8');
const gasBounds = Object.fromEntries([...typesSource.matchAll(/^const GAS_(\w+) = (\d+)$/gm)].map(([, name, gas]) => [name, BigInt(gas)]));

test('the gas bounds cover full lists, two forgotten approvals and 12 expired checkpoints in one message', async () => {
  const messages = { // in the order of `requiredValues`
    REGISTER: () => registerLeaf(C.leaf),
    APPROVE: (world) => world.approval(0, A, C),
    BATCH: (world) => world.batch(2),
    PUBLISH: () => publishCheckpoint(),
    ATTEST: () => attest(EMPTY_ROOT),
  };
  assert.deepEqual(Object.keys(messages).sort(), Object.keys(gasBounds).sort());
  const prepare = (waiting) => (model) => {
    fillLists(NOW, { waiting })(model);
    model.checkpointRoot = fakeHash(100); // so a new root is due
    model.checkpointTime = NOW - 2 * INTERVAL; // and a batch can publish two
  };
  for (const [i, [name, message]] of Object.entries(messages).entries()) {
    const world = await createWorld({ prepare: prepare(name === 'REGISTER' ? REGISTRATION_LIMIT - 1 : LIMIT - 1) });
    const value = (await world.get('requiredValues')).skip(i).readBigNumber();
    const result = accepted(await world.send(await message(world), { value }));
    report(`worst case, ${name}`, result);
    assert.equal(world.model.replaced.size, name === 'BATCH' ? 2 : 1, 'the 12 expired checkpoints are gone');
    assert.ok(result.gas <= gasBounds[name], `${name} used ${result.gas} gas`);
  }
});

test('registrations cannot take the places that are reserved for policy changes', async () => {
  const world = await withTwoPolicies();
  // All but the last three waiting entries come from the model, to save time.
  const { model } = world;
  while (model.entries.length - model.appliedCount < REGISTRATION_LIMIT - 3) {
    model.append(registration(model.nextSlot, fakeHash(model.nextSlot)));
    model.nextSlot += 1;
  }
  const contract = await world.contract();
  contract.account = createShardAccount({ address: world.address, code, data: model.data(), balance: await world.balance() });
  let last;
  for (let i = 0; i < 3; i++) last = accepted(await world.register(C.leaf));
  console.log(`cost of one registration: ${fromNano(toNano('1') - last.answer.info.value.coins)} GRAM`);
  refused(await world.register(C.leaf), EXIT.registrationsFull);

  // An approval still gets in. It counts as a waiting entry for registrations too.
  const approval = accepted(await world.send(await world.approval(0, A, C)));
  console.log(`cost of one approval: ${fromNano(toNano('1') - approval.answer.info.value.coins)} GRAM`);
  assert.equal(readAnswer(approval).skip(32).loadUint(64), 2 + REGISTRATION_LIMIT + 1);
  refused(await world.register(C.leaf), EXIT.registrationsFull);
  accepted(await world.send(await world.batch(2)));
  accepted(await world.register(C.leaf));
  refused(await world.register(C.leaf), EXIT.registrationsFull);
});

// What remains open, see docs/registry.md.
test('approvals can fill the whole queue, and then a policy change has to wait', async () => {
  const world = await createWorld({ prepare: fillLists(NOW, { used: 0 }) });
  accepted(await world.send(await world.approval(0, A, C)));
  const approval = await world.approval(0, A, D);
  refused(await world.send(approval), EXIT.queueFull);
  accepted(await world.send(await world.batch(2)));
  accepted(await world.send(approval));
});

test('one message can drop all expired checkpoints within the documented gas', async () => {
  // As many as `checkParams` allows, all expired, and a new root is due.
  const prepare = (model) => {
    for (let i = 0; i < 12; i++) model.replaced.set(fakeHash(i).toString('hex'), NOW - i);
    model.checkpointRoot = fakeHash(100);
    model.checkpointTime = NOW - INTERVAL;
  };
  const world = await createWorld({ prepare });
  const result = accepted(await world.send(attest(EMPTY_ROOT)));
  report('forward that drops 12 expired checkpoints', result);
  assert.equal(world.model.replaced.size, 1);
  assert.ok(result.gas <= 35000n);
});

// ---------------------------------------------------- freezing and deletion

// Both use a higher price for rent, see `withHighRent`.

test('a registry that cannot pay its rent is frozen, and public data restores it', async () => {
  const world = await withTwoPolicies();
  withHighRent(world.chain);
  await world.setBalance(0n);
  const deliver = async (options) => {
    const message = internal({ from: world.user.address, to: world.address, value: 1n, bounce: true, body: Cell.EMPTY, ...options });
    return (await world.chain.sendMessage(message)).transactions[0];
  };
  world.chain.now = NOW + YEAR;
  assert.equal((await deliver()).endStatus, 'frozen');
  const refusal = await deliver({ value: toNano('1'), body: attest(world.model.root) });
  assert.equal(refusal.description.computePhase.reason, 'no-state');

  const original = await deliver({ value: toNano('6'), bounce: false, stateInit: world.init });
  assert.equal(original.endStatus, 'frozen', 'the initial state does not fit any more');
  // The model has seen only the messages that the registry received. The sender is
  // a contract, so TON's limits for messages apply.
  const init = { code, data: world.model.data() };
  const { transactions } = await world.user.send({ to: world.address, value: toNano('6'), bounce: false, init });
  assert.equal(transactions.find((t) => t.inMessage.info.dest.equals(world.address)).endStatus, 'active');
  accepted(await world.send(attest(world.model.root)));
});

// Freezes the registry and delivers its state in one message from a contract, so
// that TON's limits for messages apply.
async function restore(world) {
  const sender = new Address(0, Buffer.alloc(32, 0x55));
  const state = beginCell().store(storeStateInit({ code, data: world.model.data() })).endCell();
  const contract = await world.contract();
  const { account } = contract;
  account.account.storage.state = { type: 'frozen', stateHash: toBigInt(state.hash()) };
  contract.account = account;
  assert.equal((await world.contract()).accountState.type, 'frozen');
  (await world.chain.getContract(sender)).account = createShardAccount({
    address: sender, code: await compileTolk('tests/contracts/state-sender.tolk'), balance: toNano('100'),
    data: beginCell().storeAddress(world.address).storeCoins(toNano('6')).storeRef(state).endCell(),
  });
  const { transactions } = await world.chain.sendMessage(internal({ from: world.user.address, to: sender, value: toNano('1'), body: Cell.EMPTY }));
  const [message] = transactions[0].outMessages.values();
  return {
    actionCode: transactions[0].description.actionPhase.resultCode,
    status: (await world.contract()).accountState.type,
    cells: 1 + countCells(state), // and the cell of the message itself
    bits: countBits(state),
    fee: message && transactions[0].description.actionPhase.totalFwdFees,
  };
}
const MAX_MESSAGE_CELLS = 8192;
const MAX_MESSAGE_BITS = 2 ** 21;

test('a frozen registry with both lists at their limits can be restored by one message', async () => {
  // 12 replaced checkpoints are the most that `checkParams` allows.
  const params = { gracePeriod: 12 * INTERVAL };
  const world = await createWorld({ params, prepare: fillLists(NOW + LIFETIME, { waiting: LIMIT, used: LIMIT, replacedUntil: NOW + 1 }) });
  const data = await world.data();
  const seen = new Set();
  console.log(`cells of the largest state: ${countCells(data, seen)}, with the code: ${countCells(code, seen)}, bits: ${countBits(data) + countBits(code)}`);
  const result = await restore(world);
  console.log(`message that restores it: ${result.cells} cells, ${result.bits} bits, message fee ${fromNano(result.fee)} GRAM`);
  assert.deepEqual([result.actionCode, result.status], [0, 'active']);
  assert.ok(result.cells <= 0.9 * MAX_MESSAGE_CELLS, 'a clear margin');
  assert.ok(result.bits <= 0.9 * MAX_MESSAGE_BITS, 'a clear margin');

  // The complete state is back, with every limit still in force.
  assert.ok((await world.data()).equals(data));
  refused(await world.register(C.leaf), EXIT.registrationsFull);
  refused(await world.send(await world.approval(0, A, C)), EXIT.tooManyApprovals);
  accepted(await world.send(attest(EMPTY_ROOT)));
  accepted(await world.send(await world.batch(2)));
});

test('without the limits, a large state would not fit into the message that restores it', async () => {
  const world = await createWorld({ prepare: fillLists(NOW + LIFETIME, { waiting: 2100, used: 2100 }) });
  const { actionCode, status, cells } = await restore(world);
  assert.deepEqual([actionCode, status], [40, 'frozen']);
  assert.ok(cells > MAX_MESSAGE_CELLS);
});

test('a deleted registry comes back empty, and a stranger can take the slots', async () => {
  const world = await withTwoPolicies();
  withHighRent(world.chain);
  await world.setBalance(0n);
  const deliver = async (options) => {
    const message = internal({ from: world.user.address, to: world.address, value: 0n, bounce: false, body: Cell.EMPTY, ...options });
    return (await world.chain.sendMessage(message)).transactions[0];
  };
  world.chain.now = NOW + 4 * YEAR;
  assert.equal((await deliver()).endStatus, 'frozen');
  assert.equal((await deliver()).endStatus, 'non-existing', 'the debt is above 1 GRAM');
  const again = await deliver({ value: toNano('6'), stateInit: world.init });
  assert.equal(again.endStatus, 'active');
  assert.ok((await world.data()).equals(world.init.data), 'the original, empty state');

  world.model = new RegistryModel({ params: world.params, address: world.address, globalId: world.model.globalId });
  const answer = readAnswer(accepted(await world.register(E.leaf)));
  assert.equal(answer.skip(32 + 64).loadUint(32), 0, 'slot 0 belonged to A');
});
