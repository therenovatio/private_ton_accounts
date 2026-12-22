// Reference implementation of the registry's queue, tree and proofs, written
// independently of the circuits. docs/registry.md describes every layout.
// UNAUDITED EXPERIMENT, no real funds.
import { Address, beginCell } from '@ton/core';
import { bits, buildTree, EMPTY_LEAF, keyCommit, MASK_253, policyLeaf, SCHEME_HASH_PREIMAGE, sha256, tag, toBigInt } from './paa.mjs';
import { PROOF_SYSTEM_GROTH16 } from './wallet.mjs';
import { REGISTRY_CIRCUITS } from './zk.mjs';

export const TREE_DEPTH = 20;
export const EMPTY_CHAIN = Buffer.alloc(32); // chain value of a queue that never had an entry

const uint32 = (x) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(x);
  return b;
};
const assert32 = (...bufs) => {
  for (const b of bufs) if (b.length !== 32) throw new Error('expected 32 bytes');
};

// The tree for `leaves`, a Map from slot number to 32-byte leaf.
export const policyTree = (leaves, depth = TREE_DEPTH) => buildTree('poseidon', depth, leaves);
export const EMPTY_ROOT = policyTree(new Map()).root;

// A queue entry is { slotIndex, oldLeaf, newLeaf }.
export const registration = (slotIndex, leaf) => ({ slotIndex, oldLeaf: EMPTY_LEAF, newLeaf: leaf });

// The chain value after one more entry.
export function chainNext(chain, { slotIndex, oldLeaf, newLeaf }) {
  assert32(chain, oldLeaf, newLeaf);
  return sha256(tag('paa.queue.v0'), chain, uint32(slotIndex), oldLeaf, newLeaf);
}

// What an approval proof approves: the representation hash of one cell.
export function changeHash({ globalId, registry, slotIndex, oldLeaf, newLeaf, expiry, proofSystemId = PROOF_SYSTEM_GROTH16 }) {
  assert32(oldLeaf, newLeaf);
  return beginCell()
    .storeBuffer(tag('paa.change.v0'))
    .storeInt(globalId, 32)
    .storeAddress(registry)
    .storeUint(slotIndex, 32)
    .storeBuffer(oldLeaf)
    .storeBuffer(newLeaf)
    .storeUint(expiry, 32)
    .storeUint(proofSystemId, 8)
    .endCell()
    .hash();
}

export function approvalPubHash(oldLeaf, change) {
  assert32(oldLeaf, change);
  return toBigInt(sha256(tag('paa.approve.v0'), oldLeaf, change)) & MASK_253;
}

// `change` is the result of changeHash. The leaf of the secrets must be the old
// leaf inside it, or the proof does not verify against the registry's pubHash.
export function approvalInput({ policySalt, sk }, change) {
  const oldLeaf = policyLeaf(policySalt, SCHEME_HASH_PREIMAGE, keyCommit(sk));
  return {
    pubHash: approvalPubHash(oldLeaf, change).toString(),
    policySalt: bits(policySalt),
    sk: bits(sk),
    changeHash: bits(change),
  };
}

// The receiver of the reward as 33 bytes: the workchain as a signed byte, then the account id.
const receiverBytes = ({ workChain, hash }) => Buffer.concat([Buffer.from(Int8Array.of(workChain).buffer), hash]);

export function batchPubHash({ oldRoot, newRoot, chainBefore, chainAfter, k, receiver }) {
  assert32(oldRoot, newRoot, chainBefore, chainAfter);
  return toBigInt(sha256(tag('paa.batch.v0'), oldRoot, newRoot, chainBefore, chainAfter, uint32(k), receiverBytes(receiver))) & MASK_253;
}

// Applies one entry to a copy of `leaves`, or skips it if it does not fit.
export function applyEntry(leaves, { slotIndex, oldLeaf, newLeaf }, depth = TREE_DEPTH) {
  const stored = leaves.get(slotIndex) ?? EMPTY_LEAF;
  const applied = slotIndex < 2 ** depth && stored.equals(oldLeaf);
  return { applied, leaves: applied ? new Map(leaves).set(slotIndex, newLeaf) : leaves };
}

// Padding for the unused places of a batch. Any entry would do.
const PADDING = { slotIndex: 0, oldLeaf: EMPTY_LEAF, newLeaf: EMPTY_LEAF };

// Applies the next entries of the queue, at most `batchSize`. Returns the public
// values, the input for the batch circuit, which entries were applied, and the
// leaves after the batch. `receiver` is the address that gets the reward. `padding` lets a test replace the unused entries.
export function buildBatch({ leaves, chain, entries, receiver, batchSize = REGISTRY_CIRCUITS.batch_d20_n2.batchSize, depth = TREE_DEPTH, padding = PADDING }) {
  const k = entries.length;
  if (k < 1 || k > batchSize) throw new Error(`a batch has 1 to ${batchSize} entries`);
  const oldTree = policyTree(leaves, depth);

  const applied = [];
  const openings = [];
  let chainAfter = chain;
  const all = Array.from({ length: batchSize }, (_, i) => entries[i] ?? padding);
  for (const [i, entry] of all.entries()) {
    const slot = entry.slotIndex % 2 ** depth; // only differs for a slot outside the tree
    const stored = leaves.get(slot) ?? EMPTY_LEAF;
    openings.push({
      currentLeaf: [stored.subarray(0, 16), stored.subarray(16)].map((half) => toBigInt(half).toString()),
      siblings: policyTree(leaves, depth).siblings(slot).map(String),
    });
    if (i >= k) continue;
    chainAfter = chainNext(chainAfter, entry);
    const result = applyEntry(leaves, entry, depth);
    applied.push(result.applied);
    leaves = result.leaves;
  }

  const values = { oldRoot: oldTree.root, newRoot: policyTree(leaves, depth).root, chainBefore: chain, chainAfter, k, receiver };
  const pubHash = batchPubHash(values);
  const input = {
    pubHash: pubHash.toString(),
    oldRoot: toBigInt(values.oldRoot).toString(),
    chainBefore: bits(chain),
    k,
    slotIndex: all.map((e) => e.slotIndex),
    oldLeaf: all.map((e) => bits(e.oldLeaf)),
    newLeaf: all.map((e) => bits(e.newLeaf)),
    currentLeaf: openings.map((o) => o.currentLeaf),
    siblings: openings.map((o) => o.siblings),
    receiver: bits(receiverBytes(receiver)),
  };
  return { ...values, pubHash, applied, leaves, input };
}

// Obviously fake owners that count upwards: test data only. The first two sit
// next to each other, so changing one changes the Merkle path of the other.
const count = (first) => Buffer.from(Array.from({ length: 32 }, (_, i) => (first + i) % 256));
const owner = (slotIndex, salt, key) => {
  const [policySalt, sk] = [count(salt), count(key)];
  return { slotIndex, policySalt, sk, leaf: policyLeaf(policySalt, SCHEME_HASH_PREIMAGE, keyCommit(sk)) };
};

export function dummyRegistry() {
  const alice = owner(0xa5c36, 0x20, 0x40);
  const bob = owner(0xa5c37, 0xc0, 0xe0);
  const carol = owner(1, 0x80, 0xa0);
  const aliceNew = owner(alice.slotIndex, 0x11, 0x33);
  const bobNew = owner(bob.slotIndex, 0x55, 0x77);
  const change = (from, to) => ({ slotIndex: from.slotIndex, oldLeaf: from.leaf, newLeaf: to.leaf });
  return {
    alice, bob, carol, aliceNew, bobNew, change,
    leaves: new Map([alice, bob, carol].map((o) => [o.slotIndex, o.leaf])),
    chain: count(0x91),
    receiver: Address.parse(`0:${count(0xb1).toString('hex')}`),
    entries: [change(alice, aliceNew), change(bob, bobNew)],
    approval: {
      globalId: -3,
      registry: Address.parse(`0:${count(0x01).toString('hex')}`),
      ...change(alice, aliceNew),
      expiry: 1800000000,
    },
  };
}

export function dummyRegistryInput(name) {
  const d = dummyRegistry();
  if (name === 'approval') return approvalInput(d.alice, changeHash(d.approval));
  return buildBatch({ ...d, ...REGISTRY_CIRCUITS[name] }).input;
}
