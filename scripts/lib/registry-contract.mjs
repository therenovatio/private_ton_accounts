// Off-chain counterpart of contracts/registry-types.tolk: initial data, messages,
// and a model that rebuilds the registry's complete state from its messages, as an
// indexer does. docs/registry.md describes the layouts.
// UNAUDITED EXPERIMENT, no real funds.
import { beginCell, contractAddress, Dictionary, toNano } from '@ton/core';
import { compressProof, proofToCell } from './harness.mjs';
import { toBigInt } from './paa.mjs';
import { buildBatch, chainNext, changeHash, EMPTY_CHAIN, EMPTY_ROOT, policyTree, registration } from './registry.mjs';
import { PROOF_SYSTEM_GROTH16, verifierKeyHash } from './wallet.mjs';
import { ensureSetup, files, prove, readJson, verify, witnessFromInput } from './zk.mjs';

export const OP_REGISTRY = {
  register: 0x50414140, approve: 0x50414141, applyBatch: 0x50414142, publish: 0x50414143,
  entryQueued: 0x50414148, batchApplied: 0x50414149, checkpointPublished: 0x5041414a,
  batchReward: 0x5041414b,
};
const OP_ATTEST_REQUEST = 0x50414131;
export const REGISTRY_CIRCUIT_NAMES = { approval: 'approval', batch: 'batch_d20_n2' };

// Example values, not a recommendation. docs/registry.md explains them.
export const EXAMPLE_PARAMS = {
  checkpointInterval: 60,
  gracePeriod: 600,
  maxApprovalLifetime: 3600,
  registrationFee: toNano('0.1'),
  updateFee: toNano('0.05'),
  rewardPerEntry: toNano('0.02'),
  forwardFee: toNano('0.0005'),
  rentReserve: toNano('5'),
};

export function registryKeyHashes() {
  const hash = (name) => verifierKeyHash(readJson(files(name).vkey));
  return { approvalKeyHash: hash(REGISTRY_CIRCUIT_NAMES.approval), batchKeyHash: hash(REGISTRY_CIRCUIT_NAMES.batch) };
}

// The contract does not check its own parameters, so check them before deploying.
export function checkParams(p) {
  const problems = [
    [p.checkpointInterval < 1, 'the checkpoint interval must be at least 1 second'],
    [p.gracePeriod > 12 * p.checkpointInterval, 'one message might have to drop more than 12 expired checkpoints'],
    [p.maxApprovalLifetime < 1, 'no approval could ever be used'],
    [p.rewardPerEntry > p.updateFee || p.rewardPerEntry > p.registrationFee, 'a reward above a fee can be drained'],
  ].filter(([bad]) => bad);
  if (problems.length) throw new Error(problems.map(([, why]) => why).join('; '));
  return p;
}

const storeParams = (p) =>
  beginCell()
    .storeUint(p.proofSystemId ?? PROOF_SYSTEM_GROTH16, 8)
    .storeUint(p.checkpointInterval, 32)
    .storeUint(p.gracePeriod, 32)
    .storeUint(p.maxApprovalLifetime, 32)
    .storeCoins(p.registrationFee)
    .storeCoins(p.updateFee)
    .storeCoins(p.rewardPerEntry)
    .storeCoins(p.forwardFee)
    .storeCoins(p.rentReserve)
    .storeRef(beginCell().storeBuffer(p.approvalKeyHash, 32).storeBuffer(p.batchKeyHash, 32).endCell())
    .endCell();

export const registerLeaf = (leaf) => beginCell().storeUint(OP_REGISTRY.register, 32).storeBuffer(leaf, 32).endCell();

export const approveChange = ({ slotIndex, oldLeaf, newLeaf, expiry }, proof) =>
  beginCell()
    .storeUint(OP_REGISTRY.approve, 32)
    .storeUint(slotIndex, 32)
    .storeBuffer(oldLeaf, 32)
    .storeBuffer(newLeaf, 32)
    .storeUint(expiry, 32)
    .storeRef(proof)
    .endCell();

export const applyBatch = ({ appliedCount, k, newRoot, receiver }, proof) =>
  beginCell()
    .storeUint(OP_REGISTRY.applyBatch, 32)
    .storeUint(appliedCount, 64)
    .storeUint(k, 8)
    .storeBuffer(newRoot, 32)
    .storeAddress(receiver)
    .storeRef(proof)
    .endCell();

export const publishCheckpoint = () => beginCell().storeUint(OP_REGISTRY.publish, 32).endCell();

// A real proof as the cell that the contracts expect. Each one is made once.
const proofs = new Map();
export async function proofCell(name, input, prover) {
  // The secrets count too: a wrong key must fail, not find the proof of the right one.
  const key = `${name} ${JSON.stringify(input)}`;
  if (!proofs.has(key)) {
    await ensureSetup(name);
    await witnessFromInput(name, input);
    prove(name, prover);
    if (!(await verify(name))) throw new Error(`${name}: the new proof is not valid`);
    proofs.set(key, proofToCell(await compressProof(readJson(files(name).proof), readJson(files(name).publicSignals))));
  }
  return proofs.get(key);
}

const nothing = { serialize() {}, parse: () => true };
const dictionary = (key, value, entries) => {
  const dict = Dictionary.empty(key, value);
  for (const [k, v] of entries) dict.set(k, v);
  return dict;
};

// Rebuilds everything that the registry stores from the messages that it accepted,
// in order. `data()` must equal the contract's data bit for bit. This shows that a
// frozen registry can be restored from public transactions.
export class RegistryModel {
  constructor({ params, address, globalId }) {
    Object.assign(this, {
      params, address, globalId,
      nextSlot: 0, leaves: new Map(), checkpointRoot: EMPTY_ROOT, checkpointTime: 0,
      replaced: new Map(), // hex root -> time
      entries: [], chain: [EMPTY_CHAIN], appliedCount: 0, // chain[n] is the value after n entries
      used: new Map(), // hex (expiry || change hash) -> expiry
      root: EMPTY_ROOT,
    });
  }

  data() {
    const waiting = this.chain.slice(this.appliedCount + 1).map((value, i) => [BigInt(this.appliedCount + 1 + i), toBigInt(value)]);
    const queue = beginCell()
      .storeUint(this.appliedCount, 64)
      .storeUint(this.entries.length, 64)
      .storeBuffer(this.chain[this.appliedCount])
      .storeBuffer(this.chain.at(-1))
      .storeDict(dictionary(Dictionary.Keys.BigUint(64), Dictionary.Values.BigUint(256), waiting))
      .storeDict(dictionary(Dictionary.Keys.Buffer(36), nothing, [...this.used.keys()].map((k) => [Buffer.from(k, 'hex'), true])))
      .storeUint(this.used.size, 16)
      .endCell();
    return beginCell()
      .storeUint(0, 8) // format version
      .storeUint(this.nextSlot, 32)
      .storeBuffer(this.root)
      .storeBuffer(this.checkpointRoot)
      .storeUint(this.checkpointTime, 32)
      .storeDict(dictionary(Dictionary.Keys.BigUint(256), Dictionary.Values.Uint(32), [...this.replaced].map(([r, t]) => [BigInt(`0x${r}`), t])))
      .storeRef(queue)
      .storeRef(storeParams(this.params))
      .endCell();
  }

  // The next `k` waiting entries as input for the batch circuit. `receiver` gets the reward.
  nextBatch(k, receiver) {
    const batch = buildBatch({
      leaves: this.leaves, chain: this.chain[this.appliedCount], entries: this.entries.slice(this.appliedCount, this.appliedCount + k),
      receiver,
    });
    return { ...batch, appliedCount: this.appliedCount };
  }

  append(entry) {
    this.entries.push(entry);
    this.chain.push(chainNext(this.chain.at(-1), entry));
  }

  replaceCheckpoint(dueTime, now) {
    for (const [root, time] of this.replaced) if (time <= now) this.replaced.delete(root);
    const refusedFrom = dueTime + this.params.gracePeriod;
    if (refusedFrom > now) this.replaced.set(this.checkpointRoot.toString('hex'), refusedFrom);
    this.checkpointRoot = this.root;
    this.checkpointTime = dueTime;
  }

  get nextCheckpointTime() {
    return this.checkpointTime + this.params.checkpointInterval;
  }

  publishDue(now) {
    if (!this.root.equals(this.checkpointRoot) && now >= this.nextCheckpointTime) this.replaceCheckpoint(this.nextCheckpointTime, now);
  }

  // `body` is a message that the registry accepted at the time `now`.
  apply(body, now) {
    const s = body.beginParse();
    const op = s.remainingBits >= 32 ? s.loadUint(32) : 0;
    if (op === 0) return; // a donation
    if (op === OP_REGISTRY.register) {
      this.append(registration(this.nextSlot, s.loadBuffer(32)));
      this.nextSlot += 1;
    } else if (op === OP_REGISTRY.approve) {
      const change = { slotIndex: s.loadUint(32), oldLeaf: s.loadBuffer(32), newLeaf: s.loadBuffer(32) };
      const expiry = s.loadUint(32);
      const hash = changeHash({ globalId: this.globalId, registry: this.address, ...change, expiry });
      const oldest = [...this.used.keys()].sort().slice(0, 2);
      for (const key of oldest) if (this.used.get(key) <= now) this.used.delete(key);
      this.used.set(expiry.toString(16).padStart(8, '0') + hash.toString('hex'), expiry);
      this.append(change);
    } else if (op === OP_REGISTRY.applyBatch) {
      s.loadUint(64);
      const k = s.loadUint(8);
      const claimedRoot = s.loadBuffer(32);
      const { newRoot, leaves } = this.nextBatch(k, s.loadAddress());
      if (!newRoot.equals(claimedRoot)) throw new Error('the registry accepted a root that does not follow from its queue');
      this.publishDue(now); // the root before this batch
      Object.assign(this, { leaves, root: newRoot, appliedCount: this.appliedCount + k });
      if (!newRoot.equals(this.checkpointRoot) && now >= this.nextCheckpointTime) this.replaceCheckpoint(now, now);
    } else if (![OP_REGISTRY.publish, OP_ATTEST_REQUEST].includes(op)) {
      throw new Error('the registry accepted an unknown message');
    }
    this.publishDue(now);
  }

  siblings(slotIndex) {
    return policyTree(this.leaves).siblings(slotIndex);
  }
}

// Initial code and data, and the address that follows from them.
export function registryInit(code, params) {
  const data = new RegistryModel({ params: checkParams(params) }).data();
  const init = { code, data };
  return { init, address: contractAddress(0, init) };
}
