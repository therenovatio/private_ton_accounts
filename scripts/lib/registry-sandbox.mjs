// Runs contracts/registry.tolk in a local TON sandbox next to the model from
// registry-contract.mjs. After every message it compares the complete data and the
// balance of the contract with what the documentation promises.
// UNAUDITED EXPERIMENT, no real funds.
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { beginCell, Dictionary, toNano } from '@ton/core';
import { Blockchain, createShardAccount, internal } from '@ton/sandbox';
import { compileTolk } from './harness.mjs';
import { keyCommit, policyLeaf, SCHEME_HASH_PREIMAGE } from './paa.mjs';
import { approvalInput, changeHash } from './registry.mjs';
import {
  applyBatch, approveChange, EXAMPLE_PARAMS, OP_REGISTRY, proofCell, REGISTRY_CIRCUIT_NAMES, registerLeaf, registryInit,
  registryKeyHashes, RegistryModel,
} from './registry-contract.mjs';
import { ensureSetup, exportRegistryVerifier, RAPIDSNARK } from './zk.mjs';

export const NOW = 1_800_000_000;
export const MAINNET = -239;
export const prover = existsSync(RAPIDSNARK) ? 'rapidsnark' : 'snarkjs';

export async function compileRegistry() {
  for (const name of Object.values(REGISTRY_CIRCUIT_NAMES)) {
    await ensureSetup(name);
    exportRegistryVerifier(name);
  }
  return compileTolk('contracts/registry.tolk');
}

// A copy of the network configuration with one parameter replaced.
export function configWith(config, index, value) {
  const dict = config.beginParse().loadDictDirect(Dictionary.Keys.Int(32), Dictionary.Values.Cell());
  dict.set(index, value);
  return beginCell().storeDictDirect(dict).endCell();
}

// Rent is so low that a small contract needs centuries to owe 1 GRAM, and the
// clock of the sandbox ends in 2106. This sets a price for storage cells that is
// 100 times the live one, so that tests can show freezing and deletion.
export function withHighRent(chain) {
  const prices = Dictionary.empty(Dictionary.Keys.Uint(32), { serialize: (v, b) => b.storeSlice(v.beginParse()), parse() {} });
  const cellPrice = 135 * 100;
  prices.set(0, beginCell().storeUint(0xcc, 8).storeUint(0, 32 + 64).storeUint(cellPrice, 64).storeUint(0, 64).storeUint(cellPrice, 64).endCell());
  chain.setConfig(configWith(chain.config, 18, beginCell().storeDictDirect(prices).endCell()));
}

// An obviously fake policy. `n` is any number below 200.
export function dummyPolicy(n) {
  const count = (first) => Buffer.from(Array.from({ length: 32 }, (_, i) => (first + i) % 256));
  const [policySalt, sk] = [count(n), count(n + 40)];
  return { policySalt, sk, leaf: policyLeaf(policySalt, SCHEME_HASH_PREIMAGE, keyCommit(sk)) };
}

const opcode = (body) => (body.bits.length >= 32 ? body.beginParse().loadUint(32) : 0);

export class RegistrySandbox {
  // `prepare` may change the model before the test starts. The contract then gets
  // the same state. The address stays the same, so that proofs can be used again.
  static async create({ code, params = {}, balance = '6', globalId = MAINNET, prepare } = {}) {
    const world = new RegistrySandbox();
    world.params = { ...EXAMPLE_PARAMS, ...registryKeyHashes(), ...params };
    world.chain = await Blockchain.create();
    world.chain.setConfig(configWith(world.chain.config, 19, beginCell().storeInt(globalId, 32).endCell()));
    world.chain.now = NOW;
    world.user = await world.chain.treasury('user');
    Object.assign(world, registryInit(code, world.params));
    await world.user.send({ to: world.address, value: toNano(balance), bounce: false, init: world.init });
    world.model = new RegistryModel({ params: world.params, address: world.address, globalId });
    if (prepare) {
      prepare(world.model);
      (await world.contract()).account = createShardAccount({
        address: world.address, code, data: world.model.data(), balance: await world.balance(),
      });
    }
    return world;
  }

  contract() {
    return this.chain.getContract(this.address);
  }
  async data() {
    return (await this.contract()).accountState.state.data;
  }
  async balance() {
    return (await this.contract()).balance;
  }
  async get(method, ...args) {
    const stack = args.map((a) => ({ type: 'int', value: Buffer.isBuffer(a) ? BigInt(`0x${a.toString('hex')}`) : BigInt(a) }));
    return (await this.chain.runGetMethod(this.address, method, stack)).stackReader;
  }

  // Feeds the messages that the registry accepted to the model, and compares.
  async observe(transactions) {
    const mine = transactions.filter((t) => t.inMessage?.info.dest?.equals(this.address));
    for (const tx of mine) {
      const { computePhase, actionPhase } = tx.description;
      if (computePhase.type === 'vm' && computePhase.success && actionPhase.success && !tx.inMessage.info.bounced) {
        this.model.apply(tx.inMessage.body, tx.now);
      }
    }
    assert.ok((await this.data()).equals(this.model.data()), 'the stored data equals the model');
    return mine;
  }

  // Sends one message to the registry and checks the rules that hold for all of
  // them: which data may change, and exactly how the balance changes.
  async send(body, { value = toNano('1'), bounce = true, bounced = false, from = this.user.address, inForwardFee = 0n } = {}) {
    const before = await this.balance();
    const oldData = await this.data();
    const { transactions } = await this.chain.sendMessage(internal({ from, to: this.address, value, bounce, bounced, forwardFee: inForwardFee, body }));
    const [tx] = await this.observe(transactions);
    const { computePhase, actionPhase, storagePhase } = tx.description;
    const gasFees = computePhase.gasFees ?? 0n;
    const rent = storagePhase.storageFeesCollected;
    // A message that is not bounceable is credited first, so its value can pay for rent.
    const debt = rent > before ? rent - before : 0n;
    const arrived = value - debt;
    const start = rent > before ? 0n : before - rent;
    const delta = (await this.balance()) - start;
    const sent = [...tx.outMessages.values()];
    const success = computePhase.type === 'vm' && computePhase.success && actionPhase.success;
    const result = {
      tx, transactions, sent, success, delta, rent, debt, gas: computePhase.gasUsed, exitCode: computePhase.exitCode,
      actionCode: actionPhase?.resultCode, answer: sent.find((m) => m.info.dest.equals(from)),
    };
    if (!success) {
      assert.ok((await this.data()).equals(oldData), 'a refused message changes no data');
      const returned = sent.length === 1 && sent[0].info.bounced;
      assert.equal(sent.length, returned ? 1 : 0);
      assert.equal(delta, returned ? 0n : arrived - gasFees, 'a refused message costs the registry nothing');
      return result;
    }
    const { registrationFee, updateFee, rewardPerEntry, forwardFee, rentReserve } = this.params;
    const op = bounced ? 0 : opcode(body);
    if (op === 0) {
      assert.equal(delta, arrived - gasFees);
      assert.equal(sent.length, 0);
      return result;
    }
    const spendable = start > rentReserve ? start - rentReserve : 0n;
    const reward = op === OP_REGISTRY.applyBatch ? BigInt(body.beginParse().skip(96).loadUint(8)) * rewardPerEntry : 0n;
    const expected = {
      [OP_REGISTRY.register]: registrationFee,
      [OP_REGISTRY.approve]: updateFee,
      [OP_REGISTRY.applyBatch]: -(reward < spendable ? reward : spendable),
      [OP_REGISTRY.publish]: 0n,
    }[op] ?? forwardFee;
    assert.equal(delta, expected, 'the balance changes by exactly the fee or the reward');
    for (const { info } of sent) assert.equal(info.bounce, false);
    const [first, payout] = sent;
    assert.equal(sent.length, expected < 0n ? 2 : 1, 'a second message only for a reward');
    // Whatever the sender does not get back was spent on gas and forwarding. The
    // reward goes to the receiver that the message names, less its own message fee.
    let fees = actionPhase.totalFwdFees;
    if (payout) {
      const { value: paidOut, dest } = payout.info;
      result.payout = payout;
      assert.ok(dest.equals(body.beginParse().skip(32 + 64 + 8 + 256).loadAddress()));
      const payoutFee = -expected - paidOut.coins;
      assert.ok(payoutFee > 0n && payoutFee < toNano('0.02'));
      fees -= payoutFee;
    }
    assert.equal(arrived - (expected > 0n ? expected : 0n) - gasFees, first.info.value.coins + fees);
    return result;
  }

  register(leaf, options) {
    return this.send(registerLeaf(leaf), options);
  }

  // The approval of `from` for its slot, as { change, proof }. `terms` overrides
  // what the owner approves, and `claim` what the message says instead.
  async approval(slotIndex, from, to, { terms = {}, claim = {} } = {}) {
    const change = { slotIndex, oldLeaf: from.leaf, newLeaf: to.leaf, expiry: this.chain.now + 1800, ...terms };
    const hash = changeHash({ globalId: this.model.globalId, registry: this.address, ...change });
    const proof = await proofCell(REGISTRY_CIRCUIT_NAMES.approval, approvalInput(from, hash), prover);
    return approveChange({ ...change, ...claim }, proof);
  }

  // A real batch proof for the next `k` waiting entries, as a message. `claim`
  // overrides what the message says about the proof.
  async batch(k, { claim = {}, receiver = this.user.address } = {}) {
    const b = this.model.nextBatch(k, receiver);
    return applyBatch({ ...b, ...claim }, await proofCell(REGISTRY_CIRCUIT_NAMES.batch, b.input, prover));
  }

  // Applies everything that waits.
  async drain() {
    const results = [];
    while (this.model.entries.length > this.model.appliedCount) {
      results.push(await this.send(await this.batch(Math.min(2, this.model.entries.length - this.model.appliedCount))));
      assert.equal(results.at(-1).exitCode, 0);
    }
    return results;
  }

  async setBalance(balance) {
    (await this.contract()).balance = balance;
  }
}

export const NO_PROOF = beginCell().storeBuffer(Buffer.alloc(96)).storeRef(beginCell().storeBuffer(Buffer.alloc(96)).endCell()).endCell();
