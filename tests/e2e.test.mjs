// Runs the real wallet against the real registry, with real proofs of all three
// circuits, in a local TON sandbox. All secrets are dummies.
// UNAUDITED EXPERIMENT, no real funds.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { Address, beginCell, Cell, contractAddress, external, fromNano, internal, toNano } from '@ton/core';
import { keyPairFromSeed } from '@ton/crypto';
import { internal as delivered } from '@ton/sandbox';
import { compileTolk } from '../scripts/lib/harness.mjs';
import { circuitInput, pubHash, toBigInt, walletCommitment } from '../scripts/lib/paa.mjs';
import { EXAMPLE_PARAMS, proofCell, RegistryModel, registerLeaf } from '../scripts/lib/registry-contract.mjs';
import { compileRegistry, dummyPolicy, MAINNET, NOW, prover, RegistrySandbox, withHighRent } from '../scripts/lib/registry-sandbox.mjs';
import { attestRequest, gasKeyRequest, payment, paymentHash, verifierKeyHash, walletData } from '../scripts/lib/wallet.mjs';
import { ensureSetup, exportVerifier, files, readJson, witness } from '../scripts/lib/zk.mjs';

const SPEND = 'poseidon_d20';
const { checkpointInterval: INTERVAL, gracePeriod: GRACE } = EXAMPLE_PARAMS;
const YEAR = 365 * 24 * 3600;
const LAST_SECOND = 2 ** 32 - 1;
const ROOT_NOT_ACCEPTED = 700;
const INVALID_PROOF = 400;
const recipient = new Address(0, Buffer.alloc(32, 0x99));
const seed = (n) => Buffer.alloc(32, n);

let registryCode, walletCode, vkHash;
before(async () => {
  registryCode = await compileRegistry();
  await ensureSetup(SPEND);
  exportVerifier(SPEND);
  walletCode = await compileTolk('contracts/wallet.tolk');
  vkHash = verifierKeyHash(readJson(files(SPEND).vkey));
});
after(() => globalThis.curve_bls12381?.terminate());

const createWorld = () => RegistrySandbox.create({ code: registryCode });

// A wallet that points to `slotIndex`. `n` makes its salt and keys different.
async function createWallet(world, n, slotIndex, balance = '10') {
  const [walletSalt, gasKey] = [seed(n), keyPairFromSeed(seed(n + 1))];
  const init = {
    code: walletCode,
    data: walletData({
      gasPublicKey: gasKey.publicKey, commitment: walletCommitment(walletSalt, slotIndex), registry: world.address,
      verifierKeyHash: vkHash, exitKeyCommitment: seed(n + 2),
    }),
  };
  const address = contractAddress(0, init);
  const wallet = {
    address, init, gasKey, walletSalt, slotIndex, gasCounter: 0,
    fund: (value) => world.user.send({ to: address, value: toNano(value), bounce: false, init }),
    balance: async () => (await world.chain.getContract(address)).balance,
    async paymentCounter() {
      const { stackReader } = await world.chain.runGetMethod(address, 'walletState');
      return stackReader.skip(3).readNumber();
    },
  };
  await wallet.fund(balance);
  return wallet;
}

// What an app downloads from an indexer for one checkpoint: it cannot be had
// from the registry, but from the public messages that the model has read.
const treeFor = ({ model }, slotIndex) => ({ root: model.root, siblings: model.siblings(slotIndex) });

const spendInput = (wallet, policy, tree, hash) => ({
  walletSalt: wallet.walletSalt, slotIndex: wallet.slotIndex, ...policy, siblings: tree.siblings, paymentHash: hash,
  pubHash: pubHash(tree.root, walletCommitment(wallet.walletSalt, wallet.slotIndex), hash),
});

const pay = (value) => payment([{ mode: 3, message: internal({ to: recipient, value: toNano(value), bounce: false }) }], toNano(value));

// A payment of `value` that the owner of `policy` approves, under this tree.
async function approve(wallet, policy, tree, { value = '1', paymentCounter = 0, validUntil = NOW + 7200 } = {}) {
  const action = pay(value);
  const hash = paymentHash({ globalId: MAINNET, wallet: wallet.address, paymentCounter, validUntil, verifierKeyHash: vkHash, action });
  const proof = await proofCell(SPEND, circuitInput('poseidon', spendInput(wallet, policy, tree, hash)), prover);
  // The layout of a payload, see docs/wallet.md.
  return beginCell().storeUint(paymentCounter, 32).storeUint(validUntil, 32).storeUint(0, 8).storeCoins(action.minBalance)
    .storeRef(action.outList).storeRef(proof).endCell();
}

const attempts = {
  // The wallet pays the gas.
  async pathA(world, wallet, tree, payload) {
    const body = gasKeyRequest({
      globalId: MAINNET, wallet: wallet.address, gasCounter: wallet.gasCounter++, validUntil: world.chain.now + 60,
      forwardValue: toNano('0.1'), root: tree.root, payload,
    }, wallet.gasKey.secretKey);
    return world.chain.sendMessage(external({ to: wallet.address, body }));
  },
  // The user pays the gas.
  async pathB(world, wallet, tree, payload) {
    const body = attestRequest({ wallet: wallet.address, root: tree.root, payload });
    return world.chain.sendMessage(delivered({ from: world.user.address, to: world.address, value: toNano('0.1'), bounce: true, body }));
  },
};

// Sends a payload and returns the exit codes in the registry and in the wallet,
// and what the recipient got.
async function spend(world, path, wallet, tree, payload) {
  const before = await wallet.balance();
  const { transactions } = await attempts[path](world, wallet, tree, payload);
  const [registry] = await world.observe(transactions);
  const last = transactions.findLast((t) => t.inMessage.info.dest.equals(wallet.address));
  const received = transactions.filter((t) => t.inMessage.info.dest.equals(recipient)).map((t) => t.inMessage.info.value.coins);
  const forwarded = last && last.inMessage.info.type === 'internal' && !last.inMessage.info.bounced;
  return {
    registry: registry.description.computePhase.exitCode,
    wallet: forwarded ? last.description.computePhase.exitCode : null,
    received,
    cost: before - await wallet.balance() - received.reduce((a, b) => a + b, 0n),
  };
}
const paid = (value) => ({ registry: 0, wallet: 0, received: [toNano(value)] });
const refusedByRegistry = { registry: ROOT_NOT_ACCEPTED, wallet: null, received: [] };
const refusedByWallet = { registry: 0, wallet: INVALID_PROOF, received: [] };
const check = ({ cost, ...result }, expected) => {
  assert.deepEqual(result, expected);
  return cost;
};
const ok = (result) => assert.equal(result.success, true, `exit code ${result.exitCode}`);

// The owner's policy is in slot 1, next to a stranger's, and is a checkpoint.
async function withPolicy(world, owner) {
  ok(await world.register(dummyPolicy(150).leaf));
  ok(await world.register(owner.leaf));
  ok(await world.send(await world.batch(2)));
  assert.ok(world.model.checkpointRoot.equals(world.model.root));
}

test('one policy controls two wallets, and one key change moves both to the new key', async () => {
  const world = await createWorld();
  const [oldKey, newKey] = [dummyPolicy(10), dummyPolicy(20)];

  // Register, wait for the batch and then for the checkpoint.
  ok(await world.register(dummyPolicy(150).leaf));
  ok(await world.send(await world.batch(1)));
  const slot = (await world.register(oldKey.leaf)).answer.body.beginParse().skip(96).loadUint(32);
  assert.equal(slot, 1);
  ok(await world.send(await world.batch(1)));
  const [first, second] = [await createWallet(world, 0x10, slot), await createWallet(world, 0x20, slot)];
  const tree = treeFor(world, slot);
  const early = await approve(first, oldKey, tree);
  check(await spend(world, 'pathB', first, tree, early), refusedByRegistry);
  world.chain.now = NOW + INTERVAL;

  // Both wallets, both paths.
  check(await spend(world, 'pathB', first, tree, early), paid('1'));
  const costA = check(await spend(world, 'pathA', second, tree, await approve(second, oldKey, tree)), paid('1'));
  check(await spend(world, 'pathA', first, tree, await approve(first, oldKey, tree, { paymentCounter: 1 })), paid('1'));
  check(await spend(world, 'pathB', second, tree, await approve(second, oldKey, tree, { paymentCounter: 1 })), paid('1'));
  console.log(`cost of path A with the real registry: ${fromNano(costA)} GRAM on top of the payment`);

  // One change in the registry. No wallet is touched.
  world.chain.now = NOW + 2 * INTERVAL;
  ok(await world.send(await world.approval(slot, oldKey, newKey)));
  ok(await world.send(await world.batch(1)));
  const newTree = treeFor(world, slot);
  assert.ok(world.model.checkpointRoot.equals(newTree.root));
  const replacedAt = world.chain.now;

  // The old key works during the grace period, under the old checkpoint only.
  const late = { paymentCounter: 2 };
  check(await spend(world, 'pathB', first, tree, await approve(first, oldKey, tree, late)), paid('1'));
  await assert.rejects(approve(second, oldKey, newTree, late), /Assert Failed/, 'the circuit has no proof for the old key');
  check(await spend(world, 'pathB', second, newTree, await approve(second, oldKey, tree, late)), refusedByWallet);
  // The new key works for both wallets at the same time.
  check(await spend(world, 'pathA', first, newTree, await approve(first, newKey, newTree, { paymentCounter: 3 })), paid('1'));
  check(await spend(world, 'pathB', second, newTree, await approve(second, newKey, newTree, late)), paid('1'));

  // After the grace period, the old key is refused for both, on both paths.
  world.chain.now = replacedAt + GRACE;
  for (const [wallet, paymentCounter] of [[first, 4], [second, 3]]) {
    const payload = await approve(wallet, oldKey, tree, { paymentCounter });
    const cost = check(await spend(world, 'pathA', wallet, tree, payload), refusedByRegistry);
    assert.ok(cost < toNano('0.003'), 'the forwarded value came back');
    check(await spend(world, 'pathB', wallet, tree, payload), refusedByRegistry);
    check(await spend(world, 'pathB', wallet, newTree, await approve(wallet, newKey, newTree, { paymentCounter })), paid('1'));
  }
  assert.deepEqual([await first.paymentCounter(), await second.paymentCounter()], [5, 4]);
});

test('a wallet that points to a slot without a policy cannot spend', async () => {
  const world = await createWorld();
  const owner = dummyPolicy(10);
  await withPolicy(world, owner);
  const [good, lost] = [await createWallet(world, 0x10, 1), await createWallet(world, 0x20, 2)];
  await assert.rejects(approve(lost, owner, treeFor(world, 2)), /Assert Failed/);
  // Neither the empty leaf nor a proof for another wallet helps.
  const tree = treeFor(world, 1);
  check(await spend(world, 'pathB', lost, tree, await approve(good, owner, tree)), refusedByWallet);
  assert.equal(await lost.paymentCounter(), 0);
  // It can spend as soon as the slot is registered.
  ok(await world.register(owner.leaf));
  world.chain.now = NOW + INTERVAL;
  await world.drain();
  const later = treeFor(world, 2);
  check(await spend(world, 'pathB', lost, later, await approve(lost, owner, later)), paid('1'));
});

test('a payment that waits behind other updates stays valid', async () => {
  const world = await createWorld();
  const owner = dummyPolicy(10);
  await withPolicy(world, owner);
  const wallet = await createWallet(world, 0x10, 1);
  const tree = treeFor(world, 1);
  const payload = await approve(wallet, owner, tree);
  for (let i = 1; i <= 3; i++) {
    world.chain.now = NOW + i * INTERVAL;
    ok(await world.register(dummyPolicy(30 + i).leaf));
    await world.drain();
  }
  assert.ok(!world.model.checkpointRoot.equals(tree.root));
  check(await spend(world, 'pathA', wallet, tree, payload), paid('1'));
});

// ------------------------------------------- what a deleted contract allows

async function deleteAccount(world, address, years) {
  withHighRent(world.chain);
  (await world.chain.getContract(address)).balance = 0n;
  world.chain.now += years * YEAR;
  const touch = async () =>
    (await world.chain.sendMessage(delivered({ from: world.user.address, to: address, value: 0n, bounce: false, body: Cell.EMPTY }))).transactions[0].endStatus;
  assert.deepEqual([await touch(), await touch()], ['frozen', 'non-existing']);
}

test('a deleted wallet comes back with its first counters, and an old payment works again', async () => {
  const world = await createWorld();
  const owner = dummyPolicy(10);
  await withPolicy(world, owner);
  const wallet = await createWallet(world, 0x10, 1);
  const tree = treeFor(world, 1);
  const payload = await approve(wallet, owner, tree, { validUntil: LAST_SECOND });
  check(await spend(world, 'pathB', wallet, tree, payload), paid('1'));
  assert.equal(await wallet.paymentCounter(), 1);

  await deleteAccount(world, wallet.address, 6);
  await wallet.fund('10');
  assert.equal(await wallet.paymentCounter(), 0);
  check(await spend(world, 'pathB', wallet, tree, payload), paid('1')); // the same bytes
});

test('a deleted registry lets a thief who knows a wallet salt spend from that wallet', async () => {
  const world = await createWorld();
  const [owner, thief] = [dummyPolicy(10), dummyPolicy(60)];
  await withPolicy(world, owner);
  const wallet = await createWallet(world, 0x10, 1);
  await assert.rejects(approve(wallet, thief, treeFor(world, 1)), /Assert Failed/, 'the salt alone is not enough');

  await deleteAccount(world, world.address, 4);
  await world.user.send({ to: world.address, value: toNano('6'), bounce: false, init: world.init });
  world.model = new RegistryModel({ params: world.params, address: world.address, globalId: MAINNET });
  for (let i = 0; i < 2; i++) ok(await world.send(registerLeaf(thief.leaf))); // slots 0 and 1
  await world.drain();
  const tree = treeFor(world, 1);
  const validUntil = LAST_SECOND;
  await wallet.fund('1'); // the higher rent of this test has used up some of its balance
  check(await spend(world, 'pathB', wallet, tree, await approve(wallet, thief, tree, { validUntil })), paid('1'));
  await assert.rejects(approve(wallet, owner, tree, { validUntil }), /Assert Failed/, 'and the owner cannot');
});
