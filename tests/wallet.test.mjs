// Runs contracts/wallet.tolk with real proofs in a local TON sandbox.
// All keys and salts are dummies. UNAUDITED EXPERIMENT, no real funds.
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { after, before, test } from 'node:test';
import {
  Address, beginCell, Cell, contractAddress, Dictionary, external, fromNano, internal, SendMode, storeOutList, toNano,
} from '@ton/core';
import { keyPairFromSeed } from '@ton/crypto';
import { Blockchain, internal as delivered } from '@ton/sandbox';
import { compileTolk, compressProof } from '../scripts/lib/harness.mjs';
import { dummySpend, pubHash, toBigInt, walletCommitment } from '../scripts/lib/paa.mjs';
import {
  attestedSpend, attestRequest, gasKeyChange, gasKeyRequest, gasRequestHash, OP_EXIT, payment, paymentHash, spendPayload,
  verifierKeyHash, walletData,
} from '../scripts/lib/wallet.mjs';
import { CIRCUITS, ensureSetup, exportVerifier, files, prove, RAPIDSNARK, readJson, verify, witness } from '../scripts/lib/zk.mjs';

const EXIT = {
  invalidPoint: 258, invalidProof: 400, notFromRegistry: 401, attestationTooOld: 402, paymentExpired: 403,
  wrongPaymentCounter: 404, invalidActionList: 405, tooManyActions: 406, ignoreErrorsRequired: 407,
  unsupportedSendMode: 408, groth16Disabled: 409, exitNotImplemented: 410, wrongGasCounter: 411,
  invalidGasSignature: 412, balanceBelowReserve: 413, forwardValueTooHigh: 414, unsupportedProofSystem: 415,
  gasRequestExpired: 416, balanceBelowApproved: 417, cellUnderflow: 9, invalidOpcode: 63, outOfGas: -14,
};
const ROOT_NOT_RECENT = 700; // of the mock registry

const circuit = 'poseidon_d20';
const spend = dummySpend(CIRCUITS[circuit].hash, CIRCUITS[circuit].depth);
const count = (first) => Buffer.from(Array.from({ length: 32 }, (_, i) => (first + i) % 256));
const otherRecentRoot = Buffer.alloc(32, 0x11);
const gasKey = keyPairFromSeed(count(0x01));
const newGasKey = keyPairFromSeed(count(0x02));
const NOW = 1_800_000_000;
const VALID_UNTIL = NOW + 3600;
const MAINNET = -239;
const MIN_RESERVE = toNano('0.1');
const recipient = new Address(0, Buffer.alloc(32, 0x77));
const jettonWallet = new Address(0, Buffer.alloc(32, 0x88));

let walletCode, registryCode, vkHash;

before(async () => {
  await ensureSetup(circuit);
  exportVerifier(circuit);
  walletCode = await compileTolk('contracts/wallet.tolk');
  registryCode = await compileTolk('tests/contracts/mock-registry.tolk');
  vkHash = verifierKeyHash(readJson(files(circuit).vkey));
});
after(() => globalThis.curve_bls12381?.terminate());

// ---------------------------------------------------------------- helpers

function configWithGlobalId(config, globalId) {
  const dict = config.beginParse().loadDictDirect(Dictionary.Keys.Int(32), Dictionary.Values.Cell());
  dict.set(19, beginCell().storeInt(globalId, 32).endCell());
  return beginCell().storeDictDirect(dict).endCell();
}

// A fresh chain with a mock registry and a wallet. The same options always give
// the same wallet address, so one proof can be used in several tests.
async function createWorld({ balance = '5', deploy = true, globalId = MAINNET, code = walletCode, ...options } = {}) {
  const chain = await Blockchain.create();
  if (globalId !== MAINNET) chain.setConfig(configWithGlobalId(chain.config, globalId));
  chain.now = NOW;
  const relayer = await chain.treasury('relayer');

  const roots = Dictionary.empty(Dictionary.Keys.BigUint(256), Dictionary.Values.Bool());
  roots.set(toBigInt(spend.root), true).set(toBigInt(otherRecentRoot), true);
  const registryInit = { code: registryCode, data: beginCell().storeDict(roots).endCell() };
  const registry = contractAddress(0, registryInit);
  await relayer.send({ to: registry, value: toNano('1'), init: registryInit });

  const init = {
    code,
    data: walletData({
      gasPublicKey: gasKey.publicKey, commitment: spend.commitment, registry, verifierKeyHash: vkHash,
      exitKeyCommitment: count(0x33), ...options,
    }),
  };
  const wallet = contractAddress(0, init);
  await relayer.send({ to: wallet, value: toNano(balance), bounce: false, init: deploy ? init : undefined });

  const world = {
    chain, relayer, registry, wallet, init, globalId,
    account: () => chain.getContract(wallet),
    data: async () => (await chain.getContract(wallet)).accountState.state.data,
    balance: async () => (await chain.getContract(wallet)).balance,
    async state() {
      const s = (await chain.runGetMethod(wallet, 'walletState')).stackReader;
      return {
        formatVersion: s.readNumber(), groth16Disabled: s.readBoolean(), gasCounter: s.readNumber(),
        paymentCounter: s.readNumber(), proofSystemId: s.readNumber(), gasPublicKey: s.readBigNumber(),
        walletCommitment: s.readBigNumber(), registry: s.readAddress(), verifierKeyHash: s.readBigNumber(),
        exitKeyCommitment: s.readBigNumber(), exitCounter: s.readNumber(),
      };
    },
    // Path B: the relayer pays and the registry forwards.
    async pathB(payload, { root = spend.root, value = '0.2' } = {}) {
      const body = attestRequest({ wallet, root, payload });
      return outcome(world, await relayer.send({ to: registry, value: toNano(value), body }));
    },
    // Any message straight to the wallet; `from` can be any address.
    async direct(body, { from = relayer.address, value = '0.2', bounce = true, bounced = false } = {}) {
      return outcome(world, await chain.sendMessage(delivered({ from, to: wallet, value: toNano(value), bounce, bounced, body })));
    },
    // Path A.
    request(payload, changes = {}) {
      const { key = gasKey, ...fields } = changes;
      return gasKeyRequest({
        globalId, wallet, gasCounter: 0, validUntil: VALID_UNTIL, forwardValue: toNano('0.1'),
        root: spend.root, payload, ...fields,
      }, key.secretKey);
    },
    async external(body, withInit) {
      return outcome(world, await chain.sendMessage(external({ to: wallet, body, init: withInit })));
    },
  };
  return world;
}

function outcome({ wallet, registry }, { transactions }) {
  const at = (address) => transactions.filter((t) => t.inMessage?.info.dest?.equals(address));
  const describe = (tx) => ({
    tx,
    exitCode: tx.description.computePhase.exitCode,
    gas: tx.description.computePhase.gasUsed,
    actionCode: tx.description.actionPhase?.resultCode,
    skipped: tx.description.actionPhase?.skippedActions,
    sent: [...tx.outMessages.values()],
  });
  const all = at(wallet).map(describe);
  return { ...all.at(-1), all, registry: at(registry).map(describe) };
}

const pay = (value, { to = recipient, body, mode = SendMode.PAY_GAS_SEPARATELY | SendMode.IGNORE_ERRORS, src, init } = {}) => {
  const message = internal({ to, value: toNano(value), bounce: false, body, init });
  if (src) message.info.src = src;
  return { mode, message };
};

// Most tests switch the balance check off; the ones about minBalance pass a value.
const unchecked = (messages) => payment(messages, 0n);
const transfer = () => unchecked([pay('1')]);

// Real proofs, each created once. `terms` is what the owner approves.
const proofs = new Map();
async function proveFor(world, { action, paymentCounter = 0, validUntil = VALID_UNTIL, verifierKeyHash = vkHash }) {
  const hash = paymentHash({
    globalId: world.globalId, wallet: world.wallet, paymentCounter, validUntil, verifierKeyHash, action,
  });
  const key = hash.toString('hex');
  if (!proofs.has(key)) {
    await witness(circuit, { ...spend, paymentHash: hash, pubHash: pubHash(spend.root, spend.commitment, hash) });
    prove(circuit, existsSync(RAPIDSNARK) ? 'rapidsnark' : 'snarkjs');
    assert.equal(await verify(circuit), true);
    proofs.set(key, await compressProof(readJson(files(circuit).proof), readJson(files(circuit).publicSignals)));
  }
  return proofs.get(key);
}
async function approved(world, terms) {
  const full = { paymentCounter: 0, validUntil: VALID_UNTIL, ...terms };
  return spendPayload(full, await proveFor(world, full));
}
// A well-formed proof of something else. It passes every check on the points.
async function withUnrelatedProof(world, terms) {
  const points = await proveFor(world, { action: transfer() });
  return spendPayload({ paymentCounter: 0, validUntil: VALID_UNTIL, ...terms }, points);
}

// Runs `attempt` and checks that the wallet refuses it with `exitCode`, sends
// nothing (except a bounce) and keeps its stored data bit for bit.
async function assertRejected(world, exitCode, attempt) {
  const data = await world.data();
  const balance = await world.balance();
  const result = await attempt();
  assert.equal(result.exitCode, exitCode);
  assert.ok(result.sent.every((m) => m.info.bounced), 'no message except a bounce');
  assert.ok((await world.data()).equals(data), 'stored data is unchanged');
  assert.ok(await world.balance() >= balance, 'the sender pays, not the wallet');
}

// An external message that is not accepted: no transaction, no fee, no change.
async function assertNotAccepted(world, exitCode, body) {
  const { data, balance } = { data: await world.data(), balance: await world.balance() };
  await assert.rejects(world.external(body), (e) => {
    assert.equal(e.exitCode, exitCode);
    return true;
  });
  assert.ok((await world.data()).equals(data));
  assert.equal(await world.balance(), balance);
}

async function assertPaid(world, result, expected) {
  assert.equal(result.exitCode, 0);
  assert.equal(result.actionCode, 0);
  assert.equal(result.skipped, 0);
  assert.deepEqual(
    result.sent.map((m) => ({ to: m.info.dest.toString(), value: m.info.value.coins, body: m.body.hash().toString('hex') })),
    expected.map(({ to = recipient, value, body = Cell.EMPTY }) => ({
      to: to.toString(), value: toNano(value), body: body.hash().toString('hex'),
    })),
  );
}

const report = (what, result) => console.log(`gas, ${what}: ${result.all.map((t) => t.gas).join(' + ')} in the wallet`);

// ------------------------------------------------------------------ setup

test('a new wallet reports its initial data, and the verifier key hash matches the code', async () => {
  const world = await createWorld();
  assert.deepEqual({ ...await world.state(), registry: null }, {
    formatVersion: 0, groth16Disabled: false, gasCounter: 0, paymentCounter: 0, proofSystemId: 0,
    gasPublicKey: toBigInt(gasKey.publicKey), walletCommitment: toBigInt(spend.commitment), registry: null,
    verifierKeyHash: toBigInt(vkHash), exitKeyCommitment: toBigInt(count(0x33)), exitCounter: 0,
  });
  assert.ok((await world.state()).registry.equals(world.registry));
  const { stackReader } = await world.chain.runGetMethod(world.wallet, 'embeddedVerifierKeyHash');
  assert.equal(stackReader.readBigNumber(), toBigInt(vkHash));
});

test('the hash test vectors in docs/wallet.md are up to date', () => {
  const common = { globalId: MAINNET, wallet: new Address(0, count(0x90)), validUntil: NOW };
  const spendTerms = { ...common, paymentCounter: 5, verifierKeyHash: count(0x10) };
  const line = (label, value) => `${label.padEnd(30)}${value.toString('hex')}`;
  const vectors = [
    line('paymentHash, payment', paymentHash({ ...spendTerms, action: payment([], toNano('1')) })),
    line('paymentHash, gas-key change', paymentHash({ ...spendTerms, action: gasKeyChange(count(0x50)) })),
    line('hash signed by the gas key', gasRequestHash({
      ...common, gasCounter: 7, forwardValue: toNano('0.1'), root: count(0x30), payload: Cell.EMPTY,
    })),
  ].join('\n');
  const doc = readFileSync(new URL('../docs/wallet.md', import.meta.url), 'utf8');
  assert.ok(doc.includes(`\`\`\`\n${vectors}\n\`\`\``), `docs/wallet.md must contain:\n${vectors}`);
});

// ---------------------------------------------- path B and accepted payments

test('path B: a relayer delivers a TON transfer and pays the gas', async () => {
  const world = await createWorld();
  const before = await world.balance();
  const result = await world.pathB(await approved(world, { action: transfer() }));
  await assertPaid(world, result, [{ value: '1' }]);
  const { paymentCounter, gasCounter } = await world.state();
  assert.deepEqual({ paymentCounter, gasCounter }, { paymentCounter: 1, gasCounter: 0 });
  // The attached value covers gas and fees, so the wallet loses at most the payment.
  assert.ok(await world.balance() >= before - toNano('1'));
  report('path B, one transfer', result);
});

test('a payment can carry a body, such as a jetton transfer', async () => {
  const world = await createWorld();
  const body = beginCell()
    .storeUint(0x0f8a7ea5, 32).storeUint(7, 64).storeCoins(1234n).storeAddress(recipient)
    .storeAddress(world.wallet).storeBit(0).storeCoins(0).storeBit(0).endCell();
  const action = unchecked([pay('0.05', { to: jettonWallet, body })]);
  const result = await world.pathB(await approved(world, { action }));
  await assertPaid(world, result, [{ to: jettonWallet, value: '0.05', body }]);
  report('path B, one jetton transfer', result);
});

test('a payment can hold several actions, including a deployment', async () => {
  const world = await createWorld();
  const init = { code: registryCode, data: beginCell().storeBit(0).endCell() };
  const deployed = contractAddress(0, init);
  const action = unchecked([pay('0.1'), pay('0.2', { to: jettonWallet }), pay('0.3', { to: deployed, init })]);
  const result = await world.pathB(await approved(world, { action }));
  await assertPaid(world, result, [{ value: '0.1' }, { to: jettonWallet, value: '0.2' }, { to: deployed, value: '0.3' }]);
  assert.equal((await world.chain.getContract(deployed)).accountState.type, 'active');
  report('path B, three actions', result);
});

test('path A pays 255 actions, the maximum', async () => {
  const world = await createWorld();
  const action = unchecked(Array.from({ length: 255 }, () => pay('0.001')));
  const payload = await approved(world, { action });
  const result = await world.external(world.request(payload, { forwardValue: toNano('0.5') }));
  await assertPaid(world, result, Array(255).fill({ value: '0.001' }));
  report('path A, 255 actions', result);
});

test('an empty action list sends nothing and cancels other approvals for its counter', async () => {
  const world = await createWorld();
  const result = await world.pathB(await approved(world, { action: unchecked([]) }));
  await assertPaid(world, result, []);
  assert.equal((await world.state()).paymentCounter, 1);
  const older = await approved(world, { action: transfer() });
  await assertRejected(world, EXIT.wrongPaymentCounter, () => world.pathB(older));
});

test('a transfer that cannot be sent is skipped and uses up the payment counter', async () => {
  const world = await createWorld({ balance: '0.5' });
  const result = await world.pathB(await approved(world, { action: transfer() }));
  assert.deepEqual([result.exitCode, result.actionCode, result.skipped, result.sent.length], [0, 0, 1, 0]);
  assert.equal((await world.state()).paymentCounter, 1);
});

test('a malformed message is skipped too, and the other actions are sent', async () => {
  const world = await createWorld();
  const action = unchecked([pay('0.1'), pay('0.1', { src: recipient }), pay('0.3')]); // a false source address
  const result = await world.pathB(await approved(world, { action }));
  assert.deepEqual([result.exitCode, result.actionCode, result.skipped], [0, 0, 1]);
  assert.deepEqual(result.sent.map((m) => m.info.value.coins), [toNano('0.1'), toNano('0.3')]);
  assert.equal((await world.state()).paymentCounter, 1);
});

test('a message cell that cannot be read is skipped too', async () => {
  const world = await createWorld();
  const action = unchecked([pay('0.1'), pay('0.1')]);
  // The last entry of the list gets an empty cell in the place of its message.
  const s = action.outList.beginParse();
  action.outList = beginCell().storeRef(s.loadRef()).storeBits(s.loadBits(40)).storeRef(Cell.EMPTY).endCell();
  const result = await world.pathB(await approved(world, { action }));
  assert.deepEqual([result.exitCode, result.actionCode, result.skipped, result.sent.length], [0, 0, 1, 1]);
  assert.equal((await world.state()).paymentCounter, 1);
});

test('a payment waits until the balance reaches the approved minimum', async () => {
  const world = await createWorld();
  const payload = await approved(world, { action: payment([pay('1')], toNano('6')) });
  const body = attestedSpend({ checkedAt: NOW, root: spend.root, payload });
  // The value that arrives with the message counts, down to the last nanoGRAM.
  const missing = toNano('6') - await world.balance();
  const deliver = (value) => world.direct(body, { from: world.registry, bounce: false, value: fromNano(value) });
  await assertRejected(world, EXIT.balanceBelowApproved, () => deliver(missing - 1n));
  const other = await createWorld();
  assert.equal(await other.balance(), toNano('6') - missing);
  await assertPaid(other, await other.direct(body, { from: other.registry, bounce: false, value: fromNano(missing) }), [{ value: '1' }]);
});

test('the minimum balance is bound to the proof', async () => {
  const world = await createWorld();
  const lowered = spendPayload({ paymentCounter: 0, validUntil: VALID_UNTIL, action: payment([pay('1')], 0n) },
    await proveFor(world, { action: payment([pay('1')], toNano('6')) }));
  await assertRejected(world, EXIT.invalidProof, () => world.pathB(lowered));
});

test('a stranger cannot split a payment while the forwarded value of path A is on its way', async () => {
  const world = await createWorld({ balance: '1.8' });
  const action = payment([pay('0.4'), pay('1', { to: jettonWallet })], toNano('1.5'));
  const payload = await approved(world, { action });
  const run = async (message) => world.chain.sendMessageIter(message, { allowParallel: true });
  const rest = async (iterator) => {
    const transactions = [];
    for await (const tx of iterator) transactions.push(tx);
    return outcome(world, { transactions });
  };
  const owner = await run(external({ to: world.wallet, body: world.request(payload, { forwardValue: toNano('0.5') }) }));
  await owner.next(); // the wallet has sent 0.5 GRAM to the registry
  assert.ok(await world.balance() < toNano('1.4'));
  const stranger = await rest(await run(delivered({
    from: world.relayer.address, to: world.registry, value: toNano('0.03'),
    body: attestRequest({ wallet: world.wallet, root: spend.root, payload }),
  })));
  assert.deepEqual([stranger.exitCode, stranger.sent.length], [EXIT.balanceBelowApproved, 0]);
  await assertPaid(world, await rest(owner), [{ value: '0.4' }, { to: jettonWallet, value: '1' }]);
});

// ----------------------------------------------------------------- path A

test('path A: the first external message deploys a funded wallet and pays', async () => {
  const world = await createWorld({ deploy: false });
  assert.equal((await world.account()).accountState.type, 'uninit');
  const payload = await approved(world, { action: transfer() });
  const result = await world.external(world.request(payload), world.init);
  assert.equal(result.all.length, 2);
  assert.ok(result.all[0].gas < 10_000n, 'the whole first transaction fits in the gas credit');
  await assertPaid(world, result, [{ value: '1' }]);
  const { paymentCounter, gasCounter } = await world.state();
  assert.deepEqual({ paymentCounter, gasCounter }, { paymentCounter: 1, gasCounter: 1 });
  report('path A, one transfer', result);
  console.log(`cost of path A, one transfer: ${fromNano(toNano('4') - await world.balance())} GRAM on top of the payment`);
});

test('path A: an external message cannot be replayed', async () => {
  const world = await createWorld();
  const body = world.request(await approved(world, { action: transfer() }));
  await world.external(body);
  await assertNotAccepted(world, EXIT.wrongGasCounter, body);
});

test('path A: a failing proof costs bounded gas, cannot be replayed and does not block the owner', async () => {
  const world = await createWorld();
  const before = await world.balance();
  const junk = await withUnrelatedProof(world, { action: unchecked([pay('2')]) });
  const body = world.request(junk);
  const result = await world.external(body);
  assert.deepEqual([result.all[0].exitCode, result.exitCode], [0, EXIT.invalidProof]);
  const { paymentCounter, gasCounter } = await world.state();
  assert.deepEqual({ paymentCounter, gasCounter }, { paymentCounter: 0, gasCounter: 1 });
  const cost = before - await world.balance();
  assert.ok(cost < toNano('0.02'), `cost ${fromNano(cost)}`);
  console.log(`cost of path A with an invalid proof: ${fromNano(cost)} GRAM`);
  await assertNotAccepted(world, EXIT.wrongGasCounter, body);
  await assertPaid(world, await world.pathB(await approved(world, { action: transfer() })), [{ value: '1' }]);
});

test('path A: the gas counter is committed before the steps that follow it', async () => {
  // No known input makes the code after the commit throw, so this copy of the
  // wallet has a failure built in. The next test covers a send that fails.
  const commit = 'commitContractDataAndActions();\n';
  const code = await compileTolk('contracts/wallet.tolk', (source, path) => {
    if (path !== 'contracts/wallet.tolk') return source;
    assert.equal(source.split(commit).length, 2);
    return source.replace(commit, `${commit}    assert (storage.gasCounter == 0) throw 999;\n`);
  });
  const world = await createWorld({ code });
  const body = world.request(await withUnrelatedProof(world, { action: transfer() }));
  const result = await world.external(body);
  assert.deepEqual([result.exitCode, result.sent.length], [999, 0]);
  assert.equal((await world.state()).gasCounter, 1);
  await assertNotAccepted(world, EXIT.wrongGasCounter, body);
});

test('path A: a forward that cannot be sent still uses up the gas counter', async () => {
  const world = await createWorld();
  // 1 nanoGRAM does not cover the forwarding fee.
  const body = world.request(await withUnrelatedProof(world, { action: transfer() }), { forwardValue: 1n });
  const result = await world.external(body);
  assert.deepEqual([result.exitCode, result.actionCode, result.skipped, result.sent.length], [0, 0, 1, 0]);
  assert.equal((await world.state()).gasCounter, 1);
  await assertNotAccepted(world, EXIT.wrongGasCounter, body);
});

test('path A: the forwarded value comes back if the registry does not know the root', async () => {
  const world = await createWorld();
  const before = await world.balance();
  const payload = await approved(world, { action: transfer() });
  const result = await world.external(world.request(payload, { root: Buffer.alloc(32, 0x99) }));
  assert.equal(result.registry[0].exitCode, ROOT_NOT_RECENT);
  assert.equal(result.tx.inMessage.info.bounced, true);
  assert.deepEqual([result.exitCode, result.sent.length], [0, 0]);
  assert.equal((await world.state()).paymentCounter, 0);
  assert.ok(before - await world.balance() < toNano('0.01'));
});

test('path A: a stolen gas key cannot take the balance below the reserve or stop path B', async () => {
  const world = await createWorld({ balance: '0.35' });
  const junk = await withUnrelatedProof(world, { action: unchecked([pay('0')]) });
  let gasCounter = 0;
  const attack = () => world.request(junk, { gasCounter, forwardValue: toNano('0.05') });
  for (; await world.balance() >= MIN_RESERVE + toNano('0.052'); gasCounter++) {
    assert.equal((await world.external(attack())).exitCode, EXIT.invalidProof);
  }
  assert.ok(gasCounter > 5);
  await assertNotAccepted(world, EXIT.balanceBelowReserve, attack());
  assert.ok(await world.balance() >= MIN_RESERVE);
  const change = await world.pathB(await approved(world, { action: gasKeyChange(newGasKey.publicKey) }));
  assert.equal(change.exitCode, 0);
  assert.equal((await world.state()).gasPublicKey, toBigInt(newGasKey.publicKey));
});

test('path A: the reserve holds even when all of the forwarded value is lost', async () => {
  // The registry address has no contract here, and the balance is just enough.
  const world = await createWorld({ balance: '0.602', registry: recipient });
  const junk = await withUnrelatedProof(world, { action: transfer() });
  const body = world.request(junk, { forwardValue: toNano('0.5') });
  const snapshot = world.chain.snapshot();
  const before = await world.balance();
  const [first] = (await world.external(body)).all;
  assert.equal(first.sent.length, 1);
  assert.ok(first.sent[0].info.value.coins < toNano('0.5'), 'the forwarding fee comes out of the forwarded value');
  assert.ok(before - toNano('0.5') - first.tx.totalFees.coins >= MIN_RESERVE);

  // With reserve + value + import fee, only the gas is missing.
  await world.chain.loadFrom(snapshot);
  const { gasFees } = first.tx.description.computePhase;
  const importFee = first.tx.totalFees.coins - gasFees - first.tx.description.actionPhase.totalActionFees;
  assert.ok(importFee > 0n);
  (await world.account()).balance = MIN_RESERVE + toNano('0.5') + importFee + gasFees;
  await assertNotAccepted(world, EXIT.balanceBelowReserve, body);
});

test('path A: the reserve counts the higher gas price of the masterchain', async () => {
  const { chain, relayer, init } = await createWorld();
  const wallet = contractAddress(-1, init);
  const body = gasKeyRequest({
    globalId: MAINNET, wallet, gasCounter: 0, validUntil: VALID_UNTIL, forwardValue: 0n, root: spend.root, payload: Cell.EMPTY,
  }, gasKey.secretKey);
  const send = () => chain.sendMessage(external({ to: wallet, body }));
  await relayer.send({ to: wallet, value: toNano('0.2'), bounce: false, init });
  await assert.rejects(send(), (e) => e.exitCode === EXIT.balanceBelowReserve);
  await relayer.send({ to: wallet, value: toNano('0.2'), bounce: false });
  await send();
  assert.ok((await chain.getContract(wallet)).balance >= MIN_RESERVE);
});

for (const [what, exitCode, changes] of [
  ['an expired request', EXIT.gasRequestExpired, { validUntil: NOW }],
  ['a gas counter from the future', EXIT.wrongGasCounter, { gasCounter: 1 }],
  ['a signature by another key', EXIT.invalidGasSignature, { key: newGasKey }],
  ['a signature for another network', EXIT.invalidGasSignature, { globalId: -3 }],
  ['a signature for another wallet', EXIT.invalidGasSignature, { wallet: recipient }],
  ['a forwarded value above the limit', EXIT.forwardValueTooHigh, { forwardValue: toNano('0.5') + 1n }],
]) {
  test(`path A does not accept ${what}`, async () => {
    const world = await createWorld();
    const payload = await approved(world, { action: transfer() });
    await assertNotAccepted(world, exitCode, world.request(payload, changes));
  });
}

test('path A does not accept a request whose signed content was changed', async () => {
  const world = await createWorld();
  const payload = await approved(world, { action: transfer() });
  const s = world.request(payload).beginParse();
  const prefix = s.loadBits(32 + 512);
  const [gasCounter, validUntil, forwardValue, root] = [s.loadUint(32), s.loadUint(32), s.loadCoins(), s.loadBuffer(32)];
  const rebuild = (c = {}) => beginCell().storeBits(prefix).storeUint(c.gasCounter ?? gasCounter, 32)
    .storeUint(c.validUntil ?? validUntil, 32).storeCoins(c.forwardValue ?? forwardValue)
    .storeBuffer(c.root ?? root).storeRef(c.payload ?? payload).endCell();
  assert.ok(rebuild().equals(world.request(payload)));
  const otherProof = spendPayload({ paymentCounter: 0, validUntil: VALID_UNTIL, action: transfer() },
    await proveFor(world, { action: gasKeyChange(newGasKey.publicKey) }));
  for (const change of [
    { validUntil: validUntil + 1 }, { forwardValue: forwardValue + 1n }, { root: otherRecentRoot }, { payload: otherProof },
  ]) {
    await assertNotAccepted(world, EXIT.invalidGasSignature, rebuild(change));
  }
  // After the request is used, its signature is not valid for the next counter.
  await world.external(rebuild());
  assert.equal((await world.state()).gasCounter, 1);
  await assertNotAccepted(world, EXIT.invalidGasSignature, rebuild({ gasCounter: 1 }));
});

test('path A does not accept an unknown opcode or a truncated request', async () => {
  const world = await createWorld();
  await assertNotAccepted(world, EXIT.invalidOpcode, beginCell().storeUint(0x7369676e, 32).storeUint(0, 512).endCell());
  await assertNotAccepted(world, EXIT.cellUnderflow, beginCell().storeUint(0x50414133, 32).endCell());
});

// ------------------------------------------------------------- key change

test('a proof replaces the gas key, and the old key stops working', async () => {
  const world = await createWorld();
  const change = await world.pathB(await approved(world, { action: gasKeyChange(newGasKey.publicKey) }));
  assert.deepEqual([change.exitCode, change.sent.length], [0, 0]);
  report('path B, gas-key change', change);
  const state = await world.state();
  assert.equal(state.gasPublicKey, toBigInt(newGasKey.publicKey));
  assert.deepEqual([state.paymentCounter, state.gasCounter], [1, 0]);

  const payload = await approved(world, { action: transfer(), paymentCounter: 1 });
  await assertNotAccepted(world, EXIT.invalidGasSignature, world.request(payload));
  await assertPaid(world, await world.external(world.request(payload, { key: newGasKey })), [{ value: '1' }]);
  assert.equal((await world.state()).paymentCounter, 2);
});

test('a gas-key change keeps the gas counter', async () => {
  const world = await createWorld();
  await world.external(world.request(await withUnrelatedProof(world, { action: unchecked([pay('2')]) })));
  await world.pathB(await approved(world, { action: gasKeyChange(newGasKey.publicKey) }));
  const { gasPublicKey, gasCounter } = await world.state();
  assert.deepEqual([gasPublicKey, gasCounter], [toBigInt(newGasKey.publicKey), 1]);
});

test('a gas-key change needs a proof for exactly that key', async () => {
  const world = await createWorld();
  const points = await proveFor(world, { action: gasKeyChange(newGasKey.publicKey) });
  const forged = spendPayload({ paymentCounter: 0, validUntil: VALID_UNTIL, action: gasKeyChange(count(0x55)) }, points);
  await assertRejected(world, EXIT.invalidProof, () => world.pathB(forged));
});

// ----------------------------------------------------- rejected attestations

test('an approved payment is refused unless it comes from the registry address', async () => {
  const world = await createWorld();
  const payload = await approved(world, { action: transfer() });
  const body = attestedSpend({ checkedAt: NOW, root: spend.root, payload });
  await assertRejected(world, EXIT.notFromRegistry, () => world.direct(body));
  const sameHashOtherWorkchain = new Address(-1, world.registry.hash);
  await assertRejected(world, EXIT.notFromRegistry, () => world.direct(body, { from: sameHashOtherWorkchain }));
  await assertRejected(world, EXIT.notFromRegistry, () => world.direct(body, { from: world.wallet, bounce: false }));
  // The same message from the registry address is fine, so only the sender was wrong.
  assert.equal((await world.direct(body, { from: world.registry })).exitCode, 0);
});

test('the registry check must be recent', async () => {
  const world = await createWorld();
  const payload = await approved(world, { action: transfer() });
  const at = (checkedAt) => () =>
    world.direct(attestedSpend({ checkedAt, root: spend.root, payload }), { from: world.registry, bounce: false });
  await assertRejected(world, EXIT.attestationTooOld, at(NOW - 601));
  assert.equal((await at(NOW - 600)()).exitCode, 0);
});

test('a used proof cannot be used again', async () => {
  const world = await createWorld();
  const action = transfer();
  const payload = await approved(world, { action });
  await world.pathB(payload);
  await assertRejected(world, EXIT.wrongPaymentCounter, () => world.pathB(payload));
  // Claiming the current counter does not help: the proof is for counter 0.
  const renumbered = await withUnrelatedProof(world, { action, paymentCounter: 1 });
  await assertRejected(world, EXIT.invalidProof, () => world.pathB(renumbered));
});

test('a proof is bound to the wallet', async () => {
  const world = await createWorld();
  const payload = await approved(world, { action: transfer() });
  // Another wallet of the same owner, and one that differs only in its gas key.
  for (const options of [
    { commitment: walletCommitment(count(0x99), spend.slotIndex) },
    { gasPublicKey: newGasKey.publicKey },
  ]) {
    const other = await createWorld(options);
    assert.ok(!other.wallet.equals(world.wallet));
    await assertRejected(other, EXIT.invalidProof, () => other.pathB(payload));
  }
});

test('a payment with a later counter is refused', async () => {
  const world = await createWorld();
  const payload = await approved(world, { action: transfer(), paymentCounter: 1 });
  await assertRejected(world, EXIT.wrongPaymentCounter, () => world.pathB(payload));
});

test('a proof is bound to the verifier key hash that the wallet stores', async () => {
  const stored = count(0x44); // not the hash of the key in the code
  const world = await createWorld({ verifierKeyHash: stored });
  const overEmbedded = await approved(world, { action: transfer() });
  await assertRejected(world, EXIT.invalidProof, () => world.pathB(overEmbedded));
  const overStored = await approved(world, { action: transfer(), verifierKeyHash: stored });
  await assertPaid(world, await world.pathB(overStored), [{ value: '1' }]);
});

test('a proof is bound to the network', async () => {
  const world = await createWorld();
  const payload = await approved(world, { action: transfer() });
  const testnet = await createWorld({ globalId: -3 });
  assert.ok(testnet.wallet.equals(world.wallet), 'same address on both networks');
  await assertRejected(testnet, EXIT.invalidProof, () => testnet.pathB(payload));
});

test('a proof is bound to the action list, the expiry time and the root', async () => {
  const world = await createWorld();
  const action = transfer();
  const otherActions = await withUnrelatedProof(world, { action: unchecked([pay('1.1')]) });
  await assertRejected(world, EXIT.invalidProof, () => world.pathB(otherActions));
  const laterExpiry = await withUnrelatedProof(world, { action, validUntil: VALID_UNTIL + 1 });
  await assertRejected(world, EXIT.invalidProof, () => world.pathB(laterExpiry));
  const payload = await approved(world, { action });
  await assertRejected(world, EXIT.invalidProof, () => world.pathB(payload, { root: otherRecentRoot }));
  // Nothing above has blocked the wallet.
  await assertPaid(world, await world.pathB(payload), [{ value: '1' }]);
});

test('an expired payment is refused', async () => {
  const world = await createWorld();
  const payload = await approved(world, { action: transfer() });
  world.chain.now = VALID_UNTIL;
  await assertRejected(world, EXIT.paymentExpired, () => world.pathB(payload));
  const earlier = await createWorld();
  earlier.chain.now = VALID_UNTIL - 1;
  assert.equal((await earlier.pathB(payload)).exitCode, 0);
});

test('too little attached value stops the check without a change', async () => {
  const world = await createWorld();
  const payload = await approved(world, { action: transfer() });
  await assertRejected(world, EXIT.outOfGas, () => world.pathB(payload, { value: '0.006' }));
  assert.equal((await world.pathB(payload)).exitCode, 0);
});

test('the wallet does not pay for gas, even when the proof is valid', async () => {
  const world = await createWorld();
  const payload = await approved(world, { action: transfer() });
  const body = attestedSpend({ checkedAt: NOW, root: spend.root, payload });
  const deliver = (value) => world.direct(body, { from: world.registry, bounce: false, value: fromNano(value) });
  const snapshot = world.chain.snapshot();
  const { tx } = await deliver(toNano('0.2'));
  const { gasFees } = tx.description.computePhase;
  await world.chain.loadFrom(snapshot);
  // The gas runs out in the last few instructions, long after the proof check.
  await assertRejected(world, EXIT.outOfGas, () => deliver(gasFees - 1000n));
  assert.equal((await deliver(gasFees)).exitCode, 0);
});

test('malformed proofs and payloads are refused', async () => {
  const world = await createWorld();
  const points = await proveFor(world, { action: transfer() });
  const terms = { paymentCounter: 0, validUntil: VALID_UNTIL, action: transfer() };
  const zero = spendPayload(terms, { ...points, pi_a: Buffer.alloc(48) });
  await assertRejected(world, EXIT.invalidPoint, () => world.pathB(zero));
  await assertRejected(world, EXIT.cellUnderflow, () => world.pathB(Cell.EMPTY));
  const unknownKind = beginCell().storeUint(0, 32).storeUint(VALID_UNTIL, 32).storeUint(2, 8).endCell();
  await assertRejected(world, EXIT.invalidOpcode, () => world.pathB(unknownKind));
});

// ------------------------------------------------------------ action lists

// These lists are refused before the proof is looked at.
const raw = (...actions) => ({ minBalance: 0n, outList: beginCell().store(storeOutList(actions)).endCell() });
const listOf = (...items) => unchecked(items);
const sendAction = { type: 'sendMsg', mode: 3, outMsg: pay('1').message };
const entry = (build) => ({ minBalance: 0n, outList: build(beginCell()).endCell() });
const sendEntry = (b, previous = Cell.EMPTY) =>
  b.storeRef(previous).storeUint(0x0ec3c86d, 32).storeUint(3, 8).storeRef(Cell.EMPTY);
const exoticEntry = { // a library cell in the place of a list
  minBalance: 0n,
  outList: beginCell().storeUint(2, 8).storeBuffer(count(0)).endCell({ exotic: true }),
};
for (const [what, exitCode, action] of [
  ['a set-code action', EXIT.invalidActionList, () => raw({ type: 'setCode', newCode: Cell.EMPTY })],
  ['a set-code action below a valid one', EXIT.invalidActionList, () => raw({ type: 'setCode', newCode: Cell.EMPTY }, sendAction)],
  ['a reserve action', EXIT.invalidActionList, () => raw({ type: 'reserve', mode: 0, currency: { coins: 1n } })],
  ['a change-library action', EXIT.invalidActionList,
    () => raw({ type: 'changeLibrary', mode: 0, libRef: { type: 'hash', libHash: count(0) } })],
  ['an entry with the shape but not the prefix of a send action', EXIT.invalidActionList,
    () => entry((b) => b.storeUint(0xad4de08e, 32).storeUint(3, 8).storeRef(Cell.EMPTY).storeRef(Cell.EMPTY))],
  ['references after the last entry', EXIT.invalidActionList, () => entry((b) => b.storeRef(Cell.EMPTY))],
  ['an exotic cell as the list', EXIT.invalidActionList, () => exoticEntry],
  ['an exotic cell below a valid entry', EXIT.invalidActionList, () => entry((b) => sendEntry(b, exoticEntry.outList))],
  ['a send action with an extra bit', EXIT.invalidActionList, () => entry((b) => sendEntry(b).storeBit(0))],
  ['a send action with a third reference', EXIT.invalidActionList, () => entry((b) => sendEntry(b).storeRef(Cell.EMPTY))],
  ['256 actions', EXIT.tooManyActions, () => listOf(...Array(256).fill(pay('0.001')))],
  ['a send mode without +2', EXIT.ignoreErrorsRequired, () => listOf(pay('1', { mode: 1 }))],
  ['mode 128 + 32, which can delete the wallet', EXIT.unsupportedSendMode, () => listOf(pay('0', { mode: 128 + 32 + 2 }))],
  ['modes 64 and 128 together', EXIT.unsupportedSendMode, () => listOf(pay('0', { mode: 64 + 128 + 2 }))],
  ['mode +16', EXIT.unsupportedSendMode, () => listOf(pay('1', { mode: 16 + 2 }))],
]) {
  test(`the action list may not contain ${what}`, async () => {
    const world = await createWorld();
    const payload = await withUnrelatedProof(world, { action: action() });
    await assertRejected(world, exitCode, () => world.pathB(payload));
  });
}

test('path A: a send mode without +2 is refused, and the message cannot be replayed', async () => {
  const world = await createWorld();
  const action = listOf(pay('1', { mode: 1 }));
  const body = world.request(await approved(world, { action })); // even with a valid proof
  const result = await world.external(body);
  assert.equal(result.exitCode, EXIT.ignoreErrorsRequired);
  assert.equal(result.sent.length, 0);
  const { paymentCounter, gasCounter } = await world.state();
  assert.deepEqual({ paymentCounter, gasCounter }, { paymentCounter: 0, gasCounter: 1 });
  await assertNotAccepted(world, EXIT.wrongGasCounter, body);
});

// ---------------------------------------------------------- other messages

test('the exit path does not exist: its message is refused from every sender', async () => {
  const world = await createWorld();
  const body = beginCell().storeUint(OP_EXIT, 32).storeBuffer(count(0)).storeRef(Cell.EMPTY).endCell();
  await assertRejected(world, EXIT.exitNotImplemented, () => world.direct(body));
  await assertRejected(world, EXIT.exitNotImplemented, () => world.direct(body, { from: world.registry }));
});

test('deposits, bounced messages and unknown opcodes only add to the balance', async () => {
  const world = await createWorld();
  const data = await world.data();
  const stolenLook = attestedSpend({ checkedAt: NOW, root: spend.root, payload: await approved(world, { action: transfer() }) });
  for (const [body, options] of [
    [Cell.EMPTY],
    [beginCell().storeUint(1, 5).endCell()],
    [beginCell().storeUint(0, 32).storeStringTail('a comment').endCell()],
    [beginCell().storeUint(0xd53276db, 32).storeUint(7, 64).endCell()],
    [beginCell().storeUint(0x7369676e, 32).storeUint(0, 256).endCell()],
    [beginCell().storeUint(0xffffffff, 32).storeUint(0x50414131, 32).endCell(), { bounced: true }],
    // A bounced message is not read, whatever it contains and whoever sent it.
    [stolenLook, { bounced: true, from: world.registry }],
  ]) {
    const balance = await world.balance();
    const result = await world.direct(body, options);
    assert.deepEqual([result.exitCode, result.sent.length], [0, 0]);
    assert.ok((await world.data()).equals(data));
    assert.ok(await world.balance() > balance);
  }
});

test('a wallet with Groth16 disabled or an unknown proof system closes both paths', async () => {
  for (const [options, exitCode] of [
    [{ groth16Disabled: true }, EXIT.groth16Disabled],
    [{ proofSystemId: 1 }, EXIT.unsupportedProofSystem],
  ]) {
    const world = await createWorld(options);
    const payload = await withUnrelatedProof(await createWorld(), { action: transfer() });
    await assertRejected(world, exitCode, () => world.pathB(payload));
    await assertNotAccepted(world, exitCode, world.request(payload));
  }
});
