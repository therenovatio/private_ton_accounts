// Off-chain counterpart of contracts/wallet-types.tolk: builds the wallet's
// initial data, the hashes and the messages described in docs/wallet.md.
// UNAUDITED EXPERIMENT, no real funds.
import { createHash } from 'node:crypto';
import { bls12_381 } from '@noble/curves/bls12-381.js';
import { beginCell, storeOutList } from '@ton/core';
import { sign } from '@ton/crypto';
import { proofToCell } from './harness.mjs';

export const PROOF_SYSTEM_GROTH16 = 0;
const OP = { attestRequest: 0x50414131, attestedSpend: 0x50414132, gasKeyRequest: 0x50414133, exit: 0x50414134 };
export const OP_EXIT = OP.exit;

const tag = (name) => Buffer.from(name.padEnd(16, '\0'), 'ascii');

// SHA-256 of the compressed points alpha, beta, gamma, delta, IC[0], IC[1], ...
export function verifierKeyHash(vkey) {
  const g1 = ([x, y]) => bls12_381.G1.Point.fromAffine({ x: BigInt(x), y: BigInt(y) });
  const fp2 = ([c0, c1]) => ({ c0: BigInt(c0), c1: BigInt(c1) });
  const g2 = ([x, y]) => bls12_381.G2.Point.fromAffine({ x: fp2(x), y: fp2(y) });
  const points = [
    g1(vkey.vk_alpha_1), g2(vkey.vk_beta_2), g2(vkey.vk_gamma_2), g2(vkey.vk_delta_2), ...vkey.IC.map(g1),
  ];
  const hash = createHash('sha256');
  for (const point of points) hash.update(point.toBytes(true));
  return hash.digest();
}

export function walletData(w) {
  const fixed = beginCell()
    .storeBuffer(w.verifierKeyHash, 32)
    .storeBuffer(w.exitKeyCommitment, 32)
    .storeUint(0, 32) // exit counter
    .endCell();
  return beginCell()
    .storeUint(0, 8) // format version
    .storeBit(w.groth16Disabled ?? false)
    .storeUint(0, 32) // gas counter
    .storeUint(0, 32) // payment counter
    .storeUint(w.proofSystemId ?? PROOF_SYSTEM_GROTH16, 8)
    .storeBuffer(w.gasPublicKey, 32)
    .storeBuffer(w.commitment, 32)
    .storeAddress(w.registry)
    .storeRef(fixed)
    .endCell();
}

// An action is { outList: Cell, minBalance: bigint } or { newGasPublicKey: Buffer }.
// `minBalance` should cover all messages and their fees, see docs/wallet.md. With
// 0 the wallet does not check its balance and skips what it cannot afford.
export const payment = (messages, minBalance) => {
  if (typeof minBalance !== 'bigint') throw new Error('payment: minBalance is required; pass 0n to switch the balance check off');
  return {
    minBalance,
    outList: beginCell().store(storeOutList(messages.map(({ mode, message }) => ({ type: 'sendMsg', mode, outMsg: message })))).endCell(),
  };
};
export const gasKeyChange = (newGasPublicKey) => ({ newGasPublicKey });

const storeAction = (action) => (b) =>
  action.outList ? b.storeUint(0, 8).storeCoins(action.minBalance).storeRef(action.outList) : b.storeUint(1, 8).storeBuffer(action.newGasPublicKey, 32);

export function paymentHash({ globalId, wallet, paymentCounter, validUntil, verifierKeyHash, action }) {
  return beginCell()
    .storeBuffer(tag('paa.pay.v0'))
    .storeInt(globalId, 32)
    .storeAddress(wallet)
    .storeUint(paymentCounter, 32)
    .storeUint(validUntil, 32)
    .storeUint(PROOF_SYSTEM_GROTH16, 8)
    .storeBuffer(verifierKeyHash, 32)
    .store(storeAction(action))
    .endCell()
    .hash();
}

// `points` is the result of compressProof.
export function spendPayload({ paymentCounter, validUntil, action }, points) {
  return beginCell()
    .storeUint(paymentCounter, 32)
    .storeUint(validUntil, 32)
    .store(storeAction(action))
    .storeRef(proofToCell(points))
    .endCell();
}

export function attestRequest({ wallet, root, payload }) {
  return beginCell()
    .storeUint(OP.attestRequest, 32)
    .storeAddress(wallet)
    .storeBuffer(root, 32)
    .storeRef(payload)
    .endCell();
}

export function attestedSpend({ checkedAt, root, payload }) {
  return beginCell()
    .storeUint(OP.attestedSpend, 32)
    .storeUint(checkedAt, 32)
    .storeBuffer(root, 32)
    .storeRef(payload)
    .endCell();
}

// The hash that the gas key signs.
export function gasRequestHash({ globalId, wallet, gasCounter, validUntil, forwardValue, root, payload }) {
  return beginCell()
    .storeBuffer(tag('paa.gas.v0'))
    .storeInt(globalId, 32)
    .storeAddress(wallet)
    .storeUint(gasCounter, 32)
    .storeUint(validUntil, 32)
    .storeCoins(forwardValue)
    .storeBuffer(root, 32)
    .storeRef(payload)
    .endCell()
    .hash();
}

export function gasKeyRequest(request, gasSecretKey) {
  const { gasCounter, validUntil, forwardValue, root, payload } = request;
  return beginCell()
    .storeUint(OP.gasKeyRequest, 32)
    .storeBuffer(sign(gasRequestHash(request), gasSecretKey))
    .storeUint(gasCounter, 32)
    .storeUint(validUntil, 32)
    .storeCoins(forwardValue)
    .storeBuffer(root, 32)
    .storeRef(payload)
    .endCell();
}
