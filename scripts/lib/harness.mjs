// Compiles contracts/harness.tolk and runs it in a local TON sandbox.
import { readFileSync } from 'node:fs';
import { beginCell, Cell, contractAddress, toNano } from '@ton/core';
import { Blockchain } from '@ton/sandbox';
import { getTolkCompilerVersion, runTolkCompiler } from '@ton/tolk-js';
import { groth16CompressProof } from 'export-ton-verifier';
import { toBigInt } from './paa.mjs';

const OP_VERIFY_SPEND = 0x50414130;
const repo = new URL('../../', import.meta.url);

// `entrypoint` is a path from the repository root. `edit` lets a test change the
// source before it is compiled.
export async function compileTolk(entrypoint, edit = (source) => source) {
  const result = await runTolkCompiler({
    entrypointFileName: entrypoint,
    fsReadCallback: (path) => edit(readFileSync(new URL(path, repo), 'utf8'), path),
  });
  if (result.status !== 'ok') throw new Error(result.message);
  return Cell.fromBase64(result.codeBoc64);
}

export async function compileHarness() {
  return { code: await compileTolk('contracts/harness.tolk'), version: await getTolkCompilerVersion() };
}

// Returns the points as buffers: pi_a and pi_c have 48 bytes, pi_b has 96.
export function compressProof(proof, publicSignals) {
  // rapidsnark leaves out the curve name that snarkjs writes.
  return groth16CompressProof({ ...proof, curve: 'bls12381' }, publicSignals);
}

export function proofToCell({ pi_a, pi_b, pi_c }) {
  return beginCell()
    .storeBuffer(pi_a)
    .storeBuffer(pi_c)
    .storeRef(beginCell().storeBuffer(pi_b).endCell())
    .endCell();
}

export function verifyBody({ root, commitment, paymentHash }, points) {
  return beginCell()
    .storeUint(OP_VERIFY_SPEND, 32)
    .storeBuffer(root)
    .storeBuffer(commitment)
    .storeBuffer(paymentHash)
    .storeRef(proofToCell(points))
    .endCell();
}

export async function deployHarness(code) {
  const chain = await Blockchain.create();
  const sender = await chain.treasury('sender');
  const init = { code, data: new Cell() };
  const address = contractAddress(0, init);
  await sender.send({ to: address, value: toNano('1'), init });

  return {
    async send(body) {
      const { transactions } = await sender.send({ to: address, value: toNano('0.5'), body });
      const tx = transactions.find((t) => t.inMessage?.info.dest?.equals(address));
      const phase = tx.description.computePhase;
      if (phase.type !== 'vm') throw new Error(`compute phase skipped: ${phase.reason}`);
      return { exitCode: phase.exitCode, gasUsed: phase.gasUsed };
    },
    async pubHash({ root, commitment, paymentHash }) {
      const args = [root, commitment, paymentHash].map((b) => ({ type: 'int', value: toBigInt(b) }));
      return (await chain.runGetMethod(address, 'pubHash', args)).stackReader.readBigNumber();
    },
  };
}
