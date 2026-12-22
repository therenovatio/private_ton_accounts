// Prints constraint counts for all circuits, then timings and on-chain gas for
// every spending circuit that has a development setup (poseidon_d20 is set up if
// needed), then timings for the circuits of the registry.
import { existsSync } from 'node:fs';
import { cpus, totalmem } from 'node:os';
import { dummySpend } from './lib/paa.mjs';
import { dummyRegistryInput } from './lib/registry.mjs';
import { compileHarness, compressProof, deployHarness, verifyBody } from './lib/harness.mjs';
import {
  CIRCUIT_NAMES, CIRCUITS, constraintCount, ensureCompiled, ensureSetup, exportVerifier, files, hasSetup, powerFor, prove, RAPIDSNARK, readJson,
  REGISTRY_CIRCUITS, verify, witness, witnessFromInput,
} from './lib/zk.mjs';

const RUNS = 3;
const seconds = (ms) => `${(ms / 1000).toFixed(2)} s`;
async function median(fn) {
  const times = [];
  for (let i = 0; i < RUNS; i++) times.push(await fn());
  return times.sort((a, b) => a - b)[(RUNS - 1) / 2];
}

console.log(`machine: ${cpus()[0].model}, ${cpus().length} cores, ${Math.round(totalmem() / 2 ** 30)} GB RAM`);
console.log(`node ${process.version}\n`);

console.log('circuit        constraints  setup power');
for (const name of CIRCUIT_NAMES) {
  ensureCompiled(name);
  const n = await constraintCount(name);
  console.log(`${name.padEnd(14)} ${String(n).padStart(11)}  ${String(powerFor(n)).padStart(11)}`);
}

await ensureSetup('poseidon_d20');
for (const [name, { hash, depth }] of Object.entries(CIRCUITS)) {
  const f = files(name);
  const spend = dummySpend(hash, depth);
  console.log(`\n${name}: median of ${RUNS} runs`);
  console.log(`  witness (wasm)        ${seconds(await median(() => witness(name, spend)))}`);
  if (!hasSetup(name)) {
    console.log(`  not proven, no setup for this circuit (npm run setup -- ${name})`);
    continue;
  }
  await measureProof(name);

  exportVerifier(name);
  const { code, version } = await compileHarness();
  const harness = await deployHarness(code);
  const body = verifyBody(spend, await compressProof(readJson(f.proof), readJson(f.publicSignals)));
  const { exitCode, gasUsed } = await harness.send(body);
  if (exitCode !== 0) throw new Error(`on-chain verification failed with exit code ${exitCode}`);
  console.log('  proof size            192 bytes (compressed G1 + G2 + G1)');
  console.log(`  message body          ${body.toBoc().length} bytes as BoC (root, commitment, payment hash, proof)`);
  console.log(`  on-chain gas          ${gasUsed} (whole compute phase, Tolk ${version})`);
}

for (const name of Object.keys(REGISTRY_CIRCUITS)) {
  await ensureSetup(name);
  const input = dummyRegistryInput(name);
  console.log(`\n${name}: median of ${RUNS} runs`);
  console.log(`  witness (wasm)        ${seconds(await median(() => witnessFromInput(name, input)))}`);
  await measureProof(name);
}
// snarkjs keeps worker threads alive.
process.exit();

// Expects the witness to exist already.
async function measureProof(name) {
  const setup = readJson(files(name).setupInfo);
  console.log(`  throwaway setup       2^${setup.power}, phase 1 ${setup.phase1Seconds} s, phase 2 ${setup.phase2Seconds} s`);
  for (const prover of ['snarkjs', 'rapidsnark']) {
    if (prover === 'rapidsnark' && !existsSync(RAPIDSNARK)) {
      console.log('  proof (rapidsnark)    not installed (npm run fetch-rapidsnark)');
      continue;
    }
    const ms = await median(() => prove(name, prover));
    if (!(await verify(name))) throw new Error(`${prover} produced an invalid proof for ${name}`);
    console.log(`  proof (${prover})`.padEnd(24) + seconds(ms));
  }
}
