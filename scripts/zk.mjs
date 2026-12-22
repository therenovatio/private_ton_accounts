// Usage: node scripts/zk.mjs <compile|setup|prove|verify|export> [circuit]
import {
  CIRCUIT_NAMES, CIRCUITS, compile, constraintCount, ensureSetup, exportRegistryVerifier, exportVerifier, files, prove,
  registryVerifierFile, setup, verify, witnessFromInput, VERIFIER_TOLK,
} from './lib/zk.mjs';
import { circuitInput, dummySpend } from './lib/paa.mjs';
import { dummyRegistryInput } from './lib/registry.mjs';

const [command, name] = process.argv.slice(2);
const DEFAULT = 'poseidon_d20';
const circuit = name ?? DEFAULT;
const seconds = (ms) => `${(ms / 1000).toFixed(1)} s`;

const commands = {
  async compile() {
    for (const c of name ? [name] : CIRCUIT_NAMES) {
      const ms = compile(c);
      console.log(`${c}: ${await constraintCount(c)} constraints, compiled in ${seconds(ms)}`);
    }
  },
  async setup() {
    console.log(`${circuit}: running a THROWAWAY development setup, not secure`);
    console.log(await setup(circuit));
  },
  async prove() {
    await ensureSetup(circuit);
    const spend = CIRCUITS[circuit];
    const input = spend ? circuitInput(spend.hash, dummySpend(spend.hash, spend.depth)) : dummyRegistryInput(circuit);
    console.log(`witness ${seconds(await witnessFromInput(circuit, input))}, dummy secrets`);
    console.log(`proof   ${seconds(prove(circuit))}, written to ${files(circuit).proof}`);
  },
  async verify() {
    const ok = await verify(circuit);
    console.log(`${circuit}: proof ${ok ? 'valid' : 'INVALID'}`);
    if (!ok) process.exitCode = 1;
  },
  async export() {
    await ensureSetup(circuit);
    const isSpend = circuit in CIRCUITS;
    (isSpend ? exportVerifier : exportRegistryVerifier)(circuit);
    console.log(`verifier for ${circuit} written to ${isSpend ? VERIFIER_TOLK : registryVerifierFile(circuit)}`);
  },
};

if (!commands[command]) {
  console.error(`usage: zk.mjs <${Object.keys(commands).join('|')}> [${CIRCUIT_NAMES.join('|')}]`);
  process.exit(2);
}
await commands[command]();
// snarkjs and ffjavascript keep worker threads alive.
process.exit();
