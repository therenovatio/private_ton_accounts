// Usage: node scripts/zk.mjs <compile|setup|prove|verify|export> [circuit]
import { CIRCUITS, compile, constraintCount, ensureSetup, exportVerifier, files, prove, setup, verify, witness, VERIFIER_TOLK } from './lib/zk.mjs';
import { dummySpend } from './lib/paa.mjs';

const [command, name] = process.argv.slice(2);
const DEFAULT = 'poseidon_d20';
const circuit = name ?? DEFAULT;
const seconds = (ms) => `${(ms / 1000).toFixed(1)} s`;

const commands = {
  async compile() {
    for (const c of name ? [name] : Object.keys(CIRCUITS)) {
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
    const { hash, depth } = CIRCUITS[circuit];
    console.log(`witness ${seconds(await witness(circuit, dummySpend(hash, depth)))}, dummy secrets`);
    console.log(`proof   ${seconds(prove(circuit))}, written to ${files(circuit).proof}`);
  },
  async verify() {
    const ok = await verify(circuit);
    console.log(`${circuit}: proof ${ok ? 'valid' : 'INVALID'}`);
    if (!ok) process.exitCode = 1;
  },
  async export() {
    await ensureSetup(circuit);
    exportVerifier(circuit);
    console.log(`verifier for ${circuit} written to ${VERIFIER_TOLK}`);
  },
};

if (!commands[command]) {
  console.error(`usage: zk.mjs <${Object.keys(commands).join('|')}> [${Object.keys(CIRCUITS).join('|')}]`);
  process.exit(2);
}
await commands[command]();
// snarkjs and ffjavascript keep worker threads alive.
process.exit();
