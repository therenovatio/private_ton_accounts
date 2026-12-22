// Thin wrappers around circom, snarkjs, export-ton-verifier and rapidsnark.
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import * as snarkjs from 'snarkjs';
import { circuitInput } from './paa.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const path = (p) => root + p;

// sha256_d1 is the largest SHA-256 tree that fits the 2^18 setup of poseidon_d20.
export const CIRCUITS = {
  sha256_d1: { hash: 'sha256', depth: 1 },
  sha256_d2: { hash: 'sha256', depth: 2 },
  sha256_d20: { hash: 'sha256', depth: 20 },
  poseidon_d2: { hash: 'poseidon', depth: 2 },
  poseidon_d20: { hash: 'poseidon', depth: 20 },
};

export function files(name) {
  if (!CIRCUITS[name]) throw new Error(`unknown circuit "${name}", use one of: ${Object.keys(CIRCUITS).join(', ')}`);
  const dir = path(`build/${name}/`);
  return {
    dir,
    r1cs: `${dir}${name}.r1cs`,
    wasm: `${dir}${name}_js/${name}.wasm`,
    zkey: `${dir}dev.zkey`,
    vkey: `${dir}verification_key.json`,
    setupInfo: `${dir}setup.json`,
    wtns: `${dir}witness.wtns`,
    proof: `${dir}proof.json`,
    publicSignals: `${dir}public.json`,
  };
}

export const RAPIDSNARK = path('build/rapidsnark/prover');
export const VERIFIER_TOLK = path('build/verifier/groth16_verifier.tolk');
export const readJson = (file) => JSON.parse(readFileSync(file, 'utf8'));
const writeJson = (file, value) => writeFileSync(file, JSON.stringify(value, null, 2) + '\n');

export function run(cmd, args) {
  const start = performance.now();
  const r = spawnSync(cmd, args, { cwd: root, encoding: 'utf8', maxBuffer: 1 << 28 });
  if (r.error) throw r.error;
  if (r.status !== 0) throw new Error(`${cmd} ${args[0]} failed (${r.status ?? r.signal})\n${r.stdout}\n${r.stderr}`);
  return { ms: performance.now() - start, stdout: r.stdout };
}
const node = (...args) => run(process.execPath, ['--max-old-space-size=24000', ...args]);
const snarkjsCli = (...args) => node('node_modules/snarkjs/build/cli.cjs', ...args);

export function compile(name) {
  const f = files(name);
  mkdirSync(f.dir, { recursive: true });
  const { ms } = run('circom', [
    `circuits/main/${name}.circom`, '--r1cs', '--wasm', '--O2', '--prime', 'bls12381',
    '-l', 'node_modules/circomlib/circuits', '-o', f.dir,
  ]);
  return ms;
}

export function ensureCompiled(name) {
  if (!existsSync(files(name).r1cs)) compile(name);
}

export async function constraintCount(name) {
  const { nConstraints } = await snarkjs.r1cs.info(files(name).r1cs);
  return Number(nConstraints);
}

// Groth16 needs a domain of at least constraints + public inputs + 1.
export const powerFor = (nConstraints) => Math.ceil(Math.log2(nConstraints + 2));

// THROWAWAY development setup. One local contributor knows (and could keep) the
// secret randomness and forge proofs. Never use the resulting keys for value.
export async function setup(name) {
  ensureCompiled(name);
  const f = files(name);
  const power = powerFor(await constraintCount(name));
  mkdirSync(path('build/ptau'), { recursive: true });
  const ptau = path(`build/ptau/DEV_ONLY_pot${power}.ptau`);
  const entropy = () => `-e=${randomBytes(32).toString('hex')}`;

  if (!existsSync(ptau)) {
    const start = performance.now();
    const [p0, p1, p2] = [`${ptau}.0`, `${ptau}.1`, `${ptau}.2`];
    snarkjsCli('powersoftau', 'new', 'bls12-381', String(power), p0);
    snarkjsCli('powersoftau', 'contribute', p0, p1, '--name=throwaway', entropy());
    rmSync(p0);
    snarkjsCli('powersoftau', 'prepare', 'phase2', p1, p2);
    rmSync(p1);
    // Rename last, so an interrupted run never leaves a partial final file.
    run('mv', [p2, ptau]);
    writeJson(`${ptau}.json`, { power, seconds: (performance.now() - start) / 1000 });
  }

  const start = performance.now();
  const z0 = `${f.zkey}.0`;
  snarkjsCli('groth16', 'setup', f.r1cs, ptau, z0);
  snarkjsCli('zkey', 'contribute', z0, f.zkey, '--name=throwaway', entropy());
  rmSync(z0);
  snarkjsCli('zkey', 'export', 'verificationkey', f.zkey, f.vkey);
  const info = {
    warning: 'THROWAWAY DEVELOPMENT SETUP - NOT SECURE',
    power,
    phase1Seconds: Math.round(readJson(`${ptau}.json`).seconds),
    phase2Seconds: Math.round((performance.now() - start) / 1000),
  };
  writeJson(f.setupInfo, info);
  return info;
}

export async function ensureSetup(name) {
  if (!existsSync(files(name).setupInfo)) await setup(name);
}

// In-memory files, because snarkjs leaks its output file when a witness fails.
export async function calculateWitness(input, wasm, wtns) {
  const output = { type: 'mem' };
  await snarkjs.wtns.calculate(input, new Uint8Array(readFileSync(wasm)), output);
  writeFileSync(wtns, output.data);
}

// Writes the witness. Throws if any circuit constraint of the form `===` fails.
export async function witness(name, spend) {
  const f = files(name);
  const start = performance.now();
  await calculateWitness(circuitInput(CIRCUITS[name].hash, spend), f.wasm, f.wtns);
  return performance.now() - start;
}

export function prove(name, prover = 'snarkjs') {
  const f = files(name);
  const args = [f.zkey, f.wtns, f.proof, f.publicSignals];
  return prover === 'rapidsnark' ? run(RAPIDSNARK, args).ms : snarkjsCli('groth16', 'prove', ...args).ms;
}

export function verify(name) {
  const f = files(name);
  return snarkjs.groth16.verify(readJson(f.vkey), readJson(f.publicSignals), readJson(f.proof));
}

// Generates the Tolk verifier for this circuit's key and removes its own
// contract declaration and entry points, so that contracts/harness.tolk can
// import it. The result is GPL-3.0-or-later template code: it stays in build/.
export function exportVerifier(name) {
  mkdirSync(path('build/verifier'), { recursive: true });
  node('node_modules/export-ton-verifier/dist/cli.js', files(name).vkey, VERIFIER_TOLK, '--tolk', '--force');
  let code = readFileSync(VERIFIER_TOLK, 'utf8');
  for (const [pattern, what] of [
    [/^contract Verifier \{[\s\S]*?^\}\n/m, 'contract declaration'],
    [/^fun onInternalMessage\([\s\S]*?^\}\n/m, 'onInternalMessage'],
    [/^get fun verify\([\s\S]*?^\}\n/m, 'verify getter'],
  ]) {
    if (!pattern.test(code)) throw new Error(`generated verifier has no ${what}; did export-ton-verifier change?`);
    code = code.replace(pattern, '');
  }
  writeFileSync(VERIFIER_TOLK, code);
}
