// Thin wrappers around circom, snarkjs, export-ton-verifier and rapidsnark.
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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

// The circuits of the registry, see docs/registry.md. `prefix` keeps the names in
// their generated verifiers apart, so that one contract can import all of them.
export const REGISTRY_CIRCUITS = {
  approval: { prefix: 'approval' },
  batch_d20_n2: { prefix: 'batch', depth: 20, batchSize: 2 },
};

export const CIRCUIT_NAMES = [...Object.keys(CIRCUITS), ...Object.keys(REGISTRY_CIRCUITS)];

export function files(name) {
  if (!CIRCUIT_NAMES.includes(name)) throw new Error(`unknown circuit "${name}", use one of: ${CIRCUIT_NAMES.join(', ')}`);
  const dir = path(`build/${name}/`);
  return {
    dir,
    r1cs: `${dir}${name}.r1cs`,
    sources: `${dir}sources.sha256`,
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

const sha256 = (...parts) => parts.reduce((hash, part) => hash.update(part), createHash('sha256')).digest('hex');

// A digest of everything that a compiled circuit depends on, except circom itself.
function sourcesDigest(name) {
  const own = readdirSync(path('circuits')).filter((f) => f.endsWith('.circom')).sort().map((f) => `circuits/${f}`);
  const sources = [`circuits/main/${name}.circom`, ...own, 'node_modules/circomlib/package.json'];
  return sha256(...sources.flatMap((f) => [f, readFileSync(path(f))]));
}

export function compile(name) {
  const f = files(name);
  mkdirSync(f.dir, { recursive: true });
  rmSync(f.sources, { force: true });
  const { ms } = run('circom', [
    `circuits/main/${name}.circom`, '--r1cs', '--wasm', '--O2', '--prime', 'bls12381',
    '-l', 'node_modules/circomlib/circuits', '-o', f.dir,
  ]);
  writeFileSync(f.sources, sourcesDigest(name));
  return ms;
}

// Compiles the circuit unless the last compilation used the same sources.
export function ensureCompiled(name) {
  const { sources } = files(name);
  if (!existsSync(sources) || readFileSync(sources, 'utf8') !== sourcesDigest(name)) compile(name);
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
  rmSync(f.setupInfo, { force: true }); // it describes the keys that are replaced now
  const z0 = `${f.zkey}.0`;
  snarkjsCli('groth16', 'setup', f.r1cs, ptau, z0);
  snarkjsCli('zkey', 'contribute', z0, f.zkey, '--name=throwaway', entropy());
  rmSync(z0);
  snarkjsCli('zkey', 'export', 'verificationkey', f.zkey, f.vkey);
  const info = {
    warning: 'THROWAWAY DEVELOPMENT SETUP - NOT SECURE',
    r1csSha256: sha256(readFileSync(f.r1cs)),
    power,
    phase1Seconds: Math.round(readJson(`${ptau}.json`).seconds),
    phase2Seconds: Math.round((performance.now() - start) / 1000),
  };
  writeJson(f.setupInfo, info);
  return info;
}

// The keys accept proofs for the constraints that they were made from. After a fix
// in a circuit, the old keys would still accept what the fix forbids.
export function hasSetup(name) {
  ensureCompiled(name);
  const { r1cs, setupInfo } = files(name);
  return existsSync(setupInfo) && readJson(setupInfo).r1csSha256 === sha256(readFileSync(r1cs));
}

function requireSetup(name) {
  if (!hasSetup(name)) throw new Error(`${name}: the keys were not made for this circuit, run: npm run setup -- ${name}`);
}

export async function ensureSetup(name) {
  if (!hasSetup(name)) await setup(name);
}

// In-memory files, because snarkjs leaks its output file when a witness fails.
export async function calculateWitness(input, wasm, wtns) {
  const output = { type: 'mem' };
  await snarkjs.wtns.calculate(input, new Uint8Array(readFileSync(wasm)), output);
  writeFileSync(wtns, output.data);
}

// Writes the witness. Throws if any circuit constraint of the form `===` fails.
export const witness = (name, spend) => witnessFromInput(name, circuitInput(CIRCUITS[name].hash, spend));

// The same for any circuit, with the circuit's own input signals.
export async function witnessFromInput(name, input) {
  const f = files(name);
  const start = performance.now();
  await calculateWitness(input, f.wasm, f.wtns);
  return performance.now() - start;
}

export function prove(name, prover = 'snarkjs') {
  requireSetup(name);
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
  const code = generateVerifier(name, VERIFIER_TOLK);
  writeFileSync(VERIFIER_TOLK, code);
}

// The same for a circuit of the registry, with a prefix on every top-level name:
// `groth16VerifyArray` becomes `approvalGroth16VerifyArray`, `IC0` becomes
// `APPROVAL_IC0` and `VerifierErrors` becomes `ApprovalVerifierErrors`.
export const registryVerifierFile = (name) => path(`build/verifier/${REGISTRY_CIRCUITS[name].prefix}_verifier.tolk`);

export function exportRegistryVerifier(name) {
  const { prefix } = REGISTRY_CIRCUITS[name];
  const file = registryVerifierFile(name);
  let code = generateVerifier(name, file);
  const declaration = /^(?:@pure )?(?:const|fun|enum|struct(?: \(0x[0-9a-f]+\))?) (\w+)/gm;
  const names = [...code.matchAll(declaration)].map(([, declared]) => declared);
  if (!names.includes('groth16VerifyArray')) throw new Error('generated verifier has no groth16VerifyArray; did export-ton-verifier change?');
  const capital = (word) => word[0].toUpperCase() + word.slice(1);
  const renamed = (word) =>
    /^[A-Z0-9_]+$/.test(word) ? `${prefix.toUpperCase()}_${word}` : /^[A-Z]/.test(word) ? capital(prefix) + word : prefix + capital(word);
  code = code.replace(new RegExp(`\\b(?:${names.join('|')})\\b`, 'g'), renamed);
  writeFileSync(file, code);
}

function generateVerifier(name, file) {
  requireSetup(name);
  mkdirSync(path('build/verifier'), { recursive: true });
  node('node_modules/export-ton-verifier/dist/cli.js', files(name).vkey, file, '--tolk', '--force');
  let code = readFileSync(file, 'utf8');
  for (const [pattern, what] of [
    [/^contract Verifier \{[\s\S]*?^\}\n/m, 'contract declaration'],
    [/^fun onInternalMessage\([\s\S]*?^\}\n/m, 'onInternalMessage'],
    [/^get fun verify\([\s\S]*?^\}\n/m, 'verify getter'],
  ]) {
    if (!pattern.test(code)) throw new Error(`generated verifier has no ${what}; did export-ton-verifier change?`);
    code = code.replace(pattern, '');
  }
  return code;
}
