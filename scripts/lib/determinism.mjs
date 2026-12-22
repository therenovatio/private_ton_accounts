// Checks that the inputs of a circuit determine all its other signals. A signal
// that they do not determine is one that a cheating prover may choose.
//
// This follows the constraints one by one and never looks at a witness. It is a
// check for forgotten constraints, not a proof that the circuit is sound: it does
// not know which statement the circuit should make, and it relies on the two
// lemmas below.
import { mkdirSync, readFileSync } from 'node:fs';
import { readR1cs } from 'r1csfile';
import { run } from './zk.mjs';

const FIELD_TO_BITS_TOP = /^(.*)\.[^.]+\.eq\[255\]$/; // AssertBelowModulus inside FieldToBits256

// Compiles `main` without simplification, so that no signal is optimised away, and
// returns the names of all signals that stay undetermined when every input except
// `pubHash` is known. `pubHash` must come out as a result.
export async function undeterminedSignals(main, dir) {
  mkdirSync(dir, { recursive: true });
  run('circom', [main, '--r1cs', '--sym', '--O0', '--prime', 'bls12381', '-l', 'node_modules/circomlib/circuits', '-o', dir]);
  const base = `${dir}${main.split('/').at(-1).replace(/\.circom$/, '')}`;
  const r1cs = await readR1cs(`${base}.r1cs`, { loadConstraints: true, loadMap: false });
  const { prime, nVars, nOutputs, nPubInputs, nPrvInputs } = r1cs;
  const { Fr } = r1cs.curve;
  const mod = (x) => ((x % prime) + prime) % prime;

  const names = new Map();
  const wires = new Map();
  for (const line of readFileSync(`${base}.sym`, 'utf8').trimEnd().split('\n')) {
    const [, wire, , name] = line.split(',');
    names.set(Number(wire), name);
    wires.set(name, Number(wire));
  }

  // Each constraint is a * b = c. If a or b is a constant, `linear` holds the whole
  // constraint as one sum that must be 0. Wire 0 is the constant 1.
  const isConstant = (terms) => terms.every(([wire]) => wire === 0);
  const constraints = Array.from({ length: r1cs.constraints.length }, (_, i) => {
    const [a, b, c] = r1cs.constraints[i].map((lc) => Object.entries(lc).map(([wire, k]) => [Number(wire), Fr.toObject(k)]).filter(([, k]) => k !== 0n));
    let linear = null;
    if (isConstant(a) || isConstant(b)) {
      const [factor, rest] = isConstant(a) ? [a[0]?.[1] ?? 0n, b] : [b[0]?.[1] ?? 0n, a];
      linear = new Map(rest.map(([wire, k]) => [wire, k * factor]));
      for (const [wire, k] of c) linear.set(wire, (linear.get(wire) ?? 0n) - k);
      linear = new Map([...linear].map(([wire, k]) => [wire, mod(k)]).filter(([, k]) => k !== 0n));
    }
    const unknown = new Set(linear ? linear.keys() : [...a, ...b, ...c].map(([wire]) => wire));
    unknown.delete(0);
    return { a, b, c, linear, unknown };
  });

  const uses = Array.from({ length: nVars }, () => []);
  const bits = new Set(); // wires that a constraint forces to be 0 or 1
  for (const constraint of constraints) {
    for (const wire of constraint.unknown) uses[wire].push(constraint);
    if (constraint.linear || constraint.unknown.size !== 1) continue;
    const [wire] = constraint.unknown;
    const at = (terms, x) => terms.reduce((sum, [w, k]) => sum + (w === 0 ? k : k * x), 0n);
    const holds = (x) => mod(at(constraint.a, x) * at(constraint.b, x) - at(constraint.c, x)) === 0n;
    if (holds(0n) && holds(1n) && !holds(2n)) bits.add(wire);
  }

  const known = new Set([0]);
  const queue = [];
  const learn = (wire) => {
    if (known.has(wire)) return;
    known.add(wire);
    queue.push(wire);
  };
  // Lemma 1, circomlib's IsZero: `in * inv = 1 - out` and `in * out = 0` determine
  // `out` from `in`. Only `inv` stays free if `in` is 0.
  // Lemma 2, FieldToBits256: bits whose sum is `in` are unique if they encode a
  // number below the modulus. circuit.test.mjs tests AssertBelowModulus.
  const lemmas = new Map(); // wire -> wires that it determines
  const terms = (part) => new Map(part);
  for (const [name, inverse] of wires) {
    if (!name.endsWith('.inv')) continue;
    const prefix = name.slice(0, -'inv'.length);
    const [input, output] = [wires.get(`${prefix}in`), wires.get(`${prefix}out`)];
    const product = (x) => uses[x].filter(({ a, b, linear }) => {
      const factors = [...a, ...b].map(([wire]) => wire);
      return !linear && a.length === 1 && b.length === 1 && factors.includes(input) && factors.includes(x);
    });
    const outIsZero = product(output).some(({ c }) => c.length === 0);
    const outIsOne = product(inverse).some(({ a, b, c }) => {
      const [one, out] = [terms(c).get(0), terms(c).get(output)];
      return c.length === 2 && one !== undefined && out !== undefined && mod(one + out) === 0n && mod(a[0][1] * b[0][1] - one) === 0n;
    });
    if (outIsZero && outIsOne) lemmas.set(input, [...(lemmas.get(input) ?? []), output]);
  }
  for (const name of wires.keys()) {
    const prefix = name.match(FIELD_TO_BITS_TOP)?.[1];
    if (!prefix) continue;
    const input = wires.get(`${prefix}.in`);
    const outputs = Array.from({ length: 256 }, (_, i) => wires.get(`${prefix}.out[${i}]`));
    const isTheSum = uses[input].some(({ linear }) => {
      if (linear?.size !== 256 || !linear.has(input)) return false;
      return outputs.slice(1).every((wire, i) => mod((linear.get(wire) ?? 0n) + (linear.get(input) << BigInt(254 - i))) === 0n);
    });
    if (isTheSum && outputs.slice(1).every((wire) => bits.has(wire))) lemmas.set(input, [...(lemmas.get(input) ?? []), ...outputs]);
  }

  // Bits are determined by their sum if their weights are different powers of two,
  // up to a common factor, and too small to wrap around the modulus.
  const isBinary = (unknown, linear) => [...unknown].some((first) => {
    const inverse = Fr.toObject(Fr.inv(Fr.e(linear.get(first))));
    const weights = [...unknown].map((wire) => mod(linear.get(wire) * inverse));
    return new Set(weights).size === weights.length && weights.every((w) => (w & (w - 1n)) === 0n && w < 1n << 250n);
  });
  const follow = ({ a, b, linear, unknown }) => {
    if (unknown.size === 0) return;
    const all = [...unknown];
    if (linear) {
      if (all.length === 1 || (all.length <= 64 && all.every((wire) => bits.has(wire)) && isBinary(unknown, linear))) all.forEach(learn);
    } else if (all.length === 1 && ![...a, ...b].some(([wire]) => wire === all[0])) {
      learn(all[0]);
    }
  };

  // Wires are numbered: the constant, outputs, public inputs, private inputs, rest.
  const firstInput = 1 + nOutputs;
  if (nPubInputs !== 1 || names.get(firstInput) !== 'main.pubHash') throw new Error('expected pubHash as the only public input');
  constraints.forEach(follow);
  for (let i = 1; i <= nPrvInputs; i++) learn(firstInput + i);
  while (queue.length) {
    const wire = queue.pop();
    for (const constraint of uses[wire]) {
      constraint.unknown.delete(wire);
      follow(constraint);
    }
    (lemmas.get(wire) ?? []).forEach(learn);
  }
  return Array.from({ length: nVars }, (_, wire) => wire).filter((wire) => !known.has(wire)).map((wire) => names.get(wire) ?? `wire ${wire}`);
}
