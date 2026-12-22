// Witness-level tests: they need `circom`, but no trusted setup.
import assert from 'node:assert/strict';
import { cpSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { readR1cs } from 'r1csfile';
import * as snarkjs from 'snarkjs';
import { constantsFile, renderConstants } from '../scripts/gen-poseidon-constants.mjs';
import { circuitInput, dummySpend, keyCommit, policyLeaf, pubHash, toBigInt, walletCommitment } from '../scripts/lib/paa.mjs';
import { permute } from '../scripts/lib/poseidon.mjs';
import { calculateWitness, CIRCUITS, compile, files, run, witness } from '../scripts/lib/zk.mjs';

const repo = fileURLToPath(new URL('../', import.meta.url));

// Finds where a witness was rejected, innermost template first, for example
// ['Spend: pubHash === packed;']. A test that accepted any failure would still
// pass if its own constraint were missing and a later one failed instead.
const sources = new Map(
  [...readdirSync(`${repo}circuits`).map((f) => `circuits/${f}`), 'node_modules/circomlib/circuits/bitify.circom']
    .filter((f) => f.endsWith('.circom'))
    .flatMap((f) => {
      const source = readFileSync(repo + f, 'utf8');
      return [...source.matchAll(/^template (\w+)/gm)].map(([, template]) => [template, source.split('\n')]);
    }),
);
const rejectsAt = (promise, ...expected) =>
  assert.rejects(promise, ({ message }) => {
    assert.match(message, /Assert Failed/);
    const frames = [...message.matchAll(/Error in template (\w+)_\d+ line: (\d+)/g)].map(
      ([, template, line]) => `${template}: ${sources.get(template)?.[line - 1].trim()}`,
    );
    assert.deepEqual(frames.slice(0, expected.length), expected);
    return true;
  });
const NOT_A_BIT = 'AssertBits: in[i] * (in[i] - 1) === 0;';
const WRONG_PUB_HASH = 'Spend: pubHash === packed;';
const WRONG_SUM = 'FieldToBits256: sum === in;';

const flip = (buf) => {
  const copy = Buffer.from(buf);
  copy[31] ^= 1;
  return copy;
};
const FIELD_MODULUS = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const otherNode = { sha256: Buffer.alloc(32, 0x99), poseidon: 12345n };

// snarkjs keeps worker threads alive, which would stop the test process exiting.
after(() => globalThis.curve_bls12381?.terminate());

test('Poseidon matches the test vector published by its authors', () => {
  // poseidonperm_x5_255_3 in code/test_vectors.txt of
  // https://extgit.isec.tugraz.at/krypto/hadeshash
  assert.deepEqual(permute([0n, 1n, 2n]), [
    0x28ce19420fc246a05553ad1e8c98f5c9d67166be2c18e9e4cb4b4e317dd2a78an,
    0x51f3e312c95343a896cfd8945ea82ba956c1118ce9b9859b6ea56637b4b1ddc4n,
    0x3b2b69139b235626a0bfb56c9527ae66a7bf486ad8c11c14d1da0c69bbe0f79an,
  ]);
});

test('the committed Poseidon constants are up to date', () => {
  assert.equal(readFileSync(constantsFile, 'utf8'), renderConstants());
});

for (const name of ['sha256_d2', 'poseidon_d2', 'poseidon_d20']) {
  const { hash, depth } = CIRCUITS[name];
  const spend = dummySpend(hash, depth);
  const rejects = (changes, ...where) =>
    rejectsAt(witness(name, { ...spend, ...changes }), ...(where.length ? where : [WRONG_PUB_HASH]));

  test(name, async (t) => {
    before(() => compile(name));

    await t.test('accepts a valid spend and agrees with the reference implementation', async () => {
      await witness(name, spend);
      const [, publicSignal] = await snarkjs.wtns.exportJson(files(name).wtns);
      assert.equal(publicSignal, spend.pubHash);
      assert.equal(await snarkjs.wtns.check(files(name).r1cs, files(name).wtns), true);
    });

    await t.test('rejects a wrong sk', () => rejects({ sk: flip(spend.sk) }));
    await t.test('rejects a wrong walletSalt', () => rejects({ walletSalt: flip(spend.walletSalt) }));
    await t.test('rejects a wrong policySalt', () => rejects({ policySalt: flip(spend.policySalt) }));
    await t.test('rejects a slotIndex with any single bit changed', async () => {
      for (let i = 0; i < depth; i++) await rejects({ slotIndex: spend.slotIndex ^ (1 << i) });
    });
    await t.test('rejects a slotIndex outside the tree', () =>
      rejects({ slotIndex: 2 ** depth + spend.slotIndex }, 'Num2Bits: lc1 === in;'));

    await t.test('rejects a value that is not a bit in every bit input', async () => {
      const withTwo = (bits) => bits.with(7, 2);
      const calculate = (changes) =>
        calculateWitness({ ...circuitInput(hash, spend), ...changes }, files(name).wasm, files(name).wtns);
      const input = circuitInput(hash, spend);
      for (const field of ['walletSalt', 'policySalt', 'sk', 'paymentHash']) {
        await rejectsAt(calculate({ [field]: withTwo(input[field]) }), NOT_A_BIT, `Spend: AssertBits(256)(${field});`);
      }
      if (hash !== 'sha256') return; // a Poseidon sibling is one field element
      for (let d = 0; d < depth; d++) {
        const siblings = input.siblings.with(d, withTwo(input.siblings[d]));
        await rejectsAt(calculate({ siblings }), NOT_A_BIT, 'MerkleRootSha256: AssertBits(256)(siblings[d]);');
      }
    });

    await t.test('rejects a wrong sibling at every level', async () => {
      for (let d = 0; d < depth; d++) {
        const siblings = [...spend.siblings];
        siblings[d] = otherNode[hash];
        await rejects({ siblings });
      }
    });

    await t.test('rejects another paymentHash', () => rejects({ paymentHash: flip(spend.paymentHash) }));

    await t.test('the owner of another slot cannot spend from this wallet', async () => {
      // Everything about the neighbour's slot is honest and known to its owner;
      // only the wallet's commitment points to another slot.
      const { slotIndex } = spend.neighbour;
      const thief = { ...spend.neighbour, siblings: spend.tree.siblings(slotIndex) };
      await rejects(thief);
      // Control: the same secrets work for a wallet committed to that slot.
      const own = pubHash(spend.root, walletCommitment(spend.walletSalt, slotIndex), spend.paymentHash);
      await witness(name, { ...spend, ...thief, pubHash: own });
    });
  });
}

for (const name of ['sha256_d2', 'poseidon_d2']) {
  test(`${name}: no single wire of a valid witness can be changed`, async () => {
    // Catches free (unconstrained) wires. It is a necessary check, not a proof
    // that the circuit is fully constrained.
    const f = files(name);
    await witness(name, dummySpend(CIRCUITS[name].hash, CIRCUITS[name].depth));
    const w = await snarkjs.wtns.exportJson(f.wtns);
    const r1cs = await readR1cs(f.r1cs, { loadConstraints: true, loadMap: false });
    const { F, prime } = { F: r1cs.curve.Fr, prime: r1cs.prime };
    const mod = (x) => ((x % prime) + prime) % prime;
    const toTerms = (lc) => Object.entries(lc).map(([wire, k]) => [Number(wire), F.toObject(k)]);
    const change = (wire) => (w[wire] === 1n ? -1n : 1n); // flips a bit, else adds one

    const caught = new Uint8Array(w.length);
    for (const constraint of r1cs.constraints) {
      const [A, B, C] = constraint.map(toTerms);
      const value = (terms) => mod(terms.reduce((s, [wire, k]) => s + k * w[wire], 0n));
      const [a, b, c] = [A, B, C].map(value);
      assert.equal(mod(a * b - c), 0n);
      const coefficients = new Map();
      [A, B, C].forEach((terms, i) => {
        for (const [wire, k] of terms) {
          if (caught[wire]) continue;
          if (!coefficients.has(wire)) coefficients.set(wire, [0n, 0n, 0n]);
          coefficients.get(wire)[i] = k;
        }
      });
      for (const [wire, [ka, kb, kc]] of coefficients) {
        const delta = change(wire);
        if (mod((a + ka * delta) * (b + kb * delta) - (c + kc * delta)) !== 0n) caught[wire] = 1;
      }
    }
    const free = [];
    for (let wire = 1; wire < w.length; wire++) if (!caught[wire]) free.push(wire); // wire 0 is the constant 1
    assert.deepEqual(free, []);
  });
}

test('the Poseidon root must be encoded as a number below the field modulus', async () => {
  const dir = fileURLToPath(new URL('../build/below_modulus/', import.meta.url));
  mkdirSync(dir, { recursive: true });
  run('circom', ['tests/circuits/below_modulus.circom', '--r1cs', '--wasm', '--prime', 'bls12381',
    '-l', 'node_modules/circomlib/circuits', '-o', dir]);
  const calculate = (x) => {
    const input = { in: [...x.toString(2).padStart(256, '0')].map(Number) };
    return calculateWitness(input, `${dir}below_modulus_js/below_modulus.wasm`, `${dir}w.wtns`);
  };
  const r = FIELD_MODULUS;
  for (const x of [0n, 1n, r - 2n, r - 1n]) await calculate(x);
  for (const x of [r, r + 1n, (1n << 255n) - 1n, 1n << 255n]) await rejectsAt(calculate(x), 'AssertBelowModulus: ' + (x >> 255n ? 'in[0] === 0;' : 'less + eq[255] === 1;'));
});

// Malicious-prover tests. A prover may give any value to a signal assigned with
// `<--`. Apart from circomlib's own, the only one is in FieldToBits256. These tests compile
// the real circuit with nothing changed but the right-hand side of that hint, so
// the constraints stay the same, and check that the constraints catch the lie.
const HINT = '(in >> (255 - i)) & 1;';
const claimBitsOf = (x) => {
  const [hi, lo] = [x >> 128n, x & ((1n << 128n) - 1n)];
  return `(i < 128 ? ${hi} >> (127 - i) : ${lo} >> (255 - i)) & 1;`;
};
function compileWithHint(id, main, hint) {
  const dir = `${repo}build/hint_${id}/`;
  mkdirSync(dir, { recursive: true });
  for (const d of ['circuits', 'tests/circuits']) cpSync(repo + d, dir + d, { recursive: true });
  const file = `${dir}circuits/merkle_poseidon.circom`;
  const source = readFileSync(file, 'utf8');
  assert.equal(source.split(HINT).length, 2, 'expected exactly one hint');
  writeFileSync(file, source.replace(HINT, hint));
  run('circom', [`${dir}${main}.circom`, '--r1cs', '--wasm', '--O2', '--prime', 'bls12381',
    '-l', 'node_modules/circomlib/circuits', '-o', dir]);
  const name = main.split('/').at(-1);
  return {
    r1cs: readFileSync(`${dir}${name}.r1cs`),
    calculate: (input) => calculateWitness(input, `${dir}${name}_js/${name}.wasm`, `${dir}w.wtns`),
  };
}

test('FieldToBits256 contains the only `<--` in circuits/', () => {
  const hints = readdirSync(`${repo}circuits`).filter((f) => f.endsWith('.circom')).flatMap((f) =>
    readFileSync(`${repo}circuits/${f}`, 'utf8').split('\n').filter((line) => /<--|-->/.test(line)));
  assert.deepEqual(hints.map((line) => line.trim()), [`out[i] <-- ${HINT}`]);
});

test('FieldToBits256 rejects a prover who claims the wrong bits', async () => {
  const main = 'tests/circuits/field_to_bits';
  const honest = compileWithHint('honest', main, HINT);
  await honest.calculate({ in: 5 });
  const cases = [
    ['other_number', claimBitsOf(6n), WRONG_SUM],
    ['alias', claimBitsOf(FIELD_MODULUS + 5n), 'AssertBelowModulus: less + eq[255] === 1;', 'FieldToBits256: AssertBelowModulus()(out);'],
    ['not_a_bit', 'i == 255 ? 5 : 0;', 'FieldToBits256: out[i] * (out[i] - 1) === 0;'],
  ];
  for (const [id, hint, ...where] of cases) {
    const lying = compileWithHint(id, main, hint);
    assert.ok(lying.r1cs.equals(honest.r1cs), 'only the hint may differ');
    await rejectsAt(lying.calculate({ in: 5 }), ...where);
  }
});

test('a prover without the key cannot claim the real root', async () => {
  // The thief knows the wallet's salt and slot, but not the policy or the key,
  // and claims the bits of the real root for a tree that has another root.
  const victim = dummySpend('poseidon', 2);
  const lying = compileWithHint('forged_root', 'circuits/main/poseidon_d2', claimBitsOf(toBigInt(victim.root)));
  assert.ok(lying.r1cs.equals(readFileSync(files('poseidon_d2').r1cs)), 'only the hint may differ');
  await lying.calculate(circuitInput('poseidon', victim)); // control: here the claim is true
  const { policySalt, sk } = victim.neighbour;
  await rejectsAt(lying.calculate(circuitInput('poseidon', { ...victim, policySalt, sk, siblings: [1n, 2n] })), WRONG_SUM);
});

test('the test vectors in docs/prototype.md are up to date', () => {
  const { walletSalt, slotIndex, policySalt, sk } = dummySpend('sha256', 2);
  const line = (label, value) => `${label.padEnd(24)}${value.toString('hex')}`;
  const trees = [];
  for (const [title, hash] of [['SHA-256', 'sha256'], ['Poseidon', 'poseidon']]) {
    for (const depth of [2, 20]) {
      const s = dummySpend(hash, depth);
      const pub = s.pubHash.toString(16).padStart(64, '0');
      trees.push('', `${title} nodes, depth ${depth}`, line('root', s.root), line('pubHash', pub));
    }
  }
  const vectors = [
    line('keyCommit', keyCommit(sk)),
    line('leaf of the slot', policyLeaf(policySalt, 0, keyCommit(sk))),
    line('walletCommitment, d=2', walletCommitment(walletSalt, slotIndex)),
    line('walletCommitment, d=20', dummySpend('sha256', 20).commitment),
    ...trees,
  ].join('\n');
  const doc = readFileSync(`${repo}docs/prototype.md`, 'utf8');
  assert.ok(doc.includes(`\`\`\`\n${vectors}\n\`\`\``), `docs/prototype.md must contain:\n${vectors}`);
});
