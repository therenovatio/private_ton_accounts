// Reference implementation of the hash layouts in docs/prototype.md, written
// independently of the circuit. UNAUDITED EXPERIMENT, no real funds.
import { createHash } from 'node:crypto';
import { poseidonNode } from './poseidon.mjs';

export const MASK_253 = (1n << 253n) - 1n;

export const sha256 = (...parts) => {
  const h = createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};
export const tag = (name) => {
  const b = Buffer.alloc(16);
  b.write(name, 'ascii');
  return b;
};
export const toBigInt = (buf) => BigInt('0x' + buf.toString('hex'));
export const toBytes32 = (x) => Buffer.from(x.toString(16).padStart(64, '0'), 'hex');
export const bits = (buf) => [...buf].flatMap((byte) => [7, 6, 5, 4, 3, 2, 1, 0].map((i) => (byte >> i) & 1));

function assert32(...bufs) {
  for (const b of bufs) if (b.length !== 32) throw new Error('expected 32 bytes');
}

export function walletCommitment(walletSalt, slotIndex) {
  assert32(walletSalt);
  const index = Buffer.alloc(4);
  index.writeUInt32BE(slotIndex);
  return sha256(tag('paa.wallet.v0'), walletSalt, index);
}

export function keyCommit(sk) {
  assert32(sk);
  return sha256(tag('paa.key.v0'), sk);
}

export const SCHEME_HASH_PREIMAGE = 0;

export function policyLeaf(policySalt, schemeId, commit) {
  assert32(policySalt, commit);
  return sha256(tag('paa.leaf.v0'), policySalt, Buffer.from([schemeId]), commit);
}

export function pubHash(root, commitment, paymentHash) {
  assert32(root, commitment, paymentHash);
  return toBigInt(sha256(root, commitment, paymentHash)) & MASK_253;
}

// A node hash turns a 32-byte leaf into a node, combines two nodes, and encodes
// a node as the 32-byte root and as circuit input signals.
export const nodeHashes = {
  sha256: {
    fromLeaf: (leaf) => leaf,
    combine: (l, r) => sha256(tag('paa.node.v0'), l, r),
    toRoot: (node) => node,
    toSignals: (node) => bits(node),
  },
  poseidon: {
    fromLeaf: (leaf) => poseidonNode(toBigInt(leaf.subarray(0, 16)), toBigInt(leaf.subarray(16))),
    combine: poseidonNode,
    toRoot: toBytes32,
    toSignals: (node) => [node.toString()],
  },
};

export const EMPTY_LEAF = Buffer.alloc(32);

// Sparse Merkle tree. `leaves` maps slot index to a 32-byte leaf; every other
// slot holds the all-zero leaf.
export function buildTree(hashName, depth, leaves) {
  const h = nodeHashes[hashName];
  let empty = h.fromLeaf(EMPTY_LEAF);
  let level = new Map([...leaves].map(([i, leaf]) => [i, h.fromLeaf(leaf)]));
  const levels = [];
  for (let d = 0; d < depth; d++) {
    levels.push({ level, empty });
    const next = new Map();
    for (const i of level.keys()) {
      const parent = Math.floor(i / 2);
      if (next.has(parent)) continue;
      next.set(parent, h.combine(level.get(2 * parent) ?? empty, level.get(2 * parent + 1) ?? empty));
    }
    empty = h.combine(empty, empty);
    level = next;
  }
  return {
    root: h.toRoot(level.get(0) ?? empty),
    siblings(slotIndex) {
      return levels.map(({ level, empty }, d) => {
        const i = Math.floor(slotIndex / 2 ** d);
        return level.get(i % 2 === 0 ? i + 1 : i - 1) ?? empty;
      });
    },
  };
}

export function circuitInput(hashName, { walletSalt, slotIndex, policySalt, sk, siblings, paymentHash, pubHash }) {
  return {
    pubHash: pubHash.toString(),
    walletSalt: bits(walletSalt),
    slotIndex,
    policySalt: bits(policySalt),
    sk: bits(sk),
    siblings: siblings.map(nodeHashes[hashName].toSignals),
    paymentHash: bits(paymentHash),
  };
}

// Obviously fake secrets that count upwards: test data only. No two bytes of a
// field are equal and the slot has high and low bits set, so that a mistake in
// the order of bytes, or an ignored slot bit, changes the result.
export function dummySpend(hashName, depth) {
  const count = (first) => Buffer.from(Array.from({ length: 32 }, (_, i) => (first + i) % 256));
  const leafOf = (owner) => policyLeaf(owner.policySalt, SCHEME_HASH_PREIMAGE, keyCommit(owner.sk));
  const slotIndex = 0xa5c36 % 2 ** depth; // slot 2 at depth 2, slot 0 at depth 1
  const secrets = { walletSalt: count(0x00), slotIndex, policySalt: count(0x20), sk: count(0x40) };
  // Chosen so that the top three bits, which pubHash drops, are not all zero.
  const paymentHash = count(0x71);
  const stranger = { slotIndex: 1, policySalt: count(0x80), sk: count(0xa0) };
  const neighbour = { slotIndex: slotIndex ^ 1, policySalt: count(0xc0), sk: count(0xe0) };
  // At depth 1 the neighbour replaces the stranger, because both have slot 1.
  const owners = [stranger, secrets, neighbour];
  const tree = buildTree(hashName, depth, new Map(owners.map((o) => [o.slotIndex, leafOf(o)])));
  const commitment = walletCommitment(secrets.walletSalt, secrets.slotIndex);
  return {
    ...secrets,
    neighbour,
    tree,
    root: tree.root,
    commitment,
    paymentHash,
    siblings: tree.siblings(secrets.slotIndex),
    pubHash: pubHash(tree.root, commitment, paymentHash),
  };
}
