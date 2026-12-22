// Optional: downloads the official rapidsnark prover (LGPL-3.0) into build/ and
// checks its SHA-256. v0.1.0 is the first release with BLS12-381 Groth16.
import { createHash } from 'node:crypto';
import { chmodSync, mkdirSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { RAPIDSNARK, run } from './lib/zk.mjs';

const VERSION = 'v0.1.0';
const BUILDS = {
  'darwin-arm64': ['macOS-arm64', '796bb2a6dfb62319ebb3fb48459d5c246c1cb1981ebd31a9ffce662c0f962aa0'],
  'darwin-x64': ['macOS-x86_64', '7d10b054a1a1a3a0a60f59ff78b79b7953f206cabfb71e36a8e4f22fc1da6195'],
  'linux-arm64': ['linux-arm64', 'c6e6858111c6518a8ea5808b43e6900091b1d5d006c4fbe8a61727bf1c13a4b5'],
  'linux-x64': ['linux-x86_64', 'b0a57c58a0d6ec39f2d5f1930411a56ca21d2d49030ce0216c70e14a5a33f392'],
};

const build = BUILDS[`${process.platform}-${process.arch}`];
if (!build) throw new Error(`no rapidsnark build for ${process.platform}-${process.arch}`);
const [platform, sha256] = build;
const folder = `rapidsnark-${platform}-${VERSION}`;
const response = await fetch(`https://github.com/iden3/rapidsnark/releases/download/${VERSION}/${folder}.zip`);
if (!response.ok) throw new Error(`download failed: HTTP ${response.status}`);
const zip = Buffer.from(await response.arrayBuffer());
const actual = createHash('sha256').update(zip).digest('hex');
if (actual !== sha256) throw new Error(`checksum mismatch: ${actual}`);

const dir = dirname(RAPIDSNARK);
mkdirSync(dir, { recursive: true });
writeFileSync(`${dir}/release.zip`, zip);
run('unzip', ['-o', '-q', `${dir}/release.zip`, `${folder}/bin/prover`, '-d', dir]);
renameSync(`${dir}/${folder}/bin/prover`, RAPIDSNARK);
chmodSync(RAPIDSNARK, 0o755);
console.log(`rapidsnark ${VERSION} installed in ${dir}`);
