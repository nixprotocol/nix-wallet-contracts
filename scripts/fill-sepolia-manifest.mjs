#!/usr/bin/env node
// Fill 128s/deployments/sepolia.json after the 128s Sepolia broadcast.
//
// Verifies the observed runtime codehashes supplied from `cast code` against
// the compiled artifacts in 128s/contracts/out (so a wrong/stale build or a
// typo cannot enter the manifest), derives the PQWallet runtime codehash from
// the compiled artifact, validates the deployment metadata, and writes the
// manifest in the style of wallet/deployments/sepolia.json.
//
// Usage:
//   node 128s/scripts/fill-sepolia-manifest.mjs \
//     --deployer 0x... \
//     --verifier-address 0x... --verifier-codehash 0x... \
//     --verifier-tx 0x... --verifier-nonce N --verifier-gas-used N \
//     --factory-address 0x... --factory-codehash 0x... \
//     --factory-tx 0x... --factory-nonce N --factory-gas-used N \
//     --block-number N --block-timestamp UNIX_SECONDS \
//     [--wallet-codehash 0x...] \
//     [--source-archive PATH] [--source-sha256 HEX] \
//     [--status live] [--notes TEXT] [--out PATH]
//
// `--block-number` is the factory deployment block (the deployment completes
// there); `--block-timestamp` is that block's timestamp (cast block <n>
// --field timestamp).

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
// keccak-256 of a hex-encoded byte string (0x optional), via Foundry's cast.
// No JS library dependency: this repository is Solidity-only.
function keccakHex(hex) {
  const clean = String(hex).replace(/^0x/, '');
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error('keccakHex: expected a non-empty even-length hex string');
  }
  return execFileSync('cast', ['keccak', '0x' + clean], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }).trim();
}
const OUT = path.join(REPO_ROOT, 'out');

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) throw new Error(`unexpected argument ${a}`);
    const key = a.slice(2);
    if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) out[key] = argv[++i];
    else out[key] = true;
  }
  return out;
}
const args = parseArgs(process.argv.slice(2));

function requireString(key) {
  const v = args[key];
  if (typeof v !== 'string' || v.length === 0) throw new Error(`--${key} is required`);
  return v;
}
function optionalString(key) {
  const v = args[key];
  return v === undefined ? null : (typeof v === 'string' && v.length > 0 ? v : null);
}
function parseUint(key, { allowZero = true } = {}) {
  const v = requireString(key);
  if (!/^\d+$/.test(v)) throw new Error(`--${key} must be a non-negative integer`);
  const n = Number(v);
  if (!Number.isSafeInteger(n) || (!allowZero && n === 0)) throw new Error(`--${key} out of range`);
  return n;
}
function assertAddress(v, name) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(v)) throw new Error(`${name} must be a 20-byte 0x address`);
  return v;
}
function assertHash(v, name) {
  if (!/^0x[0-9a-fA-F]{64}$/.test(v)) throw new Error(`${name} must be a 32-byte 0x hash`);
  return v.toLowerCase();
}
function readArtifact(relPath) {
  const full = path.join(OUT, relPath);
  if (!fs.existsSync(full)) throw new Error(`missing artifact ${full}; run \`forge build\` in 128s/contracts first`);
  return JSON.parse(fs.readFileSync(full, 'utf8'));
}

const verifierArt = readArtifact('SLHDSA_SHA2_128s_Verifier.sol/SLHDSA_SHA2_128s_Verifier.json');
const factoryArt = readArtifact('PQWalletFactory.sol/PQWalletFactory.json');
const walletArt = readArtifact('PQWallet.sol/PQWallet.json');
const expected = {
  verifierCodehash: keccakHex(verifierArt.deployedBytecode.object),
  verifierInitcodeHash: keccakHex(verifierArt.bytecode.object),
  factoryCodehash: keccakHex(factoryArt.deployedBytecode.object),
  factoryInitcodeHash: keccakHex(factoryArt.bytecode.object),
  walletCodehash: keccakHex(walletArt.deployedBytecode.object),
};

const observedVerifierCodehash = assertHash(requireString('verifier-codehash'), '--verifier-codehash');
const observedFactoryCodehash = assertHash(requireString('factory-codehash'), '--factory-codehash');
if (observedVerifierCodehash !== expected.verifierCodehash) {
  throw new Error(`verifier codehash mismatch: observed ${observedVerifierCodehash}, compiled ${expected.verifierCodehash}`);
}
if (observedFactoryCodehash !== expected.factoryCodehash) {
  throw new Error(`factory codehash mismatch: observed ${observedFactoryCodehash}, compiled ${expected.factoryCodehash}`);
}
const walletCodehashArg = optionalString('wallet-codehash');
if (walletCodehashArg !== null) {
  const observedWallet = assertHash(walletCodehashArg, '--wallet-codehash');
  if (observedWallet !== expected.walletCodehash) {
    throw new Error(`wallet codehash mismatch: observed ${observedWallet}, compiled ${expected.walletCodehash}`);
  }
}

const deployer = assertAddress(requireString('deployer'), '--deployer');
const verifier = assertAddress(requireString('verifier-address'), '--verifier-address');
const factory = assertAddress(requireString('factory-address'), '--factory-address');
if (verifier.toLowerCase() === factory.toLowerCase()) throw new Error('verifier and factory must be distinct addresses');
const verifierTx = assertHash(requireString('verifier-tx'), '--verifier-tx');
const factoryTx = assertHash(requireString('factory-tx'), '--factory-tx');
if (verifierTx === factoryTx) throw new Error('verifier and factory transaction hashes must differ');
const blockNumber = parseUint('block-number', { allowZero: false });

let deployedAt = optionalString('deployed-at');
if (deployedAt === null) {
  const ts = parseUint('block-timestamp', { allowZero: false });
  deployedAt = new Date(ts * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
} else if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(deployedAt)) {
  throw new Error('--deployed-at must be ISO-8601 UTC like 2026-12-23T12:00:00Z');
}

let sourceArchive = null;
let sourceSha256 = null;
const sourceArchiveArg = optionalString('source-archive');
const sourceShaArg = optionalString('source-sha256');
if (sourceArchiveArg !== null) {
  const full = path.resolve(process.cwd(), sourceArchiveArg);
  if (!fs.existsSync(full)) throw new Error(`source archive not found: ${full}`);
  const digest = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
  if (sourceShaArg !== null && sourceShaArg.replace(/^0x/i, '').toLowerCase() !== digest) {
    throw new Error(`source archive SHA-256 mismatch: provided ${sourceShaArg}, observed ${digest}`);
  }
  const rel = path.relative(REPO_ROOT, full);
  sourceArchive = !rel.startsWith('..') && !path.isAbsolute(rel) ? rel : sourceArchiveArg;
  sourceSha256 = digest;
} else if (sourceShaArg !== null) {
  throw new Error('--source-sha256 requires --source-archive');
}

const status = optionalString('status') ?? 'live';
const notesArg = optionalString('notes');
const notes = [
  'Interim testnet-only NixWallet 128s deployment on Sepolia (decision 2026-12-23 #3, Option A).',
  'Deployed from the local nix keystore account via forge create; neither contract has constructor args, an owner, a setter, or an upgrade path.',
  'Verifier/factory runtime codehashes were re-read from Sepolia via cast code + cast keccak and match the compiled artifacts (solc 0.8.28, via_ir, optimizer 200).',
  'walletCodehash is keccak256(type(PQWallet).runtimeCode), derived from the compiled artifact; the wallet constructor args live in storage.',
  'The release trust root is an interim testnet-only root held outside the repo; no external audit has been completed.',
  ...(notesArg ? [notesArg] : []),
].join(' ');

const manifest = {
  status,
  chainId: 11155111,
  network: 'sepolia',
  deployedAt,
  blockNumber,
  deployer,
  verifier,
  verifierCodehash: expected.verifierCodehash,
  verifierInitcodeHash: expected.verifierInitcodeHash,
  verifierVersion: '0x76312e302e300000000000000000000000000000000000000000000000000000',
  schemeVersionId: '0x736c682d6473612d736861322d31323873000000000000000000000000000000',
  factory,
  factoryCodehash: expected.factoryCodehash,
  walletCodehash: expected.walletCodehash,
  transactions: {
    verifier: {
      hash: verifierTx,
      nonce: parseUint('verifier-nonce'),
      gasUsed: parseUint('verifier-gas-used', { allowZero: false }),
    },
    factory: {
      hash: factoryTx,
      nonce: parseUint('factory-nonce'),
      gasUsed: parseUint('factory-gas-used', { allowZero: false }),
    },
  },
  sourceArchive,
  sourceSha256,
  solc: '0.8.28',
  notes,
};

const outPath = args.out !== undefined
  ? path.resolve(process.cwd(), String(args.out))
  : path.join(REPO_ROOT, 'deployments', 'sepolia.json');
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, JSON.stringify(manifest, null, 2) + '\n');
console.log(JSON.stringify({
  ok: true,
  manifest: outPath,
  status: manifest.status,
  verifier: manifest.verifier,
  factory: manifest.factory,
  verifierCodehash: manifest.verifierCodehash,
  factoryCodehash: manifest.factoryCodehash,
  walletCodehash: manifest.walletCodehash,
  blockNumber: manifest.blockNumber,
  deployedAt: manifest.deployedAt,
}, null, 2));
