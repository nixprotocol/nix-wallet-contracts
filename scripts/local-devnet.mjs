#!/usr/bin/env node
// Local anvil devnet for NixWallet 128s (LOCAL TESTING ONLY — no real keys,
// no Sepolia/mainnet deployment). Starts anvil if needed, deploys the in-house
// 128s verifier (v1.0.0), a local-only v1.1.0 wrapper verifier used to exercise
// forward-only upgrades, and the factory; then serves the localhost test
// console (128s/web/local.html) through 128s/web/server.mjs, which proxies
// JSON-RPC to anvil and serves the in-house WASM signer.
// Set LOCAL_DEVNET_RELEASE_POLICY=1 to enforce the 128s release-status policy
// and RPC quorum in the React UI (generates a fresh test trust/update bundle).

import { spawn, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..'); // the contracts repository root
const CONTRACTS = ROOT;
const APP_WEB = path.resolve(ROOT, '..', 'nix-wallet');
const WEB = path.join(APP_WEB, '128s', 'web');
const CONFIG_PATH = path.join(WEB, 'local-config.json');
const LOCAL_RELEASE_DIR = path.join(WEB, 'local-release');
const APP_ENV_PATH = path.join(APP_WEB, '.env.128s.local');
// Verify the pinned packages before resolving/importing any package module
// (the integrity check reads packages as data only).
try {
  execFileSync(process.execPath, [path.join(APP_WEB, 'scripts', 'check-wasm-128s-integrity.mjs')], {
    cwd: APP_WEB,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
} catch (error) {
  const detail = `${error.stderr?.toString?.() || ''}${error.stdout?.toString?.() || ''}`.trim()
    || error.message || String(error);
  console.error(`refusing to start: 128s package integrity check failed\n${detail}`);
  process.exit(1);
}
const webRequire = createRequire(path.join(APP_WEB, 'package.json'));
const LIB_ROOT = path.dirname(webRequire.resolve('nixwallet-128s/package.json'));
const loadLib = (rel) => import(pathToFileURL(path.join(LIB_ROOT, 'src', rel)).href);
const { encodeParams, T } = await loadLib('abi.mjs');
const { keccak256 } = await loadLib('keccak.mjs');
const { bytesToHex, hexToBytes, utf8, bytes32Label } = await loadLib('bytes.mjs');

let RPC_URL = null; // selected in main(): reuse a local chainId-31337 anvil or start one on a free port
const PORT = process.env.LOCAL_PORT || '5174';
const VITE_PORT = process.env.LOCAL_VITE_PORT || '5175';
const ANVIL_PORT_START = Number(process.env.LOCAL_RPC_PORT || 8546);
const CHAIN_ID = 31337n;

let rpcId = 0;
async function rpc(method, params = [], url = RPC_URL) {
  if (!url) throw new Error('RPC URL not selected');
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method, params }),
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
  const j = await res.json();
  if (j.error) throw new Error(`${method}: ${j.error.message || JSON.stringify(j.error)}`);
  return j.result;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function rpcUp(url = RPC_URL) {
  try {
    const cid = await rpc('eth_chainId', [], url);
    return BigInt(cid);
  } catch {
    return null;
  }
}

function bytecodeOf(name) {
  const out = execFileSync('forge', ['inspect', name, 'bytecode'], {
    cwd: CONTRACTS, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024,
  }).trim();
  if (!/^0x[0-9a-fA-F]+$/.test(out)) throw new Error(`could not read bytecode for ${name}`);
  return out;
}

async function waitReceipt(hash, timeoutMs = 30000) {
  const start = Date.now();
  for (;;) {
    const r = await rpc('eth_getTransactionReceipt', [hash]);
    if (r) {
      if (r.status !== '0x1') throw new Error(`transaction reverted: ${hash}`);
      return r;
    }
    if (Date.now() - start > timeoutMs) throw new Error(`timeout waiting for receipt ${hash}`);
    await sleep(100);
  }
}

async function deploy(from, data, label) {
  const est = BigInt(await rpc('eth_estimateGas', [{ from, data }]));
  const gas = '0x' + (est * 12n / 10n + 50000n).toString(16);
  const hash = await rpc('eth_sendTransaction', [{ from, data, gas }]);
  const receipt = await waitReceipt(hash);
  const address = receipt.contractAddress.toLowerCase();
  console.log(`deployed ${label}: ${address} (tx ${hash})`);
  return address;
}

const selector = (sig) => '0x' + bytesToHex(keccak256(utf8(sig)).subarray(0, 4));

async function call(to, sig, types = [], values = []) {
  const data = values.length === 0 ? selector(sig) : selector(sig) + bytesToHex(encodeParams(types, values));
  return rpc('eth_call', [{ to, data }, 'latest']);
}

async function readVerifier(address) {
  const scheme = '0x' + bytesToHex(await ethCallBytes(address, 'schemeVersionId()'));
  const version = '0x' + bytesToHex(await ethCallBytes(address, 'version()'));
  const code = await rpc('eth_getCode', [address, 'latest']);
  const codehash = '0x' + bytesToHex(keccak256(hexToBytes(code)));
  return { address, schemeVersionId: scheme, version, codehash };
}

async function ethCallBytes(to, sig) {
  const ret = await call(to, sig);
  return hexToBytes(ret);
}

async function existingDeploymentOk() {
  if (!fs.existsSync(CONFIG_PATH)) return false;
  try {
    const c = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
    if (Number(c.chainId) !== Number(CHAIN_ID)) return false;
    if (!c.factory || !Array.isArray(c.verifiers) || c.verifiers.length < 2) return false;
    const addrs = [c.factory, ...c.verifiers.map((v) => v.address)];
    for (const a of addrs) {
      const code = await rpc('eth_getCode', [a, 'latest']);
      if (!code || code === '0x') return false;
    }
    return c;
  } catch {
    return false;
  }
}

async function deployAll() {
  const accounts = await rpc('eth_accounts');
  if (!accounts.length) throw new Error('anvil returned no unlocked accounts');
  const from = accounts[0];

  const verifierV1 = await deploy(from, bytecodeOf('SLHDSA_SHA2_128s_Verifier'), 'SLHDSA_SHA2_128s_Verifier (v1.0.0)');
  const wrapperInit = bytecodeOf('LocalVerifierV11') + bytesToHex(encodeParams([T.address], [verifierV1]));
  const verifierV11 = await deploy(from, wrapperInit, 'LocalVerifierV11 (v1.1.0, local test only)');
  const factory = await deploy(from, bytecodeOf('PQWalletFactory'), 'PQWalletFactory');

  const v1 = await readVerifier(verifierV1);
  const v11 = await readVerifier(verifierV11);
  if (BigInt(v1.version) !== BigInt('0x' + bytesToHex(bytes32Label('v1.0.0')))) throw new Error('v1 version mismatch');
  if (BigInt(v11.version) !== BigInt('0x' + bytesToHex(bytes32Label('v1.1.0')))) throw new Error('v1.1 version mismatch');
  if (BigInt(v1.schemeVersionId) !== BigInt('0x' + bytesToHex(bytes32Label('slh-dsa-sha2-128s')))) throw new Error('v1 scheme mismatch');

  const config = {
    localOnly: true,
    note: 'Local anvil devnet only. No real keys, no Sepolia/mainnet deployment. v1.1.0 is a local test wrapper verifier used to exercise forward-only upgrades.',
    chainId: Number(CHAIN_ID),
    rpcProxyPath: '/rpc',
    deployer: from,
    factory,
    verifiers: [
      { label: 'v1.0.0', role: 'in-house SLH-DSA-SHA2-128s verifier', ...v1 },
      { label: 'v1.1.0', role: 'local test wrapper (forwards to v1.0.0)', ...v11 },
    ],
  };
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(config, null, 2) + '\n');
  console.log(`wrote ${path.relative(ROOT, CONFIG_PATH)}`);
  return config;
}

// Local quorum provider proxy: anvil always reports the genesis block for the
// 'finalized' tag, so map eth_getBlockByNumber('finalized') to 'latest' for
// local release-policy testing. Local test tooling only: read-only RPC methods
// are allowlisted, localhost origins are required, and request size is bounded.
function startQuorumProxy(upstreamUrl) {
  const ALLOWED_METHODS = new Set([
    'eth_chainId', 'eth_blockNumber', 'eth_getBlockByNumber', 'eth_getCode', 'eth_call',
  ]);
  const isLocalOrigin = (origin) => !origin || /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(origin);
  const rejectUnsafe = (req, res) => {
    if (!isLocalOrigin(req.headers.origin)) {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32001, message: 'origin not allowed' } }));
      return true;
    }
    return false;
  };
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const origin = req.headers.origin;
      const CORS = {
        ...(origin ? { 'access-control-allow-origin': origin, vary: 'Origin' } : {}),
        'access-control-allow-headers': 'content-type',
        'access-control-allow-methods': 'POST, OPTIONS',
      };
      if (req.method === 'OPTIONS') {
        if (!isLocalOrigin(origin)) { res.writeHead(403); res.end(); return; }
        res.writeHead(204, CORS); res.end(); return;
      }
      if (req.method !== 'POST') { res.writeHead(405, CORS); res.end('POST only'); return; }
      if (rejectUnsafe(req, res)) return;
      const chunks = [];
      let size = 0;
      req.on('data', (c) => {
        size += c.length;
        if (size > 65536) { req.destroy(); return; }
        chunks.push(c);
      });
      req.on('end', async () => {
        try {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          const normalizePayload = (p) => {
            if (!p || typeof p !== 'object' || !ALLOWED_METHODS.has(p.method)) return null;
            if (p.method === 'eth_getBlockByNumber') {
              if (!Array.isArray(p.params) || !['finalized', 'latest'].includes(p.params[0])) return null;
              if (p.params[0] === 'finalized') p.params = ['latest', ...p.params.slice(1)];
            }
            return p;
          };
          const forward = async (payload) => {
            const r = await fetch(upstreamUrl, {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify(payload),
            });
            return { status: r.status, text: await r.text() };
          };
          if (Array.isArray(body)) {
            const normalized = body.map((item) => {
              const copy = JSON.parse(JSON.stringify(item));
              return normalizePayload(copy);
            });
            if (normalized.some((x) => x === null)) {
              res.writeHead(403, { ...CORS, 'content-type': 'application/json' });
              res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32601, message: 'method not allowed on local quorum proxy' } }));
              return;
            }
            const out = [];
            for (const p of normalized) out.push(JSON.parse((await forward(p)).text));
            res.writeHead(200, { ...CORS, 'content-type': 'application/json' });
            res.end(JSON.stringify(out));
            return;
          }
          const normalized = normalizePayload(body);
          if (!normalized) {
            res.writeHead(403, { ...CORS, 'content-type': 'application/json' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: body?.id ?? null, error: { code: -32601, message: 'method not allowed on local quorum proxy' } }));
            return;
          }
          const r = await forward(normalized);
          res.writeHead(r.status, { ...CORS, 'content-type': 'application/json' });
          res.end(r.text);
        } catch (err) {
          res.writeHead(500, { ...CORS, 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: { message: String(err) } }));
        }
      });
    });
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, url: `http://127.0.0.1:${server.address().port}` });
    });
  });
}

// Local-only static release-metadata server (GET of the two generated bundle
// files, localhost origins only). Keeps local trust/update fixtures out of the
// production Vite public/ directory.
function startReleaseServer(dir) {
  const isLocalOrigin = (origin) => !origin || /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(origin);
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      if (!isLocalOrigin(req.headers.origin)) { res.writeHead(403); res.end('origin not allowed'); return; }
      if (req.method !== 'GET') { res.writeHead(405); res.end('GET only'); return; }
      const name = new URL(req.url, 'http://127.0.0.1').pathname.replace(/^\/+/, '');
      if (name !== '128s-trust.json' && name !== '128s-update.json') {
        res.writeHead(404); res.end('not found'); return;
      }
      const file = path.join(dir, name);
      if (!fs.existsSync(file)) { res.writeHead(404); res.end('not found'); return; }
      const origin = req.headers.origin;
      res.writeHead(200, {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        ...(origin ? { 'access-control-allow-origin': origin, vary: 'Origin' } : {}),
      });
      fs.createReadStream(file).pipe(res);
    });
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, url: `http://127.0.0.1:${server.address().port}` });
    });
  });
}

async function pickRpc(children) {
  // Reuse an existing local chainId-31337 anvil (e.g., one you started), or
  // start a fresh anvil on the first free port. Never deploy to an unknown
  // chain; if a port has a different chainId, move on to the next port.
  for (let port = ANVIL_PORT_START; port < ANVIL_PORT_START + 20; port++) {
    const url = `http://127.0.0.1:${port}`;
    const existing = await rpcUp(url);
    if (existing !== null) {
      if (existing === CHAIN_ID) {
        RPC_URL = url;
        console.log(`using existing local chainId ${CHAIN_ID} RPC at ${url}`);
        return null;
      }
      continue;
    }
    console.log(`starting anvil on 127.0.0.1:${port} (chainId ${CHAIN_ID})...`);
    const anvil = spawn('anvil', ['--host', '127.0.0.1', '--port', String(port), '--chain-id', String(CHAIN_ID), '--silent'], {
      stdio: 'inherit',
    });
    anvil.on('exit', (code) => { if (code !== null && code !== 0) console.error(`anvil exited with code ${code}`); });
    for (let i = 0; i < 150; i++) {
      const cid = await rpcUp(url);
      if (cid !== null) {
        if (cid === CHAIN_ID) {
          RPC_URL = url;
          return anvil;
        }
        break;
      }
      await sleep(100);
    }
    try { anvil.kill('SIGTERM'); } catch {}
  }
  throw new Error(`could not find a free local anvil port >= ${ANVIL_PORT_START} with chainId ${CHAIN_ID}`);
}

async function main() {
  const children = [];
  process.on('exit', () => {
    for (const c of children) { try { c.kill('SIGTERM'); } catch {} }
  });
  const anvil = await pickRpc(children);
  const startedAnvil = Boolean(anvil);
  if (anvil) children.push(anvil);

  const existing = await existingDeploymentOk();
  if (existing) {
    console.log('reusing existing local deployment from web/local-config.json');
  } else {
    await deployAll();
  }

  const config = existing || JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
  // Write the existing NixWallet React app's 128s-local env and launch its Vite
  // dev server. The legacy default env (.env.local / .env.development.local) is
  // untouched; Vite mode `128s` loads .env.128s.local overrides.
  const factoryCode = await rpc('eth_getCode', [config.factory, 'latest']);
  const factoryCodehash = '0x' + bytesToHex(keccak256(hexToBytes(factoryCode)));
  const v1 = config.verifiers.find((v) => v.label === 'v1.0.0');
  const v11 = config.verifiers.find((v) => v.label === 'v1.1.0');
  const releasePolicyMode = process.env.LOCAL_DEVNET_RELEASE_POLICY === '1';
  const policyEnv = [];
  const quorumProxies = [];
  const releaseServerRef = { server: null };
  if (releasePolicyMode) {
    quorumProxies.push(await startQuorumProxy(RPC_URL));
    quorumProxies.push(await startQuorumProxy(RPC_URL));
    fs.mkdirSync(LOCAL_RELEASE_DIR, { recursive: true });
    const v1Initcode = bytecodeOf('SLHDSA_SHA2_128s_Verifier');
    const genArgs = [
      path.join(APP_WEB, '128s', 'scripts', 'generate-release-bundle.mjs'),
      '--chain-id', String(config.chainId), '--is-testnet',
      '--verifier-address', v1.address,
      '--verifier-version', v1.label,
      '--verifier-codehash', v1.codehash,
      '--verifier-initcode-hex', v1Initcode,
    ];
    if (v11) {
      const targetInitcode = '0x' + bytecodeOf('LocalVerifierV11').slice(2)
        + bytesToHex(encodeParams([T.address], [v1.address]));
      genArgs.push(
        '--target-address', v11.address,
        '--target-version', v11.label,
        '--target-codehash', v11.codehash,
        '--target-initcode-hex', targetInitcode,
        '--target-source-path', path.join(CONTRACTS, 'test', 'mocks', 'LocalVerifierV11.sol'),
      );
    }
    genArgs.push('--out-dir', LOCAL_RELEASE_DIR);
    const genOut = execFileSync(process.execPath, genArgs, { encoding: 'utf8' });
    const meta = JSON.parse(genOut.slice(genOut.indexOf('{')));
    const releaseServer = await startReleaseServer(LOCAL_RELEASE_DIR);
    releaseServerRef.server = releaseServer.server;
    const providers = JSON.stringify([
      { id: 'local-a', operator: 'local-operator-a', url: quorumProxies[0].url },
      { id: 'local-b', operator: 'local-operator-b', url: quorumProxies[1].url },
    ]);
    policyEnv.push(
      'VITE_LOCAL_DEV_PROVIDER=false',
      `VITE_RPC_PROVIDERS=${providers}`,
      `VITE_RELEASE_TRUST_URL=${releaseServer.url}/128s-trust.json`,
      `VITE_RELEASE_TRUST_SHA256=${meta.trustSha256}`,
      `VITE_RELEASE_UPDATE_URL=${releaseServer.url}/128s-update.json`,
    );
    console.log(`release-policy mode: wrote ${path.relative(ROOT, LOCAL_RELEASE_DIR)}/128s-{trust,update}.json (local-test ephemeral keys; regenerated each start)`);
    console.log(`local release metadata server: ${releaseServer.url}`);
  } else {
    policyEnv.push('VITE_LOCAL_DEV_PROVIDER=true');
  }
  const envLines = [
    'VITE_WALLET_SCHEME=128s',
    `VITE_RPC_URL=${RPC_URL}`,
    `VITE_CHAIN_ID=${config.chainId}`,
    'VITE_CHAIN_NAME=Anvil 128s local',
    `VITE_FACTORY_ADDRESS=${config.factory}`,
    `VITE_EXPECTED_FACTORY_CODEHASH=${factoryCodehash}`,
    `VITE_EXPECTED_VERIFIER_CODEHASH=${v1.codehash}`,
    `VITE_ACTIVE_VERIFIER_ADDRESS=${v1.address}`,
    `VITE_ACTIVE_VERIFIER_VERSION=${v1.version}`,
    `VITE_ACTIVE_VERIFIER_CODEHASH=${v1.codehash}`,
    ...policyEnv,
    'VITE_USE_MOCK_SIGNER=false',
    '',
  ];
  fs.writeFileSync(APP_ENV_PATH, envLines.join('\n'));
  // The 128s signer WASM is served from the pinned slh-dsa-sha2-128s-signer
  // package via the Vite app; nothing is copied into web/public/. Fail closed
  // if the vendored package pins/artifacts are missing or modified.
  const integrityCheck = path.join(APP_WEB, 'scripts', 'check-wasm-128s-integrity.mjs');
  try {
    execFileSync(process.execPath, [integrityCheck], { cwd: APP_WEB, stdio: 'inherit' });
  } catch {
    throw new Error('128s signer package integrity check failed; run `npm install` in the wallet web app (nix-wallet) and re-run local-devnet.');
  }
  console.log(`wrote ${path.relative(ROOT, APP_ENV_PATH)} (128s signer served from pinned package)`);

  const server = spawn(process.execPath, [path.join(WEB, 'server.mjs')], {
    cwd: WEB,
    env: { ...process.env, PORT, LOCAL_RPC_URL: RPC_URL },
    stdio: 'inherit',
  });
  children.push(server);

  const viteBin = path.join(APP_WEB, 'node_modules', '.bin', 'vite');
  if (process.env.LOCAL_DEVNET_SKIP_VITE === '1') {
    console.log('skipping Vite dev server (LOCAL_DEVNET_SKIP_VITE=1); env and release bundle are written');
  } else if (fs.existsSync(viteBin)) {
    const vite = spawn(viteBin, ['--mode', '128s', '--host', '127.0.0.1', '--port', VITE_PORT, '--strictPort', '--bypass-lock'], {
      cwd: APP_WEB,
      env: { ...process.env },
      stdio: 'inherit',
    });
    children.push(vite);
    vite.on('exit', (code) => { if (code !== null && code !== 0) console.error(`vite exited with code ${code}`); });
  } else {
    console.log('wallet web app node_modules missing; run `npm install` in nix-wallet to launch the wallet UI (Vite)');
  }

  console.log('\nLocal NixWallet 128s devnet ready:');
  console.log(`  wallet UI (existing React app, 128s mode): http://127.0.0.1:${VITE_PORT}/` + (releasePolicyMode ? ' (release policy + quorum enforced)' : ' (local-devnet bypass)'));
  console.log(`  local test console: http://127.0.0.1:${PORT}/local.html`);
  console.log(`  JSON-RPC: ${RPC_URL} (wallet UI uses it directly; console uses same-origin /rpc)`);
  console.log('Press Ctrl-C to stop.');
  if (!startedAnvil) console.log('(an external anvil/RPC is being used and will not be stopped on exit)');

  const shutdown = (code = 0) => {
    for (const proxy of quorumProxies) { try { proxy.server.close(); } catch {} }
    if (releaseServerRef.server) { try { releaseServerRef.server.close(); } catch {} }
    for (const c of children) {
      try { c.kill('SIGTERM'); } catch {}
    }
    process.exit(code);
  };
  process.on('SIGINT', () => shutdown(0));
  process.on('SIGTERM', () => shutdown(0));
  server.on('exit', (code) => shutdown(code ?? 0));
}

main().catch((err) => {
  console.error(err.stack || err.message || err);
  process.exit(1);
});
