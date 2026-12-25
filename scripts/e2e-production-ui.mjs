#!/usr/bin/env node
// Manual headless-Chrome E2E test for the 128s production UI wiring.
//
// Starts a local anvil devnet in release-policy mode (LOCAL_DEVNET_RELEASE_POLICY=1):
//   - anvil + deployed verifier/factory (deterministic local addresses)
//   - generated signed release trust root + update bundle served by the localhost release server
//   - Vite React app with VITE_WALLET_SCHEME=128s, pinned trust URL + SHA-256,
//     release-policy enforcement and two RPC provider entries (same local anvil)
// Then drives Chrome over CDP:
//   1. /security/release shows verified/fresh release state, entries, quorum,
//      and the revoked-authorizer acknowledgment control.
//   2. /security/deploy-then-rotate renders the guided flow and links.
//   3. /security/restore verifies a deployed-wallet backup using the real
//      WASM signer (integrity-checked fetch), quorum read, derived key, and
//      release state -> attachable; then blocks with a quorum failure when the
//      RPC endpoint is blocked.
//
// Requires: anvil, forge, Google Chrome (CHROME_BIN override). No OpenSSL dependency
// (release bundles are signed by the in-house SLH-DSA-SHA2-128s signer).
// Run: node 128s/scripts/e2e-production-ui.mjs

import { spawn, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..'); // the contracts repository root
const WEB = path.resolve(ROOT, '..', 'nix-wallet');
const CONSOLE = path.join(WEB, '128s', 'web');
// Verify the pinned packages before resolving/importing any package module
// (the integrity check reads packages as data only).
execFileSync(process.execPath, [path.join(WEB, 'scripts', 'check-wasm-128s-integrity.mjs')], {
  cwd: WEB,
  stdio: ['ignore', 'pipe', 'pipe'],
});
const webRequire = createRequire(path.join(WEB, 'package.json'));
const SIGNER_ROOT = path.dirname(webRequire.resolve('slh-dsa-sha2-128s-signer/package.json'));
const LIB_ROOT = path.dirname(webRequire.resolve('nixwallet-128s/package.json'));
const loadLib = (rel) => import(pathToFileURL(path.join(LIB_ROOT, 'src', rel)).href);
const { SLH128sSigner } = await import(pathToFileURL(path.join(SIGNER_ROOT, 'slh128s-signer.mjs')).href);
const { bytesToHex, bytes32Label, hexToBytes, utf8 } = await loadLib('bytes.mjs');
const { keccak256 } = await loadLib('keccak.mjs');
const { encodeParams, T } = await loadLib('abi.mjs');
const { buildBackup } = await loadLib('backup.mjs');
const APP_ENV = path.join(WEB, '.env.128s.local');
const LOCAL_CONFIG = path.join(CONSOLE, 'local-config.json');
const LOCAL_RELEASE_DIR = path.join(CONSOLE, 'local-release');
const CHROME = process.env.CHROME_BIN || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ' +
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

async function rpcCall(url, method, params = []) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
  const j = await res.json();
  if (j.error) throw new Error(`${method}: ${j.error.message || JSON.stringify(j.error)}`);
  return j.result;
}

const selector = (sig) => '0x' + bytesToHex(keccak256(utf8(sig)).subarray(0, 4));

function parseEnvFile(file) {
  const out = {};
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    const m = line.match(/^([A-Z0-9_]+)=(.*)$/);
    if (m) out[m[1]] = m[2];
  }
  return out;
}

function snapshot(file) {
  return fs.existsSync(file) ? fs.readFileSync(file) : null;
}
function restore(file, content) {
  if (content === null) { try { fs.rmSync(file); } catch {} }
  else { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, content); }
}

async function waitForVite(port, childLogs, timeoutMs = 60000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(2000) });
      if (res.ok) return;
    } catch { /* retry */ }
    if (childLogs().some((l) => /exited with code|error|Error/.test(l) && !/vite exited/.test(l))) {
      throw new Error(`local-devnet exited early:\n${childLogs().slice(-25).join('\n')}`);
    }
    await sleep(200);
  }
  throw new Error(`Vite did not become ready on port ${port}:\n${childLogs().slice(-25).join('\n')}`);
}

function launchChrome(profileDir, port) {
  const proc = spawn(CHROME, [
    '--headless=new',
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${profileDir}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-background-networking',
    'about:blank',
  ], { stdio: ['ignore', 'ignore', 'pipe'] });
  return proc;
}

async function connectPage(port) {
  const deadline = Date.now() + 20000;
  let target = null;
  while (Date.now() < deadline) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      target = list.find((t) => t.type === 'page');
      if (target) break;
    } catch { /* retry */ }
    await sleep(150);
  }
  if (!target) throw new Error('Chrome CDP page target not ready');
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  let id = 0;
  const pending = new Map();
  ws.addEventListener('message', (e) => {
    const m = JSON.parse(e.data);
    if (m.id && pending.has(m.id)) {
      const { resolve, reject } = pending.get(m.id);
      pending.delete(m.id);
      if (m.error) reject(new Error(JSON.stringify(m.error)));
      else resolve(m.result);
    }
  });
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true });
    ws.addEventListener('error', reject, { once: true });
  });
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const i = ++id;
    pending.set(i, { resolve, reject });
    ws.send(JSON.stringify({ id: i, method, params }));
  });
  const consoleLogs = [];
  ws.addEventListener('message', (e) => {
    const m = JSON.parse(e.data);
    if (m.method === 'Runtime.consoleAPICalled') {
      consoleLogs.push(`[console.${m.params.type}] ` + m.params.args.map((a) => a.value ?? a.description ?? '').join(' '));
    } else if (m.method === 'Runtime.exceptionThrown') {
      consoleLogs.push(`[exception] ` + (m.params.exceptionDetails?.exception?.description || m.params.exceptionDetails?.text || ''));
    }
  });
  await send('Runtime.enable');
  await send('Page.enable');
  await send('Network.enable');
  return { ws, send, consoleLogs };
}

async function evalJs(send, expression, awaitPromise = false) {
  const res = await send('Runtime.evaluate', {
    expression,
    awaitPromise,
    returnByValue: true,
    timeout: 120000,
  });
  if (res.exceptionDetails) {
    throw new Error(`page exception: ${res.exceptionDetails.text || JSON.stringify(res.exceptionDetails)}`);
  }
  return res.result?.value;
}

async function waitForText(send, text, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  const needle = String(text).toLowerCase();
  let last = '';
  while (Date.now() < deadline) {
    last = await evalJs(send, 'document.body ? document.body.innerText : ""');
    if (typeof last === 'string' && last.toLowerCase().includes(needle)) return last;
    await sleep(200);
  }
  throw new Error(`timed out waiting for text ${JSON.stringify(text)}; body excerpt:\n${String(last).slice(0, 1200)}\n...\n${String(last).slice(-2500)}`);
}

async function gotoHash(send, url) {
  await send('Page.navigate', { url });
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    const ready = await evalJs(send, 'document.readyState');
    if (ready === 'complete') return;
    await sleep(100);
  }
}

const fillInput = (id, value) => `(() => {
  const el = document.getElementById(${JSON.stringify(id)});
  if (!el) return false;
  const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
  setter.call(el, ${JSON.stringify(value)});
  el.dispatchEvent(new Event('input', { bubbles: true }));
  return true;
})()`;

const clickButton = (text) => `(() => {
  const btn = [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === ${JSON.stringify(text)});
  if (!btn || btn.disabled) return false;
  btn.click();
  return true;
})()`;

async function waitForHttp(url, logs, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(2000) });
      if (res.ok) return;
    } catch { /* retry */ }
    if (logs.some((line) => /Refusing to start|Error|ENOENT/.test(line))) {
      throw new Error(`web/server.mjs failed:\n${logs.slice(-15).join('\n')}`);
    }
    await sleep(200);
  }
  throw new Error(`web/server.mjs did not become ready on ${url}:\n${logs.slice(-15).join('\n')}`);
}

async function waitForFile(predicate, logs, timeoutMs = 60000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await sleep(200);
  }
  throw new Error(`timed out waiting for local-devnet files:\n${logs.slice(-25).join('\n')}`);
}

const main = async () => {
  if (!fs.existsSync(CHROME)) throw new Error(`Chrome not found at ${CHROME}; set CHROME_BIN`);
  const ports = {
    console: await freePort(),
    vite: await freePort(),
    rpc: await freePort(),
    cdp: await freePort(),
  };
  const snapshots = new Map([
    [APP_ENV, snapshot(APP_ENV)],
    [LOCAL_CONFIG, snapshot(LOCAL_CONFIG)],
    [path.join(LOCAL_RELEASE_DIR, '128s-trust.json'), snapshot(path.join(LOCAL_RELEASE_DIR, '128s-trust.json'))],
    [path.join(LOCAL_RELEASE_DIR, '128s-update.json'), snapshot(path.join(LOCAL_RELEASE_DIR, '128s-update.json'))],
  ]);
  // Remove stale generated files so readiness waits for this run's writes.
  for (const stale of [
    APP_ENV, LOCAL_CONFIG,
    path.join(LOCAL_RELEASE_DIR, '128s-trust.json'),
    path.join(LOCAL_RELEASE_DIR, '128s-update.json'),
  ]) { try { fs.rmSync(stale, { force: true }); } catch {} }
  const distDir = path.join(WEB, 'dist');
  const distBackup = fs.mkdtempSync(path.join(os.tmpdir(), 'nixw-128s-dist-backup-'));
  let hadDist = false;
  if (fs.existsSync(distDir)) {
    fs.cpSync(distDir, path.join(distBackup, 'dist'), { recursive: true });
    hadDist = true;
  }
  const logs = [];
  let devnet = null;
  let chrome = null;
  let profileDir = null;
  let ws = null;
  let webServer = null;
  try {
    console.log('starting local anvil devnet in release-policy mode...');
    devnet = spawn(process.execPath, [path.join(__dirname, 'local-devnet.mjs')], {
      cwd: ROOT,
      detached: true,
      env: {
        ...process.env,
        LOCAL_DEVNET_RELEASE_POLICY: '1',
        LOCAL_DEVNET_SKIP_VITE: '1',
        LOCAL_PORT: String(ports.console),
        LOCAL_VITE_PORT: String(ports.vite),
        LOCAL_RPC_PORT: String(ports.rpc),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const capture = (d) => { logs.push(String(d).trimEnd()); if (logs.length > 100) logs.shift(); };
    devnet.stdout.on('data', capture);
    devnet.stderr.on('data', capture);
    await waitForFile(() => {
      if (!fs.existsSync(APP_ENV)) return false;
      const text = fs.readFileSync(APP_ENV, 'utf8');
      return text.includes('VITE_RELEASE_TRUST_SHA256=') && text.includes('VITE_FACTORY_ADDRESS=');
    }, logs);
    await waitForFile(() => fs.existsSync(path.join(LOCAL_RELEASE_DIR, '128s-trust.json'))
      && fs.existsSync(path.join(LOCAL_RELEASE_DIR, '128s-update.json')), logs);
    console.log('building production 128s bundle (vite build --mode 128s)...');
    execFileSync(process.execPath, [path.join(WEB, 'scripts', 'check-wasm-128s-integrity.mjs')], {
      cwd: WEB, stdio: 'pipe', maxBuffer: 16 * 1024 * 1024,
    });
    execFileSync(path.join(WEB, 'node_modules', '.bin', 'vite'), ['build', '--mode', '128s'], {
      cwd: WEB, stdio: 'pipe', maxBuffer: 16 * 1024 * 1024,
    });
    // Serve web/dist through the real production server (web/server.mjs): it
    // reads dist/_headers (the 128s profile written by the build) and applies
    // the real headers. Assert the 128s no-COOP rule on the real header path.
    webServer = spawn(process.execPath, [path.join(WEB, 'server.mjs')], {
      cwd: WEB,
      env: { ...process.env, PORT: String(ports.vite) },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const serverLogs = [];
    const captureServer = (d) => {
      serverLogs.push(String(d).trimEnd());
      if (serverLogs.length > 60) serverLogs.shift();
    };
    webServer.stdout.on('data', captureServer);
    webServer.stderr.on('data', captureServer);
    const productionBase = `http://127.0.0.1:${ports.vite}`;
    await waitForHttp(`${productionBase}/`, serverLogs);
    {
      const indexRes = await fetch(`${productionBase}/`);
      if (!indexRes.ok) throw new Error(`production server returned HTTP ${indexRes.status}`);
      const headers = indexRes.headers;
      if (headers.get('cross-origin-opener-policy') !== null || headers.get('cross-origin-embedder-policy') !== null) {
        throw new Error('128s production headers must not include COOP/COEP');
      }
      const csp = headers.get('content-security-policy') || '';
      if (!/script-src[^;]*'wasm-unsafe-eval'/.test(csp) || !/worker-src 'self'/.test(csp)) {
        throw new Error(`128s production CSP is missing required directives: ${csp}`);
      }
      if (headers.get('x-content-type-options') !== 'nosniff') {
        throw new Error('128s production headers missing X-Content-Type-Options: nosniff');
      }
      if (headers.get('referrer-policy') !== 'no-referrer') {
        throw new Error('128s production headers missing Referrer-Policy: no-referrer');
      }
      if (!headers.get('permissions-policy')) {
        throw new Error('128s production headers missing Permissions-Policy');
      }
      const wasmRel = fs.readdirSync(path.join(distDir, 'assets')).find((name) => name.endsWith('.wasm'));
      if (!wasmRel) throw new Error('no emitted wasm asset to check headers for');
      const wasmRes = await fetch(`${productionBase}/assets/${wasmRel}`);
      if (!wasmRes.ok) throw new Error(`emitted wasm asset HTTP ${wasmRes.status}`);
      if (wasmRes.headers.get('cross-origin-opener-policy') !== null || wasmRes.headers.get('cross-origin-embedder-policy') !== null) {
        throw new Error('128s emitted wasm asset must not be served with COOP/COEP');
      }
      if (!/application\/wasm/.test(wasmRes.headers.get('content-type') || '')) {
        throw new Error(`emitted wasm content-type mismatch: ${wasmRes.headers.get('content-type')}`);
      }
    }
    console.log('E2E production headers: real web/server.mjs + dist/_headers (128s profile: no COOP/COEP, CSP, nosniff, Referrer-Policy, Permissions-Policy)');

    const env = parseEnvFile(APP_ENV);
    if (!env.VITE_RPC_URL || !env.VITE_FACTORY_ADDRESS) throw new Error('missing local env values');
    const rpcUrl = env.VITE_RPC_URL;
    const factory = env.VITE_FACTORY_ADDRESS;
    const activeVerifier = {
      verifier: env.VITE_ACTIVE_VERIFIER_ADDRESS,
      version: env.VITE_ACTIVE_VERIFIER_VERSION,
      codehash: env.VITE_ACTIVE_VERIFIER_CODEHASH,
    };
    if (env.VITE_LOCAL_DEV_PROVIDER === 'true') throw new Error('release-policy mode must not set VITE_LOCAL_DEV_PROVIDER=true');
    if (!env.VITE_RELEASE_TRUST_URL || !env.VITE_RELEASE_TRUST_SHA256) throw new Error('release trust pinning env missing');

    const trust = JSON.parse(fs.readFileSync(path.join(LOCAL_RELEASE_DIR, '128s-trust.json'), 'utf8'));
    const update = JSON.parse(fs.readFileSync(path.join(LOCAL_RELEASE_DIR, '128s-update.json'), 'utf8'));
    const trustSha = crypto.createHash('sha256').update(fs.readFileSync(path.join(LOCAL_RELEASE_DIR, '128s-trust.json'))).digest('hex');
    if ('0x' + trustSha !== env.VITE_RELEASE_TRUST_SHA256) throw new Error('release trust SHA-256 pin mismatch in env');

    // Derive the wallet key from the public test mnemonic (in-house signer).
    const { deriveSeed48_128s } = await import(pathToFileURL(path.join(SIGNER_ROOT, 'derive128s.mjs')).href);
    const seed48 = deriveSeed48_128s(MNEMONIC);
    const signer = await SLH128sSigner.create();
    let pk;
    try {
      pk = signer.keygen(seed48);
    } finally {
      seed48.fill(0);
      try { signer.dispose(); } catch { /* best effort */ }
    }
    const publicKey = '0x' + bytesToHex(pk);

    // Compute the CREATE2 address and deploy the wallet on local anvil.
    const factoryArgs = [
      hexToBytes('0x' + bytesToHex(bytes32Label('slh-dsa-sha2-128s'))),
      pk,
      activeVerifier.verifier,
      hexToBytes(activeVerifier.version),
      hexToBytes(activeVerifier.codehash),
    ];
    const encArgs = bytesToHex(encodeParams([T.bytes32, T.bytes32, T.address, T.bytes32, T.bytes32], factoryArgs));
    const addrRet = await rpcCall(rpcUrl, 'eth_call', [{
      to: factory,
      data: selector('computeAddress(bytes32,bytes32,address,bytes32,bytes32)') + encArgs,
    }, 'latest']);
    const walletAddress = '0x' + addrRet.slice(-40).toLowerCase();
    const accounts = await rpcCall(rpcUrl, 'eth_accounts');
    const deployData = selector('deployWallet(bytes32,bytes32,address,bytes32,bytes32)') + encArgs;
    const deployHash = await rpcCall(rpcUrl, 'eth_sendTransaction', [{
      from: accounts[0], to: factory, data: deployData, gas: '0x5b8d80',
    }]);
    let receipt = null;
    for (let i = 0; i < 200 && !receipt; i++) {
      receipt = await rpcCall(rpcUrl, 'eth_getTransactionReceipt', [deployHash]);
      if (!receipt) await sleep(50);
    }
    if (!receipt || receipt.status !== '0x1') throw new Error('wallet deployment failed');

    // Build a backup v2 for the deployed wallet from the generated release bundle.
    const backup = buildBackup({
      createdAt: new Date().toISOString(),
      initialPhrase: MNEMONIC,
      chains: [{
        chainId: 31337,
        chainName: 'Anvil 128s local',
        isTestnet: true,
        walletAddress,
        deployed: true,
        initialPublicKey: publicKey,
        currentPublicKey: publicKey,
        currentPhrase: MNEMONIC,
        verifierState: { active: activeVerifier, publicKey, nonce: '0', authEpoch: '0' },
        release: {
          releaseVersion: '1',
          recordHash: trust.genesisRecordHash,
          releaseEpoch: '0',
          keySetId: trust.keySets[0].keySetId,
          checkpoint: update.checkpoint,
          witnessAttestations: update.attestations,
        },
        pending: null,
      }],
    });
    const backupText = JSON.stringify(backup);

    profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nixw-128s-e2e-'));
    chrome = launchChrome(profileDir, ports.cdp);
    const page = await connectPage(ports.cdp);
    ws = page.ws;
    const send = page.send;
    const consoleLogs = page.consoleLogs;
    const base = `http://127.0.0.1:${ports.vite}/`;
    // Preload a watch session so wallet-dependent pages can export backups.
    await send('Page.addScriptToEvaluateOnNewDocument', {
      source: `try {
        if (location.origin === ${JSON.stringify(base.slice(0, -1))}) {
          localStorage.setItem('pqwallet.web.v1.session', JSON.stringify({
            walletAddress: ${JSON.stringify(walletAddress)},
            chainId: 31337,
            savedAt: Date.now(),
          }));
        }
      } catch {}`,
    });

    // 1. Release metadata page
    await gotoHash(send, `${base}#/security/release`);
    const releaseText = await waitForText(send, 'Release state verified and fresh', 20000);
    for (const needle of ['enforced', 'approved', 'Revoked-authorizer migration']) {
      if (!releaseText.toLowerCase().includes(needle.toLowerCase())) {
        throw new Error(`release page missing ${JSON.stringify(needle)}; body:\n${releaseText.slice(0, 2000)}`);
      }
    }
    if (!/2 endpoints\s*·\s*2 operators/i.test(releaseText)) throw new Error('release page did not show 2 endpoints / 2 operators');
    if (/Local devnet mode: release policy is not enforced/i.test(releaseText)) throw new Error('release page shows bypass in production mode');
    console.log('E2E release page: verified/fresh, entries approved, quorum 2 operators, policy panel present');

    // 1b. A full reload must re-validate the persisted accepted state (equal
    // sequence) against the local-test trust root and witness attestations.
    await send('Page.reload', { ignoreCache: true });
    const reloadedReleaseText = await waitForText(send, 'Release state verified and fresh', 20000);
    if (/release verification problem|Local devnet mode: release policy is not enforced/i.test(reloadedReleaseText)) {
      throw new Error('release page after full reload shows verification problem or bypass');
    }
    console.log('E2E release page: persisted accepted state validates after full reload');

    // 2. Deploy-then-rotate guide
    await gotoHash(send, `${base}#/security/deploy-then-rotate`);
    await waitForText(send, 'Deploy, then rotate to a fresh phrase');
    const guideText = await evalJs(send, 'document.body.innerText');
    for (const needle of ['Do not', 'pre-fund', 'initial phrase may be compromised']) {
      if (!guideText.includes(needle)) throw new Error(`deploy-then-rotate page missing ${JSON.stringify(needle)}`);
    }
    const hrefs = await evalJs(send, '[...document.querySelectorAll("a")].map(a => a.getAttribute("href") || "")');
    if (!hrefs.some((h) => h.includes('/security/rotate')) || !hrefs.some((h) => h.includes('/start'))) {
      throw new Error(`deploy-then-rotate links missing: ${JSON.stringify(hrefs)}`);
    }
    console.log('E2E deploy-then-rotate page: warning + /start and /security/rotate links present');

    // 3. Restore: UI export -> verify -> attach, then undeployed acknowledgment flow.
    await gotoHash(send, `${base}#/security/restore`);
    await waitForText(send, 'Import a 128s backup v2');
    if (!(await evalJs(send, fillInput('restore-128s-phrase', MNEMONIC)))) throw new Error('phrase textarea missing');
    await sleep(300);
    // Wait for the preloaded session wallet to make the export button enabled.
    let exportReady = false;
    for (let i = 0; i < 50; i++) {
      exportReady = await evalJs(send, `(() => {
        const b = [...document.querySelectorAll('button')].find((x) => x.textContent.trim() === 'Build backup JSON');
        return Boolean(b && !b.disabled);
      })()`);
      if (exportReady) break;
      await sleep(200);
    }
    if (!exportReady) throw new Error('Build backup JSON button not enabled (wallet session not attached)');
    if (!(await evalJs(send, clickButton('Build backup JSON')))) throw new Error('Build backup JSON click failed');
    let exportedText = '';
    for (let i = 0; i < 100; i++) {
      exportedText = await evalJs(send, `(document.getElementById('export-128s-json') || {}).value || ''`);
      if (typeof exportedText === 'string' && exportedText.length > 0) break;
      await sleep(200);
    }
    if (typeof exportedText !== 'string' || !exportedText.includes('nixwallet-128s-backup-v2')) {
      throw new Error('UI backup export did not produce a 128s backup document');
    }
    const exportedBackup = JSON.parse(exportedText);
    if (exportedBackup.chains[0].walletAddress.toLowerCase() !== walletAddress.toLowerCase()) {
      throw new Error('UI export produced the wrong wallet address');
    }
    if (!(await evalJs(send, fillInput('restore-128s-backup', exportedText)))) throw new Error('backup textarea missing');
    await sleep(200);
    if (!(await evalJs(send, clickButton('Verify backup')))) throw new Error('Verify backup button missing/disabled');
    let restoreText = '';
    try {
      restoreText = await waitForText(send, 'attachable', 90000);
    } catch (e) {
      console.error('console logs:', consoleLogs.slice(-30).join('\n') || '(none)');
      throw e;
    }
    if (!restoreText.toLowerCase().includes('deployed')) {
      throw new Error(`restore result missing deployed status: ${restoreText.slice(-1500)}`);
    }
    const attachEnabled = await evalJs(send, `(() => {
      const btn = [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Attach wallet');
      return Boolean(btn && !btn.disabled);
    })()`);
    if (!attachEnabled) throw new Error('Attach wallet button is not enabled after successful verification');
    if (!(await evalJs(send, clickButton('Attach wallet')))) throw new Error('Attach wallet click failed');
    let attached = false;
    for (let i = 0; i < 100; i++) {
      const hash = await evalJs(send, 'location.hash');
      if (hash === '#/' || hash === '') { attached = true; break; }
      await sleep(200);
    }
    if (!attached) {
      const body = await evalJs(send, 'document.body.innerText');
      throw new Error(`Attach wallet did not navigate home; body:\n${body.slice(-1200)}`);
    }
    console.log('E2E restore page: UI-exported backup verified (deployed/attachable) and attached');

    // Undeployed initial-key-controlled backup requires explicit acknowledgment
    // and re-verification after the acknowledgment changes.
    const zeroTuple = {
      verifier: '0x0000000000000000000000000000000000000000',
      version: '0x' + '00'.repeat(32),
      codehash: '0x' + '00'.repeat(32),
    };
    const undeployedWallet = '0x' + '33'.repeat(20);
    const undeployedBackup = buildBackup({
      createdAt: new Date().toISOString(),
      initialPhrase: MNEMONIC,
      chains: [{
        chainId: 31337,
        chainName: 'Anvil 128s local',
        isTestnet: true,
        walletAddress: undeployedWallet,
        deployed: false,
        initialPublicKey: publicKey,
        currentPublicKey: publicKey,
        currentPhrase: MNEMONIC,
        verifierState: { active: zeroTuple, publicKey, nonce: '0', authEpoch: '0' },
        release: null,
        pending: null,
      }],
    });
    await gotoHash(send, `${base}#/security/restore`);
    await waitForText(send, 'Import a 128s backup v2');
    if (!(await evalJs(send, fillInput('restore-128s-backup', JSON.stringify(undeployedBackup))))) {
      throw new Error('undeployed backup textarea missing');
    }
    if (!(await evalJs(send, fillInput('restore-128s-phrase', MNEMONIC)))) throw new Error('phrase textarea missing');
    await sleep(200);
    if (!(await evalJs(send, clickButton('Verify backup')))) throw new Error('Verify backup click failed for undeployed backup');
    const undeployedText = await waitForText(send, 'Restore evaluation', 90000);
    if (!undeployedText.toLowerCase().includes('initial-key')) {
      throw new Error(`undeployed restore missing initial-key warning: ${undeployedText.slice(-1500)}`);
    }
    const disabledBeforeAck = await evalJs(send, `(() => {
      const b = [...document.querySelectorAll('button')].find((x) => x.textContent.trim() === 'Attach wallet');
      return Boolean(b && b.disabled);
    })()`);
    if (!disabledBeforeAck) throw new Error('undeployed restore Attach must be disabled before acknowledgment');
    const ackClicked = await evalJs(send, `(() => {
      const label = [...document.querySelectorAll('label')].find((l) => l.textContent.includes('remains controlled by the initial phrase'));
      const input = label && label.querySelector('input[type="checkbox"]');
      if (!input) return false;
      input.click();
      return true;
    })()`);
    if (!ackClicked) throw new Error('undeployed initial-key acknowledgment checkbox missing');
    await sleep(200);
    // Acknowledgment toggle invalidates the previous evaluation: verify again.
    if (!(await evalJs(send, clickButton('Verify backup')))) throw new Error('Verify backup click failed after acknowledgment');
    await waitForText(send, 'attachable', 90000);
    const attachEnabledAfterAck = await evalJs(send, `(() => {
      const b = [...document.querySelectorAll('button')].find((x) => x.textContent.trim() === 'Attach wallet');
      return Boolean(b && !b.disabled);
    })()`);
    if (!attachEnabledAfterAck) throw new Error('Attach must be enabled after acknowledgment + re-verification');
    console.log('E2E undeployed restore: initial-key acknowledgment required and re-verification gated');

    // 3b. Quorum failure must block verification in the UI (return to deployed backup).
    await gotoHash(send, `${base}#/security/restore`);
    await waitForText(send, 'Import a 128s backup v2');
    if (!(await evalJs(send, fillInput('restore-128s-backup', exportedText)))) throw new Error('backup textarea missing');
    if (!(await evalJs(send, fillInput('restore-128s-phrase', MNEMONIC)))) throw new Error('phrase textarea missing');
    await sleep(200);
    if (!(await evalJs(send, clickButton('Verify backup')))) throw new Error('Verify backup click failed before quorum-failure check');
    await waitForText(send, 'attachable', 90000);

    // 4. Quorum failure must block verification in the UI.
    const providerUrls = JSON.parse(env.VITE_RPC_PROVIDERS).map((p) => new URL(p.url));
    const blockedUrls = [`*${providerUrls[0].hostname}:${providerUrls[0].port}*`];
    await send('Network.setBlockedURLs', { urls: blockedUrls });
    if (!(await evalJs(send, clickButton('Verify backup')))) throw new Error('Verify backup button not clickable for failure check');
    const failureText = await waitForText(send, 'Restore refused', 20000);
    if (!/quorum|unavailable|error|failed/i.test(failureText)) {
      throw new Error('quorum failure did not surface an error on the restore page');
    }
    await send('Network.setBlockedURLs', { urls: [] });
    console.log('E2E quorum failure: restore verification blocked with an error notice');

    console.log(JSON.stringify({
      ok: true,
      walletAddress,
      chainId: 31337,
      checks: [
        'release-page-verified',
        'release-persisted-reload',
        'release-entries-approved',
        'quorum-2-operators',
        'release-policy-ui',
        'ui-backup-export',
        'restore-attach-navigates-home',
        'undeployed-ack-gating',
        'deploy-then-rotate-guide',
        'restore-verified-attachable',
        'quorum-failure-blocked',
        'production-header-profile-128s',
      ],
    }, null, 2));
  } finally {
    try { ws?.close(); } catch {}
    try { if (chrome) chrome.kill('SIGKILL'); } catch {}
    if (profileDir) { try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {} }
    if (webServer) {
      try { webServer.kill('SIGTERM'); } catch {}
      await sleep(100);
      try { webServer.kill('SIGKILL'); } catch {}
    }
    if (devnet) {
      try { process.kill(-devnet.pid, 'SIGTERM'); } catch {}
      await new Promise((resolve) => {
        let done = false;
        devnet.once('exit', () => { done = true; resolve(); });
        setTimeout(() => { if (!done) { try { process.kill(-devnet.pid, 'SIGKILL'); } catch {} resolve(); } }, 5000);
      });
    }
    for (const [file, content] of snapshots) restore(file, content);
    try {
      fs.rmSync(distDir, { recursive: true, force: true });
      if (hadDist) fs.cpSync(path.join(distBackup, 'dist'), distDir, { recursive: true });
    } catch { /* best effort */ }
    try { fs.rmSync(distBackup, { recursive: true, force: true }); } catch {}
  }
};

main().catch((err) => {
  console.error(err.stack || err.message || err);
  process.exit(1);
});
