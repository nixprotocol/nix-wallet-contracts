# NixWallet 128s wallet contracts — PQWallet · PQWalletFactory

> **Status: experimental and unaudited.** Not audited; do not use with real
> funds. Beta candidate. See [`SECURITY.md`](SECURITY.md).

## What is here

`src/PQWallet.sol` is a smart-contract wallet authenticated by final FIPS 205
SLH-DSA-SHA2-128s:

- unified `PQWALLET-ACTION/v1` envelope with six actions: `execute`, `rotate`,
  `upgrade`, `activate`, `cancel`, `replace`;
- one pending-upgrade slot: scheduling sets `eta = now + 48h` and
  `expiry = eta + 7d`; `replaceUpgrade` is hash-bound to the current pending
  hash and also accepts `replacedPendingHash = 0` when the slot is empty,
  which schedules a new pending upgrade via a signed `replace` action;
- verifier upgrades require a target whose version label differs from the
  active one (no version ordering, automatic rollback, previous-verifier
  fallback, or recovery-sweep path; returning to an earlier version label
  requires a new owner-signed upgrade);
- key rotation with a proof-of-possession signature by the new key and an
  `authEpoch` increment that retires older epoch message signatures;
- ERC-1271 (`isValidSignature` with magic value `0x1626ba7e`, plus
  `verifyMessage`);
- ERC-721 and ERC-1155 receiver hooks (`onERC721Received`,
  `onERC1155Received`, `onERC1155BatchReceived`);
- reentrancy lock and checks-effects-interactions (CEI) ordering;
- no owner, admin, pause, proxy, delegatecall, or selfdestruct.

The constructor commits `schemeVersionId`, `publicKey`, and the active verifier
tuple (`verifier` address, version label, and runtime codehash).

`src/PQWalletFactory.sol` provides deterministic CREATE2 deployment:

- the salt and initcode commit `schemeVersionId`, `publicKey`, and the complete
  verifier tuple;
- deployment validates the non-zero public key, the live verifier codehash, and
  the verifier's immutable `schemeVersionId()` / `version()` views;
- `saltFor`, `initcodeHash`, `computeAddress`, and `deployWallet` views/entry
  points;
- no owner, admin, setter, upgrade path, or on-chain manifest.

Supporting files:

- `src/Errors.sol` — shared custom errors;
- `src/libraries/VerifierChecks.sol` — shared verifier-tuple validation;
- `src/interfaces/ISLHDSA128sVerifier.sol` and
  `src/SLHDSA_SHA2_128s_Verifier.sol` — the verifier mirror.

### Verifier mirror

`src/SLHDSA_SHA2_128s_Verifier.sol` and
`src/interfaces/ISLHDSA128sVerifier.sol` are byte-identical copies of
[`nixprotocol/slh-dsa-sha2-128s-verifier`](https://github.com/nixprotocol/slh-dsa-sha2-128s-verifier)
at commit `9fe5940` (`9fe594070b0f640ea93496abac43aaf8c86c0f67`). The verifier is
a stateless, pure contract for final FIPS 205 SLH-DSA-SHA2-128s (pure mode, empty
context, SHA-256 precompile at `0x02`): `n = 16`, `h = 63`, `d = 7`, `h' = 9`,
`a = 12`, `k = 14`, `w = 16`, `m = 30`; 32-byte public key `PK.seed || PK.root`;
32-byte digest (`M`); exactly 7,856-byte signature;
`schemeVersionId() = bytes32("slh-dsa-sha2-128s")`,
`version() = bytes32("v1.0.0")`.

Bytecode hashes depend on solc metadata, which embeds the project's
`settings.remappings` string. The Sepolia deployment and
`test-vectors/real-verifier-flow-vectors.json` pin the original-workspace
runtime codehashes (verifier
`0xe96957a9ff45b81696a9c5b81f8d2e0f3fa290c7a3c9c4f30670d204b45a4d47`, factory
`0xf79bb1fdc4420dffb39540dc7c193c9c0728188b3dc75b11af2cec918c8bc409`, wallet
`0x50c99ed60fa0ae878cfc6c18b876ffbf7a24f8311e2ac26c802cc90d736f6305`). A
fresh build of this repository produces identical executable logic but
different trailing metadata hashes: verifier `0xa008cc56…`, factory
`0x2f527912…`, wallet `0x57e225ce…`. The factory embeds
`type(PQWallet).creationCode`, so its runtime contains the wallet's metadata in
addition to its own; all non-metadata bytes match. The real-verifier tests
therefore execute the frozen `verifier.runtimeCodeHex` from the vector, and
`script/Deploy128s.s.sol` pins the runtime and creation codehashes of the
artifacts built from this repository (so it deploys bytecode whose metadata
differs from the Sepolia deployment). To verify the deployed executable logic
against a fresh build, strip the trailing CBOR metadata from both runtime
bytecodes and compare the remaining prefixes. `sourceArchive` and
`sourceSha256` are `null` in the manifest because the original workspace build
archive is not published.

### Tests

The 14 Foundry suites (76 tests) live in `test/`, with helpers and mocks in
`test/mocks/`:

- `Verifier128s.t.sol` — scheme/version views, EIP-170/EIP-3860 size bounds, 21
  oracle vectors, and malformed precompile-return handling;
- `Derivation128s.t.sol` — frozen BIP39/HKDF derivation vector checked with the
  in-house verifier (uses the public all-zero-entropy test mnemonic);
- `Vectors128s.t.sol` (+ `Vectors128sData.sol`) — domain hashes, action
  payloads/envelopes, pending slot, rotation PoP, message, factory, and
  release-record/handoff/log encodings;
- `PQWallet128sSmoke.t.sol`, `PQWallet128sActions.t.sol`,
  `PQWallet128sPending.t.sol`, `PQWallet128sAttackVectors.t.sol` — the action
  state machine, pending-slot semantics, and attack vectors;
- `PQWallet128sFuzz.t.sol`, `PQWallet128sInvariants.t.sol` (with the
  `PQWallet128sHandler` mock) — fuzz and invariant tests, including pending-slot
  consistency and verifier-tuple validity;
- `PQWallet128sFactory.t.sol`, `PQWallet128sFactoryValidation.t.sol` — CREATE2
  determinism, salt/initcode binding, and validation failures;
- `PQWallet128sRealVerifier.t.sol` — end-to-end execute, rotate with
  proof-of-possession, ERC-1271/`verifyMessage`, `authEpoch` non-revival, and
  tamper rejection with real 7,856-byte OpenSSL signatures verified by the
  frozen in-house verifier bytecode;
- `Measurements128s.t.sol` — gas and runtime-size measurements.

## Deployment (Sepolia testnet)

A testnet-only deployment exists on **Sepolia (chain id 11155111)**, deployed
2026-12-23:

| Contract | Address | Runtime codehash |
|---|---|---|
| `SLHDSA_SHA2_128s_Verifier` | `0x37fCc02F82c7F9093128b6D58315566F6ee56850` | `0xe96957a9ff45b81696a9c5b81f8d2e0f3fa290c7a3c9c4f30670d204b45a4d47` |
| `PQWalletFactory` | `0x323294dbD7FCcDcBcA51E41E4c4e9bD370F97F83` | `0xf79bb1fdc4420dffb39540dc7c193c9c0728188b3dc75b11af2cec918c8bc409` |
| `PQWallet` runtime | deployed per wallet via the factory | `0x50c99ed60fa0ae878cfc6c18b876ffbf7a24f8311e2ac26c802cc90d736f6305` |

The full manifest is [`deployments/sepolia.json`](deployments/sepolia.json).
This is testnet only; there is no mainnet deployment and no audit. The
deployment used a testnet-only deployer account that is not part of this
repository; no private keys or deployment logs are included.

## Measured cost

Measurements from one development machine (Apple M1 Pro, Foundry 1.5.0, solc
0.8.28, via-IR, optimizer 200 runs) — observations, not ceilings:

| Operation | Gas |
|---|---|
| `SLHDSA_SHA2_128s_Verifier.verify` (valid 7,856-byte signature) | 1,050,083 |
| `PQWallet.execute` with the real verifier | 1,114,340 |
| `PQWalletFactory.deployWallet` | 1,933,372 |

Runtime sizes: verifier 1,639 B; `PQWallet` 8,773 B; `PQWalletFactory` 11,357 B
(all well below the EIP-170 24,576-byte limit).

Verification gas depends on signature contents (WOTS+ chain lengths) and on the
EVM implementation, caller overhead, and memory expansion. The values above
move by a few gas with compiler/test layout; re-measure on your target chain.
`forge test --match-path test/Measurements128s.t.sol -vv` prints the live
numbers.

## Build and test

Requires [Foundry](https://book.getfoundry.sh/) (tested with v1.11.0).
`forge-std` is a git submodule pinned to v1.15.0, so fetch submodules:

```bash
git clone --recurse-submodules https://github.com/nixprotocol/nix-wallet-contracts.git
cd nix-wallet-contracts
forge build
forge test -vv
```

In an existing clone: `git submodule update --init --recursive`.

The pre-existing sources are not all `forge fmt` clean and the mirrored verifier
must stay byte-identical, so CI gates formatting only on the already-formatted
files. CI runs `forge build`, the format check, `forge lint`, and
`forge test -vv`.

## Deploy

`script/Deploy128s.s.sol` is chain-agnostic. From the repository root:

```bash
DEPLOY_NETWORK=<network> forge script script/Deploy128s.s.sol:Deploy128s \
  --rpc-url $RPC --account <keystore> --broadcast
```

It deploys `SLHDSA_SHA2_128s_Verifier` followed by `PQWalletFactory`, asserts
the immutable labels and pinned runtime/creation codehashes, and writes
`deployments/<network>.json` (`--broadcast` only). It refuses to overwrite an
existing manifest recording status `live` unless `ALLOW_REDEPLOY=1`, and always
reverts if an existing manifest's `chainId` differs from the RPC's chain id. It
contains no private keys, RPC URLs, or network defaults; omit `--broadcast` for
a simulation.

## Scripts

Node.js tooling for the contract side lives in `scripts/`:

- `scripts/fill-sepolia-manifest.mjs` — builds `deployments/<network>.json` from a broadcast: verifies the observed runtime codehashes against the compiled artifacts in `out/` (keccak via `cast`), derives `walletCodehash`, validates the deployment metadata, and writes the manifest.
- `scripts/local-devnet.mjs` — starts a local anvil devnet, deploys the verifier, the local-only `v1.1.0` wrapper verifier and the factory, and serves the test console. Local testing only.
- `scripts/e2e-production-ui.mjs` — builds the release-gated 128s UI and drives headless Chrome through the 12 production E2E checks against the local release-policy devnet.

The last two expect a sibling checkout of the wallet web app at `../nix-wallet` (its `128s/web` console, `node_modules`, and `128s/scripts/generate-release-bundle.mjs`). The soak and release-bundle scripts live in that repository under `128s/scripts/`.

## Security notes and limitations

- **Unaudited:** no external audit has been completed; do not use with real
  funds.
- **Distinct-version upgrades and unrecoverable by design:** there is no
  owner/admin recovery, automatic rollback, previous-verifier fallback, or
  sweep path, and no version ordering: an upgrade target only needs a version
  label different from the active one, so returning to an earlier label
  requires a new owner-signed upgrade. Losing the signing key loses control of
  the wallet; upgrades are time-windowed.
- **ERC-1271 failure modes:** `isValidSignature` and `verifyMessage` return
  failure for invalid or wrong-length signatures, but revert with
  `VerifierCallFailed` if the active verifier cannot be called (missing code,
  failed staticcall, or malformed return data).
- **Precompile dependency:** verification assumes the standard SHA-256 precompile
  at `0x02`; malformed return data reverts.
- **Zero-key policy:** the verifier accepts cryptographically valid inputs only
  and does not reject an all-zero public key; the wallet and factory reject it.
- **Testnet only:** the Sepolia deployment used a testnet-only deployer account
  held outside this repository and has not been audited.

## Links

- Verifier repository: https://github.com/nixprotocol/slh-dsa-sha2-128s-verifier
- Signer repository: https://github.com/nixprotocol/slh-dsa-sha2-128s-signer
- Product page: https://nixprotocol.com/en/wallet
- Design write-up: https://nixprotocol.com/en/research/pq-wallet-evm-eoa-exposure

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Please report security issues
privately per [`SECURITY.md`](SECURITY.md).

## License

MIT. See [`LICENSE`](LICENSE). Test vectors contain public test material only;
the all-zero-entropy BIP39 test mnemonic in
`test-vectors/derivation-vectors.json` is never for funds. This repository holds
the contracts only — the web client source is not included.
