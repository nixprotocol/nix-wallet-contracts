# Security

These contracts are **experimental and unaudited**. They have not completed an
external security review. Do not deploy or use them with real user funds, and do
not treat them as production infrastructure without an independent audit.

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability. Report it
privately through GitHub's **Private vulnerability reporting** on this
repository (Security tab → "Report a vulnerability") and include:

- affected commit/version and runtime bytecode hash;
- a minimal reproduction (Foundry test, failing vector, or transaction sequence);
- impact assessment and any suggested fix.

## Scope

This repository contains:

- `PQWallet` (`src/PQWallet.sol`) — a smart-contract wallet authenticated by final
  FIPS 205 SLH-DSA-SHA2-128s. Actions use the unified `PQWALLET-ACTION/v1`
  envelope; verifier upgrades require a target whose version label differs
  from the active one, are timelocked (48 hours), and expire (7 days after
  `eta`). There is no version ordering, automatic rollback,
  previous-verifier fallback, or recovery-sweep path; returning to an earlier
  version label requires a new owner-signed upgrade. The wallet has no owner,
  admin, pause, proxy, delegatecall, or selfdestruct.
- `PQWalletFactory` (`src/PQWalletFactory.sol`) — deterministic CREATE2
  deployment committing `schemeVersionId`, `publicKey`, and the verifier tuple
  (`activeVerifier`, `activeVersion`, `activeCodehash`). No owner, setter,
  upgrade, or on-chain manifest.
- `SLHDSA_SHA2_128s_Verifier` and `ISLHDSA128sVerifier` — mirrored byte-identical
  from the standalone
  [verifier repository](https://github.com/nixprotocol/slh-dsa-sha2-128s-verifier)
  at commit `9fe5940`. The verifier is pure/stateless and depends on the SHA-256
  precompile at `0x02`.

The Sepolia deployment recorded in `deployments/sepolia.json` is testnet-only.
There is no mainnet deployment and no audit. It was deployed from a
testnet-only deployer account that is not part of this repository. This
repository contains no private keys, keystores, `.env` files, or deployment
logs.

Test vectors contain public test material only. The all-zero-entropy BIP39 test
mnemonic in `test-vectors/derivation-vectors.json` is never for funds.
