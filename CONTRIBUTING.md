# Contributing

Thanks for considering a contribution. This repository holds the NixWallet 128s
wallet contracts and their tests; keep changes small and focused.

## Development

Requires [Foundry](https://book.getfoundry.sh/) (tested with v1.11.0). `forge-std`
is a git submodule pinned to v1.15.0, so fetch submodules before building:

```bash
git clone --recurse-submodules https://github.com/nixprotocol/nix-wallet-contracts.git
cd nix-wallet-contracts
# or, in an existing clone:
git submodule update --init --recursive

forge build
forge test -vv
```

- Do not commit private keys, keystores, RPC credentials, `.env` files, or other
  secrets.
- Do not copy AGPL-licensed code or NixWallet web-app/UI code into this
  repository.
- `src/SLHDSA_SHA2_128s_Verifier.sol` and
  `src/interfaces/ISLHDSA128sVerifier.sol` mirror the standalone
  [verifier repository](https://github.com/nixprotocol/slh-dsa-sha2-128s-verifier)
  and must stay byte-identical to it. Do not change the verifier's semantics,
  constants, or API here; coordinate a new verifier version upstream first.
- Contract behavior changes need tests. Test vectors are public oracle material
  only (no secret keys).
- Not every pre-existing source file is `forge fmt` clean, and the mirrored
  verifier must not be reformatted. CI runs `forge fmt --check` only on the
  already-formatted files listed in `.github/workflows/forge-test.yml`; format
  new or edited files with `forge fmt`.

## Security issues

Do not open a public issue for a suspected vulnerability. Follow
[`SECURITY.md`](SECURITY.md) instead.

## License

By contributing, you agree that your contributions are licensed under the
repository's MIT license (see [`LICENSE`](LICENSE)).
