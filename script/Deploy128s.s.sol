// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {SLHDSA_SHA2_128s_Verifier} from "../src/SLHDSA_SHA2_128s_Verifier.sol";
import {PQWalletFactory} from "../src/PQWalletFactory.sol";

/// @title Deploy128s
/// @notice Single-command, chain-generic deployment script for the NixWallet
///         128s contracts: SLHDSA_SHA2_128s_Verifier (v1.0.0) followed by
///         PQWalletFactory. Neither contract has constructor arguments, an
///         owner, a setter, or an upgrade path; the deployer is only the
///         transaction sender.
/// @dev    Run from the repository root:
///           forge script script/Deploy128s.s.sol:Deploy128s \
///             --rpc-url $RPC --account <keystore> --broadcast
///         Chain id comes from the RPC (`block.chainid`). The manifest path is
///         `deployments/<network>.json`, where <network> is `DEPLOY_NETWORK`
///         if set, else 11155111 -> "sepolia", 1 -> "mainnet", else
///         "chain-<chainId>".
///
///         Redeploy guard: if the target manifest already exists and records
///         status "live", the script reverts unless `ALLOW_REDEPLOY=1` is set
///         (a pending-deployment template may be filled). If the existing
///         manifest's chainId differs from the RPC chain id, it always reverts.
///
///         On success the script asserts the immutable labels, the factory
///         constants and the pinned runtime/creation codehashes, logs a
///         `DEPLOYED verifier=0x... factory=0x...` summary line, and — only in
///         `--broadcast` context — writes the deployment manifest with
///         `vm.writeJson`. Transaction hashes, nonces, gas used and the
///         deployment block are not known to the script before broadcast and
///         are left null in the manifest; Foundry records them in
///         `broadcast/Deploy128s.s.sol/<chainId>/run-latest.json`.
contract Deploy128s is Script {
    /// @notice bytes32("v1.0.0"), right-padded with zeros.
    bytes32 internal constant EXPECTED_VERIFIER_VERSION =
        0x76312e302e300000000000000000000000000000000000000000000000000000;
    /// @notice bytes32("slh-dsa-sha2-128s"), right-padded with zeros.
    bytes32 internal constant EXPECTED_SCHEME_VERSION_ID =
        0x736c682d6473612d736861322d31323873000000000000000000000000000000;
    /// @notice keccak256("PQWALLET-FACTORY-SALT/v2").
    bytes32 internal constant EXPECTED_SALT_DOMAIN =
        0x5bf28868072fd2f469dee73c5a4c131766fd21ca0f032dfdcf28ae8981690aec;
    /// @notice keccak256 of the SLHDSA_SHA2_128s_Verifier runtime code built from this repo.
    bytes32 internal constant EXPECTED_VERIFIER_CODEHASH =
        0xa008cc56ab5aead649154822c475d8ad8e07d18a5a17828650429f81e87706a2;
    /// @notice keccak256 of the verifier creation code built from this repo.
    bytes32 internal constant EXPECTED_VERIFIER_INITCODE_HASH =
        0x29d0e8a623c730e46d2e009b36eb90e793b2536ef41e920e263f957770c20b68;
    /// @notice keccak256 of the PQWalletFactory runtime code built from this repo.
    bytes32 internal constant EXPECTED_FACTORY_CODEHASH =
        0x2f527912db8a96a9f64f1f4e9273d4c5dd58c850bee71c846a87955daee25296;
    /// @notice keccak256 of the factory creation code built from this repo.
    bytes32 internal constant EXPECTED_FACTORY_INITCODE_HASH =
        0x981cdbee73821096c682572c82825a3523048defff6c0e038a5e43369f6b14ac;
    /// @notice keccak256 of the PQWallet runtime code built from this repo.
    bytes32 internal constant EXPECTED_WALLET_CODEHASH =
        0x57e225ce0c4f81a8a0d662d440b140f5c6018c81ea09ab41da481e7313d8e110;
    uint256 internal constant EXPECTED_SIGNATURE_LENGTH = 7856;

    string internal constant MANIFEST_NOTES_PREFIX =
        "Deployed via Deploy128s.s.sol (forge script); neither contract has constructor args, an owner, a setter, or an upgrade path. Verifier/factory runtime codehashes were checked in-script against pinned values and can be re-read with eth_getCode + keccak256; walletCodehash is keccak256 of the PQWallet runtime bytecode from vm.getDeployedCode (wallet constructor args live in storage). Transaction hashes, nonces, gas used, deployment block number and block timestamp are not known to the script before broadcast and are null here; Foundry records them in broadcast/Deploy128s.s.sol/<chainId>/run-latest.json (use the factory transaction block for blockNumber/deployedAt). Compiled with solc 0.8.28, via_ir, optimizer 200.";

    function run()
        external
        returns (SLHDSA_SHA2_128s_Verifier verifier, PQWalletFactory factory)
    {
        uint256 chainId = block.chainid;
        string memory network = _networkName(chainId);
        string memory manifestPath = string.concat("deployments/", network, ".json");
        bool allowRedeploy = _allowRedeploy();

        _checkRedeployGuard(manifestPath, chainId, allowRedeploy);

        vm.startBroadcast();
        // readCallers() while a broadcast is active returns the resolved
        // broadcaster (the --sender, keystore account, unlocked sender, or
        // private key), which is not msg.sender in the script simulation when
        // a keystore --account is used without --sender.
        (VmSafe.CallerMode callerMode, address deployer, ) = vm.readCallers();
        require(
            callerMode == VmSafe.CallerMode.Broadcast ||
                callerMode == VmSafe.CallerMode.RecurrentBroadcast,
            "Deploy128s: no active broadcast sender"
        );
        verifier = new SLHDSA_SHA2_128s_Verifier();
        factory = new PQWalletFactory();
        vm.stopBroadcast();

        _assertDeployment(verifier, factory);

        console2.log("NETWORK", network);
        console2.log("CHAIN_ID", chainId);
        console2.log("DEPLOYER", deployer);
        console2.log("SLHDSA_SHA2_128s_Verifier", address(verifier));
        console2.log("PQWalletFactory", address(factory));
        console2.log(
            string.concat(
                "DEPLOYED verifier=",
                vm.toString(address(verifier)),
                " factory=",
                vm.toString(address(factory))
            )
        );

        if (vm.isContext(VmSafe.ForgeContext.ScriptBroadcast)) {
            _writeManifest(manifestPath, network, chainId, deployer, verifier, factory);
            console2.log("MANIFEST", manifestPath);
        } else {
            console2.log("DRY_RUN manifest not written (pass --broadcast to deploy):", manifestPath);
        }
    }

    // ---------------------------------------------------------------------
    // Configuration
    // ---------------------------------------------------------------------

    function _networkName(uint256 chainId) internal view returns (string memory) {
        string memory envNetwork = vm.envOr("DEPLOY_NETWORK", string(""));
        string memory network;
        if (bytes(envNetwork).length > 0) {
            network = envNetwork;
        } else if (chainId == 11155111) {
            network = "sepolia";
        } else if (chainId == 1) {
            network = "mainnet";
        } else {
            network = string.concat("chain-", vm.toString(chainId));
        }
        require(
            _isValidNetwork(network),
            "Deploy128s: DEPLOY_NETWORK must be 1-64 chars of [a-z0-9-] not starting with '-'"
        );
        return network;
    }

    function _isValidNetwork(string memory network) internal pure returns (bool) {
        bytes memory b = bytes(network);
        if (b.length == 0 || b.length > 64) return false;
        if (b[0] == "-") return false;
        for (uint256 i = 0; i < b.length; i++) {
            bytes1 c = b[i];
            bool ok = (c >= "a" && c <= "z") || (c >= "0" && c <= "9") || c == "-";
            if (!ok) return false;
        }
        return true;
    }

    function _allowRedeploy() internal view returns (bool) {
        string memory v = vm.envOr("ALLOW_REDEPLOY", string(""));
        bytes32 h = keccak256(bytes(v));
        return h == keccak256("1") || h == keccak256("true");
    }

    // ---------------------------------------------------------------------
    // Redeploy guard (fs_permissions: read-write on deployments)
    // ---------------------------------------------------------------------

    function _checkRedeployGuard(
        string memory manifestPath,
        uint256 chainId,
        bool allowRedeploy
    ) internal view {
        if (!vm.exists(manifestPath)) return;
        string memory existing = vm.readFile(manifestPath);

        if (vm.keyExistsJson(existing, ".chainId")) {
            uint256 existingChainId = vm.parseJsonUint(existing, ".chainId");
            require(
                existingChainId == chainId,
                string.concat(
                    "Deploy128s: refusing: existing manifest ",
                    manifestPath,
                    " is for chainId ",
                    vm.toString(existingChainId),
                    " but the RPC chain is ",
                    vm.toString(chainId)
                )
            );
        }

        if (!vm.keyExistsJson(existing, ".status")) {
            require(
                allowRedeploy,
                string.concat(
                    "Deploy128s: refusing to overwrite manifest without status ",
                    manifestPath,
                    "; set ALLOW_REDEPLOY=1 to overwrite"
                )
            );
            return;
        }
        string memory status = vm.parseJsonString(existing, ".status");
        bytes32 sh = keccak256(bytes(status));
        if (sh == keccak256("live")) {
            require(
                allowRedeploy,
                string.concat(
                    "Deploy128s: refusing to overwrite live manifest ",
                    manifestPath,
                    "; set ALLOW_REDEPLOY=1 to redeploy and overwrite"
                )
            );
        } else if (sh != keccak256("pending-deployment")) {
            require(
                allowRedeploy,
                string.concat(
                    "Deploy128s: refusing to overwrite manifest with status '",
                    status,
                    "' at ",
                    manifestPath,
                    "; set ALLOW_REDEPLOY=1 to overwrite"
                )
            );
        }
    }

    // ---------------------------------------------------------------------
    // Post-deploy assertions
    // ---------------------------------------------------------------------

    function _assertDeployment(
        SLHDSA_SHA2_128s_Verifier verifier,
        PQWalletFactory factory
    ) internal view {
        require(
            verifier.version() == EXPECTED_VERIFIER_VERSION,
            "Deploy128s: verifier.version() mismatch"
        );
        require(
            verifier.schemeVersionId() == EXPECTED_SCHEME_VERSION_ID,
            "Deploy128s: verifier.schemeVersionId() mismatch"
        );
        require(
            verifier.VERIFIER_VERSION() == EXPECTED_VERIFIER_VERSION,
            "Deploy128s: verifier.VERIFIER_VERSION mismatch"
        );
        require(
            verifier.SCHEME_VERSION_ID() == EXPECTED_SCHEME_VERSION_ID,
            "Deploy128s: verifier.SCHEME_VERSION_ID mismatch"
        );
        require(
            verifier.SIGNATURE_LENGTH() == EXPECTED_SIGNATURE_LENGTH,
            "Deploy128s: verifier.SIGNATURE_LENGTH mismatch"
        );
        require(
            factory.SCHEME_VERSION_ID() == EXPECTED_SCHEME_VERSION_ID,
            "Deploy128s: factory.SCHEME_VERSION_ID mismatch"
        );
        require(
            factory.SALT_DOMAIN() == EXPECTED_SALT_DOMAIN,
            "Deploy128s: factory.SALT_DOMAIN mismatch"
        );
        require(
            keccak256(address(verifier).code) == EXPECTED_VERIFIER_CODEHASH,
            "Deploy128s: verifier runtime codehash mismatch"
        );
        require(
            keccak256(address(factory).code) == EXPECTED_FACTORY_CODEHASH,
            "Deploy128s: factory runtime codehash mismatch"
        );
        require(
            keccak256(type(SLHDSA_SHA2_128s_Verifier).creationCode) ==
                EXPECTED_VERIFIER_INITCODE_HASH,
            "Deploy128s: verifier initcode hash mismatch"
        );
        require(
            keccak256(type(PQWalletFactory).creationCode) ==
                EXPECTED_FACTORY_INITCODE_HASH,
            "Deploy128s: factory initcode hash mismatch"
        );
        require(
            keccak256(vm.getDeployedCode("PQWallet.sol:PQWallet")) ==
                EXPECTED_WALLET_CODEHASH,
            "Deploy128s: wallet runtime codehash mismatch"
        );
    }

    // ---------------------------------------------------------------------
    // Manifest (written only in --broadcast context)
    // ---------------------------------------------------------------------

    function _writeManifest(
        string memory manifestPath,
        string memory network,
        uint256 chainId,
        address deployer,
        SLHDSA_SHA2_128s_Verifier verifier,
        PQWalletFactory factory
    ) internal {
        bytes32 verifierCodehash = keccak256(address(verifier).code);
        bytes32 verifierInitcodeHash = keccak256(
            type(SLHDSA_SHA2_128s_Verifier).creationCode
        );
        bytes32 factoryCodehash = keccak256(address(factory).code);
        bytes32 walletCodehash = keccak256(
            vm.getDeployedCode("PQWallet.sol:PQWallet")
        );

        string memory notes = string.concat(
            "NixWallet 128s deployment on ",
            network,
            " (chainId ",
            vm.toString(chainId),
            "). ",
            MANIFEST_NOTES_PREFIX
        );

        string memory json = string.concat(
            "{",
            '"status":"live",',
            '"chainId":',
            vm.toString(chainId),
            ",",
            '"network":"',
            network,
            '",',
            '"deployedAt":null,',
            '"blockNumber":null,',
            '"deployer":"',
            vm.toString(deployer),
            '",',
            '"verifier":"',
            vm.toString(address(verifier)),
            '",',
            '"verifierCodehash":"',
            vm.toString(verifierCodehash),
            '",',
            '"verifierInitcodeHash":"',
            vm.toString(verifierInitcodeHash),
            '",',
            '"verifierVersion":"',
            vm.toString(EXPECTED_VERIFIER_VERSION),
            '",',
            '"schemeVersionId":"',
            vm.toString(EXPECTED_SCHEME_VERSION_ID),
            '",',
            '"factory":"',
            vm.toString(address(factory)),
            '",',
            '"factoryCodehash":"',
            vm.toString(factoryCodehash),
            '",',
            '"walletCodehash":"',
            vm.toString(walletCodehash),
            '",',
            '"transactions":null,',
            '"sourceArchive":null,',
            '"sourceSha256":null,',
            '"solc":"0.8.28",',
            '"notes":"',
            notes,
            '"}'
        );

        vm.writeJson(json, manifestPath);
    }
}
