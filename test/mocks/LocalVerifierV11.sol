// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISLHDSA128sVerifier} from "../../src/interfaces/ISLHDSA128sVerifier.sol";

/// @title LocalVerifierV11 (LOCAL DEVNET / TEST ONLY — NOT A PRODUCTION RELEASE)
/// @notice A second immutable verifier deployment with version label `v1.1.0`
///         used only by the local anvil devnet to exercise the forward-only
///         upgrade flow (the production verifier's `version()` is the constant
///         `v1.0.0`). It forwards `verify` to the in-house 128s verifier via a
///         staticcall and exposes its own immutable views so the wallet/factory
///         validate it like any versioned verifier. Never deploy this as a
///         production verifier.
contract LocalVerifierV11 {
    bytes32 public constant SCHEME_VERSION_ID =
        0x736c682d6473612d736861322d31323873000000000000000000000000000000; // "slh-dsa-sha2-128s"
    bytes32 public constant VERIFIER_VERSION =
        0x76312e312e300000000000000000000000000000000000000000000000000000; // "v1.1.0"

    ISLHDSA128sVerifier public immutable baseVerifier;

    constructor(ISLHDSA128sVerifier baseVerifier_) {
        baseVerifier = baseVerifier_;
    }

    function schemeVersionId() external pure returns (bytes32) {
        return SCHEME_VERSION_ID;
    }

    function version() external pure returns (bytes32) {
        return VERIFIER_VERSION;
    }

    function verify(bytes32 publicKey, bytes32 digest, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return baseVerifier.verify(publicKey, digest, signature);
    }
}
