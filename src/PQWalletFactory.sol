// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PQWallet} from "./PQWallet.sol";
import {VerifierChecks} from "./libraries/VerifierChecks.sol";
import {InvalidSchemeVersion, InvalidPublicKey, WalletExists, AddressMismatch} from "./Errors.sol";

/// @title PQWalletFactory
/// @notice Deterministic CREATE2 deployment for PQWallet (128s).
///         The salt and initcode commit schemeVersionId, publicKey,
///         activeVerifier, activeVersion, and activeCodehash. The wallet has no
///         previous-verifier fallback state. The factory
///         validates live codehash and immutable schemeVersionId()/version()
///         views. No owner, no setter, no upgrade, no on-chain manifest.
contract PQWalletFactory {
    bytes32 public constant SCHEME_VERSION_ID = VerifierChecks.SCHEME_VERSION_ID;
    bytes32 public constant SALT_DOMAIN = keccak256("PQWALLET-FACTORY-SALT/v2");

    event WalletDeployed(
        address indexed wallet,
        bytes32 indexed publicKey,
        address activeVerifier,
        bytes32 activeVersion,
        bytes32 activeCodehash,
        bytes32 salt
    );

    /// @notice CREATE2 salt bound to the complete initial configuration.
    function saltFor(
        bytes32 schemeVersionId,
        bytes32 publicKey,
        address activeVerifier,
        bytes32 activeVersion,
        bytes32 activeCodehash
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encode(SALT_DOMAIN, schemeVersionId, publicKey, activeVerifier, activeVersion, activeCodehash)
        );
    }

    /// @notice Creation code of a wallet for the given initial configuration.
    function initcodeHash(
        bytes32 schemeVersionId,
        bytes32 publicKey,
        address activeVerifier,
        bytes32 activeVersion,
        bytes32 activeCodehash
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                type(PQWallet).creationCode,
                abi.encode(schemeVersionId, publicKey, activeVerifier, activeVersion, activeCodehash)
            )
        );
    }

    /// @notice Validate and compute the CREATE2 wallet address.
    function computeAddress(
        bytes32 schemeVersionId,
        bytes32 publicKey,
        address activeVerifier,
        bytes32 activeVersion,
        bytes32 activeCodehash
    ) public view returns (address) {
        _validate(schemeVersionId, publicKey, activeVerifier, activeVersion, activeCodehash);
        return _computeAddress(schemeVersionId, publicKey, activeVerifier, activeVersion, activeCodehash);
    }

    /// @notice Deploy the wallet at its deterministic address. Reverts if it exists.
    function deployWallet(
        bytes32 schemeVersionId,
        bytes32 publicKey,
        address activeVerifier,
        bytes32 activeVersion,
        bytes32 activeCodehash
    ) external returns (PQWallet wallet) {
        _validate(schemeVersionId, publicKey, activeVerifier, activeVersion, activeCodehash);
        address predicted = _computeAddress(
            schemeVersionId, publicKey, activeVerifier, activeVersion, activeCodehash
        );
        if (predicted.code.length != 0) revert WalletExists();

        bytes32 salt = saltFor(schemeVersionId, publicKey, activeVerifier, activeVersion, activeCodehash);
        wallet = new PQWallet{salt: salt}(
            schemeVersionId, publicKey, activeVerifier, activeVersion, activeCodehash
        );
        if (address(wallet) != predicted) revert AddressMismatch();

        emit WalletDeployed(
            address(wallet), publicKey, activeVerifier, activeVersion, activeCodehash, salt
        );
    }

    function _validate(
        bytes32 schemeVersionId,
        bytes32 publicKey,
        address activeVerifier,
        bytes32 activeVersion,
        bytes32 activeCodehash
    ) internal view {
        if (schemeVersionId != SCHEME_VERSION_ID) revert InvalidSchemeVersion();
        if (!VerifierChecks.isCanonicalPublicKey(publicKey)) revert InvalidPublicKey();
        VerifierChecks.validateVerifier(activeVerifier, activeVersion, activeCodehash);
    }

    function _computeAddress(
        bytes32 schemeVersionId,
        bytes32 publicKey,
        address activeVerifier,
        bytes32 activeVersion,
        bytes32 activeCodehash
    ) internal view returns (address) {
        bytes32 salt = saltFor(schemeVersionId, publicKey, activeVerifier, activeVersion, activeCodehash);
        bytes32 ih = initcodeHash(
            schemeVersionId, publicKey, activeVerifier, activeVersion, activeCodehash
        );
        return address(uint160(uint256(keccak256(abi.encodePacked(hex"ff", address(this), salt, ih)))));
    }
}
