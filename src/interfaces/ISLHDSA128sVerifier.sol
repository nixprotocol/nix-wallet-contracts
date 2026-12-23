// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title ISLHDSA128sVerifier
/// @notice Versioned immutable SLH-DSA-SHA2-128s verifier interface.
/// @dev `verify` returns true only when `signature` (exactly 7,856 bytes) is a
///      valid final-FIPS-205 SLH-DSA-SHA2-128s pure/empty-context signature on
///      the 32-byte `digest` (FIPS 205 message M; M' = 0x00 || 0x00 || M) under
///      the 32-byte `publicKey` (PK.seed || PK.root).
interface ISLHDSA128sVerifier {
    function verify(bytes32 publicKey, bytes32 digest, bytes calldata signature)
        external
        view
        returns (bool valid);

    function schemeVersionId() external pure returns (bytes32);

    function version() external pure returns (bytes32);
}
