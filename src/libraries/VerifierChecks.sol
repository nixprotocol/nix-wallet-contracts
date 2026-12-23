// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISLHDSA128sVerifier} from "../interfaces/ISLHDSA128sVerifier.sol";
import {
    InvalidVerifier,
    InvalidVerifierVersion,
    InvalidVerifierCodehash
} from "../Errors.sol";

/// @title VerifierChecks
/// @notice Shared 128s verifier tuple validation: codehash, immutable views,
///         canonical labels, and the fixed schemeVersionId.
library VerifierChecks {
    bytes32 internal constant SCHEME_VERSION_ID =
        0x736c682d6473612d736861322d31323873000000000000000000000000000000; // "slh-dsa-sha2-128s"

    /// @notice True for a non-empty printable-ASCII bytes32 label right-padded with zero bytes.
    function isCanonicalLabel(bytes32 x) internal pure returns (bool) {
        bool seenZero;
        bool any;
        for (uint256 i; i < 32; ++i) {
            uint8 b = uint8(x[i]);
            if (b == 0) {
                seenZero = true;
            } else {
                if (seenZero) return false;
                if (b < 0x20 || b > 0x7e) return false;
                any = true;
            }
        }
        return any;
    }

    /// @notice 128s public keys are 32-byte PK.seed || PK.root; the all-zero key is rejected.
    function isCanonicalPublicKey(bytes32 publicKey) internal pure returns (bool) {
        return publicKey != bytes32(0);
    }

    function isZeroTuple(address verifier, bytes32 version, bytes32 codehash) internal pure returns (bool) {
        return verifier == address(0) && version == bytes32(0) && codehash == bytes32(0);
    }

    /// @notice Strictly read the verifier's immutable schemeVersionId()/version() views.
    function readViews(address verifier_) internal view returns (bytes32 schemeId, bytes32 verifierVersion) {
        (bool ok, bytes memory ret) =
            verifier_.staticcall(abi.encodeWithSelector(ISLHDSA128sVerifier.schemeVersionId.selector));
        if (!ok || ret.length != 32) revert InvalidVerifier();
        schemeId = abi.decode(ret, (bytes32));

        (ok, ret) = verifier_.staticcall(abi.encodeWithSelector(ISLHDSA128sVerifier.version.selector));
        if (!ok || ret.length != 32) revert InvalidVerifier();
        verifierVersion = abi.decode(ret, (bytes32));
    }

    /// @notice Validate a non-zero verifier tuple against live code, codehash, and views.
    function validateVerifier(address verifier_, bytes32 version, bytes32 codehash) internal view {
        if (verifier_ == address(0) || verifier_.code.length == 0) revert InvalidVerifier();
        if (codehash == bytes32(0) || verifier_.codehash != codehash) revert InvalidVerifierCodehash();
        if (version == bytes32(0) || !isCanonicalLabel(version)) revert InvalidVerifierVersion();

        (bytes32 schemeId, bytes32 verifierVersion) = readViews(verifier_);
        if (schemeId != SCHEME_VERSION_ID) revert InvalidVerifier();
        if (verifierVersion != version) revert InvalidVerifierVersion();
    }
}
