// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Test-only verifier whose view getters return malformed data/revert.
contract BadViewVerifier {
    uint8 public mode; // 0 short scheme, 1 revert scheme, 2 short version, 3 revert version

    function setMode(uint8 m) external {
        mode = m;
    }

    function schemeVersionId() external view returns (bytes32) {
        if (mode == 1) revert("bad scheme view");
        if (mode == 0) {
            assembly {
                mstore(0, 1)
                return(0, 16)
            }
        }
        return bytes32("slh-dsa-sha2-128s");
    }

    function version() external view returns (bytes32) {
        if (mode == 3) revert("bad version view");
        if (mode == 2) {
            assembly {
                mstore(0, 1)
                return(0, 16)
            }
        }
        return bytes32("v1.0.0");
    }

    function verify(bytes32, bytes32, bytes calldata) external pure returns (bool) {
        return false;
    }
}
