// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Test-only 128s verifier mock. Authorizes exact (publicKey, digest)
///         pairs so state-machine tests can avoid 7,856-byte real signatures.
///         It deliberately does not inherit ISLHDSA128sVerifier: the shared
///         interface declares schemeVersionId()/version() as pure, while this
///         mock serves per-instance labels from storage via view getters.
contract MockVerifier128s {
    // Storage rather than immutable: test-only; avoids pathological via-ir
    // immutable patching observed in large test contracts.
    bytes32 private _scheme;
    bytes32 private _version;

    mapping(bytes32 => bool) public allowed;
    uint8 public mode; // 0 normal, 1 revert, 2 return 32-byte 2, 3 return 16 bytes

    constructor(bytes32 scheme_, bytes32 version_) {
        _scheme = scheme_;
        _version = version_;
    }

    function schemeVersionId() external view returns (bytes32) {
        return _scheme;
    }

    function version() external view returns (bytes32) {
        return _version;
    }

    function setMode(uint8 mode_) external {
        mode = mode_;
    }

    function allow(bytes32 publicKey, bytes32 digest) external {
        allowed[keccak256(abi.encode(publicKey, digest))] = true;
    }

    function disallow(bytes32 publicKey, bytes32 digest) external {
        allowed[keccak256(abi.encode(publicKey, digest))] = false;
    }

    function verify(bytes32 publicKey, bytes32 digest, bytes calldata) external view returns (bool) {
        if (mode == 1) revert("mock verifier revert");
        if (mode == 2) {
            assembly {
                mstore(0x00, 2)
                return(0x00, 0x20)
            }
        }
        if (mode == 3) {
            assembly {
                mstore(0x00, 1)
                return(0x00, 0x10)
            }
        }
        return allowed[keccak256(abi.encode(publicKey, digest))];
    }
}
