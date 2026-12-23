// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {SLHDSA_SHA2_128s_Verifier} from "../src/SLHDSA_SHA2_128s_Verifier.sol";

/// @notice Frozen 128s derivation vector (BIP39/HKDF-128s -> in-house signer -> in-house verifier).
contract Derivation128sTest is Test {
    SLHDSA_SHA2_128s_Verifier internal verifier;

    function setUp() public {
        verifier = new SLHDSA_SHA2_128s_Verifier();
    }

    function testFrozenDerivationVectorVerifies() public {
        string memory json = vm.readFile("test-vectors/derivation-vectors.json");
        bytes memory pkBytes = vm.parseJsonBytes(json, ".vector.publicKey");
        bytes memory msgBytes = vm.parseJsonBytes(json, ".vector.message");
        bytes memory sig = vm.parseJsonBytes(json, ".vector.signature");
        assertEq(pkBytes.length, 32);
        assertEq(msgBytes.length, 32);
        assertEq(sig.length, 7856);
        bytes32 pk;
        bytes32 dg;
        assembly {
            pk := mload(add(pkBytes, 32))
            dg := mload(add(msgBytes, 32))
        }
        assertTrue(verifier.verify(pk, dg, sig), "derived-key signature must verify");

        bytes memory mutated = msgBytes;
        mutated[0] ^= 0x01;
        bytes32 bad;
        assembly {
            bad := mload(add(mutated, 32))
        }
        assertFalse(verifier.verify(pk, bad, sig), "mutated message must fail");
    }

    function testFrozenDerivationPackedKeyMatchesSplitHalves() public {
        string memory json = vm.readFile("test-vectors/derivation-vectors.json");
        bytes memory pkBytes = vm.parseJsonBytes(json, ".vector.publicKey");
        bytes memory seedHalf = vm.parseJsonBytes(json, ".vector.pkSeedBytes32");
        bytes memory rootHalf = vm.parseJsonBytes(json, ".vector.pkRootBytes32");
        assertEq(pkBytes.length, 32);
        assertEq(seedHalf.length, 32);
        assertEq(rootHalf.length, 32);
        for (uint256 i; i < 16; i++) {
            assertEq(pkBytes[i], seedHalf[i]);
            assertEq(pkBytes[16 + i], rootHalf[i]);
            assertEq(seedHalf[16 + i], 0);
            assertEq(rootHalf[16 + i], 0);
        }
    }
}
