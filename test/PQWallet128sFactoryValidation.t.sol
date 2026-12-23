// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {PQWalletFactory} from "../src/PQWalletFactory.sol";
import {
    InvalidSchemeVersion,
    InvalidPublicKey,
    InvalidVerifier,
    InvalidVerifierVersion,
    InvalidVerifierCodehash
} from "../src/Errors.sol";
import {MockVerifier128s} from "./mocks/MockVerifier128s.sol";
import {BadViewVerifier} from "./mocks/BadViewVerifier.sol";

contract PQWallet128sFactoryValidationTest is Test {
    bytes32 internal constant SCHEME = 0x736c682d6473612d736861322d31323873000000000000000000000000000000;
    bytes32 internal constant V1 = bytes32("v1.0.0");
    bytes32 internal constant PK = bytes32(uint256(0x123456789abcdef));

    PQWalletFactory internal factory;
    MockVerifier128s internal verifier;

    function setUp() public {
        factory = new PQWalletFactory();
        verifier = new MockVerifier128s(SCHEME, V1);
    }

    function testRejectsSchemeAndKey() public {
        bytes32 goodCodehash = address(verifier).codehash;
        vm.expectRevert(InvalidSchemeVersion.selector);
        factory.deployWallet(bytes32("other"), PK, address(verifier), V1, goodCodehash);
        vm.expectRevert(InvalidPublicKey.selector);
        factory.deployWallet(SCHEME, bytes32(0), address(verifier), V1, goodCodehash);
        vm.expectRevert(InvalidSchemeVersion.selector);
        factory.computeAddress(bytes32("other"), PK, address(verifier), V1, goodCodehash);
        vm.expectRevert(InvalidPublicKey.selector);
        factory.computeAddress(SCHEME, bytes32(0), address(verifier), V1, goodCodehash);
    }

    function testRejectsBadVerifierIdentity() public {
        bytes32 goodCodehash = address(verifier).codehash;
        vm.expectRevert(InvalidVerifier.selector);
        factory.deployWallet(SCHEME, PK, address(0), V1, goodCodehash);
        vm.expectRevert(InvalidVerifier.selector);
        factory.deployWallet(SCHEME, PK, address(0xCAFE), V1, goodCodehash);
        vm.expectRevert(InvalidVerifierCodehash.selector);
        factory.deployWallet(SCHEME, PK, address(verifier), V1, bytes32(0));
        vm.expectRevert(InvalidVerifierCodehash.selector);
        factory.deployWallet(SCHEME, PK, address(verifier), V1, keccak256("wrong"));
        vm.expectRevert(InvalidVerifierVersion.selector);
        factory.deployWallet(SCHEME, PK, address(verifier), bytes32("v9.9.9"), goodCodehash);
        vm.expectRevert(InvalidVerifierVersion.selector);
        factory.deployWallet(SCHEME, PK, address(verifier), bytes32(0), goodCodehash);
        vm.expectRevert(InvalidVerifierVersion.selector);
        factory.computeAddress(SCHEME, PK, address(verifier), bytes32("v9.9.9"), goodCodehash);
    }

    function testRejectsWrongSchemeAndNonCanonicalLabels() public {
        MockVerifier128s wrongScheme = new MockVerifier128s(bytes32("wrong-scheme"), V1);
        vm.expectRevert(InvalidVerifier.selector);
        factory.deployWallet(SCHEME, PK, address(wrongScheme), V1, address(wrongScheme).codehash);

        bytes32 badLabel = bytes32(hex"7631000000000000000000000000000000000000000000000000000000000001");
        MockVerifier128s badLabelVerifier = new MockVerifier128s(SCHEME, badLabel);
        vm.expectRevert(InvalidVerifierVersion.selector);
        factory.deployWallet(SCHEME, PK, address(badLabelVerifier), badLabel, address(badLabelVerifier).codehash);
    }

    function testRejectsMalformedOrRevertingViews() public {
        BadViewVerifier badViews = new BadViewVerifier();
        for (uint8 m = 0; m < 4; ++m) {
            badViews.setMode(m);
            vm.expectRevert(InvalidVerifier.selector);
            factory.deployWallet(SCHEME, PK, address(badViews), V1, address(badViews).codehash);
        }
    }
}
