// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {PQWallet} from "../src/PQWallet.sol";
import {PQWalletFactory} from "../src/PQWalletFactory.sol";
import {WalletExists} from "../src/Errors.sol";
import {MockVerifier128s} from "./mocks/MockVerifier128s.sol";

contract PQWallet128sFactoryTest is Test {
    bytes32 internal constant SCHEME = 0x736c682d6473612d736861322d31323873000000000000000000000000000000;
    bytes32 internal constant V1 = bytes32("v1.0.0");
    bytes32 internal constant PK = bytes32(uint256(0x123456789abcdef));
    bytes32 internal constant SALT_DOMAIN = keccak256("PQWALLET-FACTORY-SALT/v2");

    PQWalletFactory internal factory;
    MockVerifier128s internal verifier;

    function setUp() public {
        factory = new PQWalletFactory();
        verifier = new MockVerifier128s(SCHEME, V1);
    }

    function testSaltAndInitcodeBinding() public view {
        bytes32 salt = factory.saltFor(SCHEME, PK, address(verifier), V1, address(verifier).codehash);
        bytes32 expectedSalt = keccak256(
            abi.encode(SALT_DOMAIN, SCHEME, PK, address(verifier), V1, address(verifier).codehash)
        );
        assertEq(salt, expectedSalt);

        bytes32 ih = factory.initcodeHash(SCHEME, PK, address(verifier), V1, address(verifier).codehash);
        bytes32 expectedIH = keccak256(
            abi.encodePacked(
                type(PQWallet).creationCode,
                abi.encode(SCHEME, PK, address(verifier), V1, address(verifier).codehash)
            )
        );
        assertEq(ih, expectedIH);

        address predicted = factory.computeAddress(SCHEME, PK, address(verifier), V1, address(verifier).codehash);
        address expected = address(
            uint160(uint256(keccak256(abi.encodePacked(hex"ff", address(factory), salt, expectedIH))))
        );
        assertEq(predicted, expected);
    }

    function testDeployWalletDeterministicAndInitialized() public {
        address predicted =
            factory.computeAddress(SCHEME, PK, address(verifier), V1, address(verifier).codehash);
        PQWallet wallet = factory.deployWallet(SCHEME, PK, address(verifier), V1, address(verifier).codehash);
        assertEq(address(wallet), predicted);
        assertEq(wallet.SCHEME_VERSION_ID(), SCHEME);
        assertEq(wallet.publicKey(), PK);
        assertEq(wallet.nonce(), 0);
        assertEq(wallet.authEpoch(), 0);
        assertEq(wallet.activeVerifier(), address(verifier));
        assertEq(wallet.activeVersion(), V1);
        assertEq(wallet.activeCodehash(), address(verifier).codehash);
        assertEq(wallet.pendingHash(), bytes32(0));
        assertEq(address(wallet).codehash, keccak256(type(PQWallet).runtimeCode));
        assertLe(address(wallet).code.length, 24576);
        assertLe(type(PQWallet).creationCode.length, 49152);

        vm.expectRevert(WalletExists.selector);
        factory.deployWallet(SCHEME, PK, address(verifier), V1, address(verifier).codehash);
    }

    function testDifferentConfigurationsProduceDifferentAddresses() public {
        bytes32 ch = address(verifier).codehash;
        address base = factory.computeAddress(SCHEME, PK, address(verifier), V1, ch);
        address diffKey = factory.computeAddress(SCHEME, bytes32(uint256(1)), address(verifier), V1, ch);
        assertTrue(diffKey != base);
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, bytes32("v2.0.0"));
        address diffVerifier =
            factory.computeAddress(SCHEME, PK, address(v2), bytes32("v2.0.0"), address(v2).codehash);
        assertTrue(diffVerifier != base);
        assertTrue(
            factory.saltFor(SCHEME, PK, address(verifier), V1, ch)
                != factory.saltFor(SCHEME, PK, address(verifier), bytes32("v2.0.0"), ch)
        );
        assertTrue(
            factory.saltFor(SCHEME, PK, address(verifier), V1, ch)
                != factory.saltFor(SCHEME, bytes32(uint256(1)), address(verifier), V1, ch)
        );
        assertTrue(
            factory.saltFor(SCHEME, PK, address(verifier), V1, ch)
                != factory.saltFor(SCHEME, PK, address(verifier), V1, keccak256("other"))
        );
    }

    function testAddressIndependentOfChainId() public {
        address a = factory.computeAddress(SCHEME, PK, address(verifier), V1, address(verifier).codehash);
        vm.chainId(1);
        address b = factory.computeAddress(SCHEME, PK, address(verifier), V1, address(verifier).codehash);
        assertEq(a, b);
    }
}
