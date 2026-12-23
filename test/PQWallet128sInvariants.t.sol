// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {PQWallet} from "../src/PQWallet.sol";
import {VerifierChecks} from "../src/libraries/VerifierChecks.sol";
import {PQWallet128sHandler} from "./mocks/PQWallet128sHandler.sol";

contract PQWallet128sInvariantsTest is Test {
    PQWallet128sHandler internal handler;
    PQWallet internal wallet;
    uint256 internal lockSlot;

    function setUp() public {
        vm.chainId(11155111);
        vm.warp(1_800_000_000);
        handler = new PQWallet128sHandler();
        wallet = handler.wallet();
        targetContract(address(handler));
        lockSlot = 17; // _active(0-2), publicKey(3), nonce(4), authEpoch(5), _pending(6-16), _locked(17)
    }

    function _pendingHashOf(PQWallet.PendingAction memory p) internal pure returns (bytes32) {
        bytes memory head = abi.encode(
            keccak256("PQWALLET-PENDING/v1"),
            p.kind,
            p.payloadHash,
            p.authorizer.verifier,
            p.authorizer.version,
            p.authorizer.codehash
        );
        bytes memory tail = abi.encode(
            p.target.verifier,
            p.target.version,
            p.target.codehash,
            p.eta,
            p.expiry,
            p.schedulingNonce
        );
        return keccak256(bytes.concat(head, tail));
    }

    function invariant_nonceEqualsSuccessCount() public view {
        assertEq(wallet.nonce(), handler.successCount());
    }

    function invariant_authEpochMonotonicAndBounded() public view {
        assertGe(wallet.authEpoch(), handler.lastEpoch());
        assertLe(wallet.authEpoch(), wallet.nonce());
    }

    function invariant_pendingSlotConsistency() public view {
        PQWallet.PendingAction memory p = wallet.pendingAction();
        if (p.hash == bytes32(0)) {
            assertEq(p.kind, 0);
            assertEq(p.payloadHash, bytes32(0));
            assertEq(p.authorizer.verifier, address(0));
            assertEq(p.target.verifier, address(0));
            assertEq(p.eta, 0);
            assertEq(p.expiry, 0);
            assertEq(p.schedulingNonce, 0);
            assertEq(wallet.pendingHash(), bytes32(0));
        } else {
            assertEq(_pendingHashOf(p), p.hash);
            assertEq(wallet.pendingHash(), p.hash);
            assertEq(p.kind, 1);
            assertTrue(p.target.verifier != address(0));
            assertTrue(p.target.version != wallet.activeVersion());
            assertEq(p.authorizer.verifier, wallet.activeVerifier());
            assertEq(p.authorizer.version, wallet.activeVersion());
            assertEq(p.authorizer.codehash, wallet.activeCodehash());
            assertGt(p.eta, 0);
            assertEq(uint256(p.expiry), uint256(p.eta) + 7 days);
            assertLt(p.schedulingNonce, wallet.nonce());
        }
    }

    function invariant_verifierTupleValid() public view {
        VerifierChecks.validateVerifier(
            wallet.activeVerifier(), wallet.activeVersion(), wallet.activeCodehash()
        );
    }

    function invariant_lockedReleased() public view {
        assertEq(uint256(vm.load(address(wallet), bytes32(lockSlot))), 1);
    }

    function invariant_ethConservation() public view {
        assertEq(address(wallet).balance + handler.totalSent(), 100 ether);
    }
}
