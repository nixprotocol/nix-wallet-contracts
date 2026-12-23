// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PQWallet} from "../src/PQWallet.sol";
import {InvalidTargetVersion} from "../src/Errors.sol";
import {MockVerifier128s} from "./mocks/MockVerifier128s.sol";
import {PQWallet128sBase} from "./PQWallet128sBase.t.sol";

contract PQWallet128sSmokeTest is PQWallet128sBase {
    function testInitialState() public view {
        assertEq(wallet.SCHEME_VERSION_ID(), SCHEME);
        assertEq(wallet.publicKey(), PK1);
        assertEq(wallet.nonce(), 0);
        assertEq(wallet.authEpoch(), 0);
        assertEq(wallet.activeVerifier(), address(active));
        assertEq(wallet.activeVersion(), V1);
        assertEq(wallet.activeCodehash(), address(active).codehash);
        assertEq(wallet.pendingHash(), bytes32(0));
    }

    function testExecuteSimpleEthTransfer() public {
        address recipient = address(0xBEEF);
        vm.deal(address(wallet), 1 ether);
        PQWallet.Call[] memory calls = oneCall(recipient, 0.25 ether, "");
        bytes32 payloadHash = keccak256(abi.encode(calls));
        uint64 dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("execute"), payloadHash, 0, dl);

        wallet.execute(calls, dl, dummySig());

        assertEq(recipient.balance, 0.25 ether);
        assertEq(wallet.nonce(), 1);
        assertEq(wallet.pendingHash(), bytes32(0));
    }

    function testScheduleAndActivateUpgrade() public {
        MockVerifier128s next = new MockVerifier128s(SCHEME, V2);
        PQWallet.VerifierTuple memory target = tupleOf(next);

        uint64 dl = deadline(1 hours);
        bytes32 payloadHash = keccak256(abi.encode(target));
        allowAction(wallet, active, PK1, bytes32("upgrade"), payloadHash, 0, dl);
        bytes32 ph = wallet.upgrade(target, dl, dummySig());

        assertEq(wallet.nonce(), 1);
        assertEq(wallet.pendingHash(), ph);
        PQWallet.PendingAction memory p = wallet.pendingAction();
        assertEq(p.kind, 1);
        assertEq(p.payloadHash, payloadHash);
        assertEq(p.eta, uint64(T0 + 48 hours));
        assertEq(p.expiry, uint64(T0 + 48 hours + 7 days));
        assertEq(p.schedulingNonce, 0);
        assertEq(p.authorizer.verifier, address(active));
        assertEq(p.target.verifier, address(next));

        bytes32 recomputed = pendingHashOf(
            1, payloadHash, activeTuple, target, p.eta, p.expiry, p.schedulingNonce
        );
        assertEq(ph, recomputed);

        // Before ETA: cannot activate.
        dl = deadline(1 hours);
        bytes memory scheduledPayload = abi.encode(target);
        bytes32 activatePayloadHash = keccak256(abi.encode(ph));
        allowAction(wallet, active, PK1, bytes32("activate"), activatePayloadHash, 1, dl);
        vm.expectRevert();
        wallet.activate(scheduledPayload, dl, dummySig());

        // After ETA: activate with fresh signed activate action.
        vm.warp(T0 + 48 hours);
        dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("activate"), activatePayloadHash, 1, dl);
        wallet.activate(scheduledPayload, dl, dummySig());

        assertEq(wallet.nonce(), 2);
        assertEq(wallet.authEpoch(), 1);
        assertEq(wallet.pendingHash(), bytes32(0));
        assertEq(wallet.activeVerifier(), address(next));
        assertEq(wallet.activeVersion(), V2);
    }

    function testTargetWithSameVersionRejected() public {
        MockVerifier128s sameVersion = new MockVerifier128s(SCHEME, V1);
        PQWallet.VerifierTuple memory target = tupleOf(sameVersion);
        uint64 dl = deadline(1 hours);
        bytes32 payloadHash = keccak256(abi.encode(target));
        allowAction(wallet, active, PK1, bytes32("upgrade"), payloadHash, 0, dl);
        vm.expectRevert(InvalidTargetVersion.selector);
        wallet.upgrade(target, dl, dummySig());
        assertEq(wallet.nonce(), 0);
        assertEq(wallet.pendingHash(), bytes32(0));
    }
}
