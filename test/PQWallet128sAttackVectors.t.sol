// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PQWallet} from "../src/PQWallet.sol";
import {
    InvalidSignature,
    PendingSlotOccupied,
    PendingHashMismatch,
    InvalidPayload,
    InvalidPublicKey,
    Expired,
    InvalidTargetVersion
} from "../src/Errors.sol";
import {MockVerifier128s} from "./mocks/MockVerifier128s.sol";
import {ReenterTarget} from "./mocks/ReenterTarget.sol";
import {PQWallet128sBase} from "./PQWallet128sBase.t.sol";

contract PQWallet128sAttackVectorsTest is PQWallet128sBase {
    function testAttackExecutePayloadSubstitution() public {
        address attacker = address(0xBAD);
        vm.deal(address(wallet), 2 ether);
        PQWallet.Call[] memory signedCalls = oneCall(attacker, 1 ether, "");
        PQWallet.Call[] memory substituted = oneCall(attacker, 2 ether, "");
        uint64 dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("execute"), keccak256(abi.encode(signedCalls)), 0, dl);
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(substituted, dl, dummySig());
        assertEq(attacker.balance, 0);
        assertEq(wallet.nonce(), 0);
    }

    function testAttackOccupiedPreEtaReplaceKeepsHashBinding() public {
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        MockVerifier128s v3 = new MockVerifier128s(SCHEME, V3);
        PQWallet.VerifierTuple memory t2 = tupleOf(v2);
        PQWallet.VerifierTuple memory t3 = tupleOf(v3);
        uint64 dl = deadline(1 hours);
        bytes32 ph1 = scheduleUpgrade(wallet, active, PK1, t2, dl);

        vm.warp(T0 + 1 hours);
        dl = deadline(1 hours);
        vm.expectRevert(PendingSlotOccupied.selector);
        wallet.upgrade(t3, dl, dummySig());

        vm.expectRevert(PendingHashMismatch.selector);
        wallet.replaceUpgrade(keccak256("old"), t3, dl, dummySig());

        bytes32 ph2 = doReplaceUpgrade(wallet, active, PK1, ph1, t3, dl);
        PQWallet.PendingAction memory p = wallet.pendingAction();
        assertEq(p.hash, ph2);
        assertEq(p.eta, uint64(T0 + 1 hours + 48 hours));

        vm.warp(p.eta);
        dl = deadline(1 hours);
        bytes32 oldActivateHash = keccak256(abi.encode(ph1));
        allowAction(wallet, active, PK1, bytes32("activate"), oldActivateHash, wallet.nonce(), dl);
        vm.expectRevert(InvalidSignature.selector);
        wallet.activate(abi.encode(t2), dl, dummySig());

        bytes32 newActivateHash = keccak256(abi.encode(ph2));
        allowAction(wallet, active, PK1, bytes32("activate"), newActivateHash, wallet.nonce(), dl);
        vm.expectRevert(InvalidPayload.selector);
        wallet.activate(abi.encode(t2), dl, dummySig());
    }

    function testAttackDeadlineNonceReplay() public {
        PQWallet.Call[] memory calls = oneCall(address(0xBEEF), 0, "");
        bytes32 payloadHash = keccak256(abi.encode(calls));
        uint64 dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("execute"), payloadHash, 0, dl);
        wallet.execute(calls, dl, dummySig());

        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls, dl, dummySig());

        PQWallet.Call[] memory calls2 = oneCall(address(0xBEEF), 1, "");
        vm.deal(address(wallet), 1);
        bytes32 ph2 = keccak256(abi.encode(calls2));
        dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("execute"), ph2, 1, dl);
        wallet.execute(calls2, dl, dummySig());
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls2, dl, dummySig());

        PQWallet.Call[] memory calls3 = oneCall(address(0xBEEF), 0, "");
        bytes32 ph3 = keccak256(abi.encode(calls3));
        uint64 shortDl = deadline(10);
        allowAction(wallet, active, PK1, bytes32("execute"), ph3, 2, shortDl);
        vm.warp(T0 + 20);
        vm.expectRevert(Expired.selector);
        wallet.execute(calls3, shortDl, dummySig());
        vm.expectRevert(Expired.selector);
        wallet.execute(calls3, 0, dummySig());
    }

    function testAttackActionTypeAndPendingHashConfusion() public {
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        uint64 dl = deadline(1 hours);
        bytes32 ph = scheduleUpgrade(wallet, active, PK1, tupleOf(v2), dl);
        bytes32 cancelPayloadHash = keccak256(abi.encode(ph));
        allowAction(wallet, active, PK1, bytes32("execute"), cancelPayloadHash, wallet.nonce(), dl);
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(new PQWallet.Call[](0), dl, dummySig());

        dl = deadline(1 hours);
        active.allow(PK1, actionDigest(wallet, activeTuple, bytes32("execute"), cancelPayloadHash, wallet.nonce(), dl));
        vm.expectRevert(InvalidSignature.selector);
        wallet.cancel(ph, dl, dummySig());
        assertEq(wallet.pendingHash(), ph);
    }

    function testAttackCancelWrongHash() public {
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        uint64 dl = deadline(1 hours);
        bytes32 ph = scheduleUpgrade(wallet, active, PK1, tupleOf(v2), dl);
        dl = deadline(1 hours);
        vm.expectRevert(PendingHashMismatch.selector);
        wallet.cancel(keccak256("other"), dl, dummySig());
        assertEq(wallet.pendingHash(), ph);
        doCancel(wallet, active, PK1, ph, dl);
        dl = deadline(1 hours);
        vm.expectRevert(PendingHashMismatch.selector);
        wallet.cancel(ph, dl, dummySig());
    }

    function testAttackRotationPoPReplayAndAuthEpoch() public {
        uint64 dl = deadline(1 hours);
        bytes32 pop1 = popDigestFor(wallet, PK1, PK2, 0, dl);
        bytes memory popSig = dummySig();
        doRotate(wallet, active, PK1, PK2, pop1, dl);

        PQWallet.Call[] memory calls = oneCall(address(0xBEEF), 0, "");
        bytes32 ph = keccak256(abi.encode(calls));
        dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("execute"), ph, 1, dl);
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls, dl, dummySig());

        bytes32 rotateBackPayload = keccak256(abi.encode(PK1, popSig));
        dl = deadline(1 hours);
        allowAction(wallet, active, PK2, bytes32("rotate"), rotateBackPayload, 1, dl);
        vm.expectRevert(InvalidSignature.selector);
        wallet.rotate(PK1, popSig, dl, dummySig());

        allowAction(wallet, active, PK2, bytes32("rotate"), keccak256(abi.encode(bytes32(0), popSig)), 1, dl);
        vm.expectRevert(InvalidPublicKey.selector);
        wallet.rotate(bytes32(0), popSig, dl, dummySig());
    }

    function testAttackReentrancy() public {
        ReenterTarget target = new ReenterTarget();
        target.setWallet(address(wallet));
        PQWallet.Call[] memory calls = oneCall(address(target), 0, abi.encodeWithSelector(target.poke.selector));
        uint64 dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("execute"), keccak256(abi.encode(calls)), 0, dl);
        wallet.execute(calls, dl, dummySig());
        assertTrue(target.reverted());
        assertEq(wallet.nonce(), 1);
    }

    function testAttackUpgradeToSameActiveTargetRejected() public {
        uint64 dl = deadline(1 hours);
        bytes32 payloadHash = keccak256(abi.encode(activeTuple));
        allowAction(wallet, active, PK1, bytes32("upgrade"), payloadHash, wallet.nonce(), dl);
        vm.expectRevert(InvalidTargetVersion.selector);
        wallet.upgrade(activeTuple, dl, dummySig());
        assertEq(wallet.pendingHash(), bytes32(0));
    }

    function testAttackActivateReplayAfterSuccess() public {
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        PQWallet.VerifierTuple memory t2 = tupleOf(v2);
        bytes32 ph = scheduleUpgrade(wallet, active, PK1, t2, deadline(1 hours));
        PQWallet.PendingAction memory p = wallet.pendingAction();
        vm.warp(p.eta);
        bytes memory sp = abi.encode(t2);
        activateAs(wallet, active, PK1, sp, deadline(1 hours));
        uint64 dl = deadline(1 hours);
        vm.expectRevert();
        wallet.activate(sp, dl, dummySig());
        assertEq(wallet.activeVerifier(), address(v2));
        ph;
    }
}
