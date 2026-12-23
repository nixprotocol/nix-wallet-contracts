// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PQWallet} from "../src/PQWallet.sol";
import {
    Expired,
    InvalidDeadline,
    PendingSlotOccupied,
    NoPendingAction,
    PendingHashMismatch,
    TimelockNotElapsed,
    PendingExpired,
    InvalidPayload,
    InvalidVerifier,
    InvalidVerifierCodehash,
    InvalidVerifierVersion,
    InvalidTargetVersion,
    InvalidSignature,
    TimestampOverflow
} from "../src/Errors.sol";
import {MockVerifier128s} from "./mocks/MockVerifier128s.sol";
import {PQWallet128sBase} from "./PQWallet128sBase.t.sol";

contract PQWallet128sPendingTest is PQWallet128sBase {
    function testOrdinarySchedulingRequiresEmptyOrExpired() public {
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        PQWallet.VerifierTuple memory target = tupleOf(v2);
        uint64 dl = deadline(1 hours);
        bytes32 ph = scheduleUpgrade(wallet, active, PK1, target, dl);
        assertTrue(ph != bytes32(0));

        vm.warp(T0 + 1 hours);
        dl = deadline(1 hours);
        vm.expectRevert(PendingSlotOccupied.selector);
        wallet.upgrade(target, dl, dummySig());

        vm.warp(wallet.pendingAction().eta + 1);
        dl = deadline(1 hours);
        vm.expectRevert(PendingSlotOccupied.selector);
        wallet.upgrade(target, dl, dummySig());

        PQWallet.PendingAction memory p = wallet.pendingAction();
        vm.warp(uint256(p.expiry) + 1);
        dl = deadline(1 hours);
        bytes32 ph2 = scheduleUpgrade(wallet, active, PK1, target, dl);
        assertTrue(ph2 != ph);
        assertEq(wallet.pendingAction().eta, uint64(vm.getBlockTimestamp() + 48 hours));
    }

    function testReplaceHashBoundAndRestartsTimelock() public {
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        MockVerifier128s v3 = new MockVerifier128s(SCHEME, V3);
        PQWallet.VerifierTuple memory t2 = tupleOf(v2);
        PQWallet.VerifierTuple memory t3 = tupleOf(v3);

        uint64 dl = deadline(1 hours);
        bytes32 ph1 = scheduleUpgrade(wallet, active, PK1, t2, dl);
        PQWallet.PendingAction memory p1 = wallet.pendingAction();
        assertEq(p1.kind, 1);

        vm.warp(T0 + 1 hours);
        dl = deadline(1 hours);
        vm.expectRevert(PendingHashMismatch.selector);
        wallet.replaceUpgrade(bytes32(0), t3, dl, dummySig());
        vm.expectRevert(PendingHashMismatch.selector);
        wallet.replaceUpgrade(keccak256("wrong"), t3, dl, dummySig());

        uint256 nonceBefore = wallet.nonce();
        bytes32 ph2 = doReplaceUpgrade(wallet, active, PK1, ph1, t3, dl);
        PQWallet.PendingAction memory p2 = wallet.pendingAction();
        assertEq(wallet.nonce(), nonceBefore + 1);
        assertEq(p2.hash, ph2);
        assertEq(p2.target.verifier, address(v3));
        assertEq(p2.schedulingNonce, nonceBefore);
        assertEq(p2.eta, uint64(T0 + 1 hours + 48 hours));
        assertEq(p2.expiry, uint64(T0 + 1 hours + 48 hours + 7 days));

        vm.warp(p2.eta + 10);
        dl = deadline(1 hours);
        bytes32 ph3 = doReplaceUpgrade(wallet, active, PK1, ph2, t2, dl);
        PQWallet.PendingAction memory p3 = wallet.pendingAction();
        assertEq(p3.hash, ph3);
        assertEq(p3.eta, uint64(p2.eta + 10 + 48 hours));

        vm.warp(uint256(p3.expiry) + 1);
        dl = deadline(1 hours);
        vm.expectRevert(PendingHashMismatch.selector);
        wallet.replaceUpgrade(bytes32(0), t2, dl, dummySig());
        bytes32 ph4 = doReplaceUpgrade(wallet, active, PK1, ph3, t2, dl);
        assertTrue(ph4 != bytes32(0));

        doCancel(wallet, active, PK1, ph4, deadline(1 hours));
        dl = deadline(1 hours);
        vm.expectRevert(PendingHashMismatch.selector);
        wallet.replaceUpgrade(ph4, t2, dl, dummySig());
        bytes32 ph5 = doReplaceUpgrade(wallet, active, PK1, bytes32(0), t2, dl);
        assertTrue(ph5 != bytes32(0));
    }

    function testReplaceRejectsSameVersionTarget() public {
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        MockVerifier128s sameV = new MockVerifier128s(SCHEME, V1);
        uint64 dl = deadline(1 hours);
        bytes32 ph = scheduleUpgrade(wallet, active, PK1, tupleOf(v2), dl);
        dl = deadline(1 hours);
        PQWallet.VerifierTuple memory sameTarget = tupleOf(sameV);
        bytes memory newScheduled = abi.encode(sameTarget);
        bytes32 payloadHash = keccak256(abi.encode(ph, uint8(1), newScheduled));
        allowAction(wallet, active, PK1, bytes32("replace"), payloadHash, wallet.nonce(), dl);
        vm.expectRevert(InvalidTargetVersion.selector);
        wallet.replaceUpgrade(ph, sameTarget, dl, dummySig());
        assertEq(wallet.pendingHash(), ph);
    }

    function testCancelHashBoundAndWindowIndependent() public {
        MockVerifier128s next = new MockVerifier128s(SCHEME, V2);
        uint64 dl = deadline(1 hours);
        bytes32 ph = scheduleUpgrade(wallet, active, PK1, tupleOf(next), dl);

        vm.warp(T0 + 1 hours);
        dl = deadline(1 hours);
        vm.expectRevert(PendingHashMismatch.selector);
        wallet.cancel(bytes32(0), dl, dummySig());
        vm.expectRevert(PendingHashMismatch.selector);
        wallet.cancel(keccak256("other"), dl, dummySig());

        uint256 nonceBefore = wallet.nonce();
        doCancel(wallet, active, PK1, ph, dl);
        assertEq(wallet.nonce(), nonceBefore + 1);
        assertEq(wallet.pendingHash(), bytes32(0));
        assertEq(wallet.pendingAction().kind, 0);

        bytes32 ph2 = scheduleUpgrade(wallet, active, PK1, tupleOf(next), dl);
        PQWallet.PendingAction memory p2 = wallet.pendingAction();
        vm.warp(p2.eta + 5);
        doCancel(wallet, active, PK1, ph2, deadline(1 hours));
        assertEq(wallet.pendingHash(), bytes32(0));

        dl = deadline(1 hours);
        bytes32 ph3 = scheduleUpgrade(wallet, active, PK1, tupleOf(next), dl);
        p2 = wallet.pendingAction();
        vm.warp(uint256(p2.expiry) + 1);
        doCancel(wallet, active, PK1, ph3, deadline(1 hours));
        assertEq(wallet.pendingHash(), bytes32(0));
    }

    function testActivateTimingAndDeadlineWindow() public {
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        PQWallet.VerifierTuple memory t2 = tupleOf(v2);
        uint64 dl = deadline(1 hours);
        bytes32 ph = scheduleUpgrade(wallet, active, PK1, t2, dl);
        PQWallet.PendingAction memory p = wallet.pendingAction();
        bytes memory sp = abi.encode(t2);

        vm.warp(p.eta - 1);
        dl = deadline(1 hours);
        vm.expectRevert(TimelockNotElapsed.selector);
        wallet.activate(sp, dl, dummySig());

        vm.warp(p.eta);
        uint64 dlTooFar = uint64(uint256(p.expiry) + 1);
        bytes32 activatePH = keccak256(abi.encode(ph));
        allowAction(wallet, active, PK1, bytes32("activate"), activatePH, wallet.nonce(), dlTooFar);
        vm.expectRevert(InvalidDeadline.selector);
        wallet.activate(sp, dlTooFar, dummySig());

        vm.expectRevert(Expired.selector);
        wallet.activate(sp, 0, dummySig());

        vm.warp(p.expiry);
        activateAs(wallet, active, PK1, sp, p.expiry);
        assertEq(wallet.activeVerifier(), address(v2));
        assertEq(wallet.authEpoch(), 1);

        MockVerifier128s v3 = new MockVerifier128s(SCHEME, V3);
        PQWallet.VerifierTuple memory t3 = tupleOf(v3);
        dl = deadline(1 hours);
        bytes32 ph2 = scheduleUpgrade(wallet, v2, PK1, t3, dl);
        p = wallet.pendingAction();
        vm.warp(uint256(p.expiry) + 1);
        dl = deadline(1 hours);
        activatePH = keccak256(abi.encode(ph2));
        allowAction(wallet, v2, PK1, bytes32("activate"), activatePH, wallet.nonce(), dl);
        bytes memory sp2 = abi.encode(t3);
        vm.expectRevert(PendingExpired.selector);
        wallet.activate(sp2, dl, dummySig());
    }

    function testActivateAtEtaWithDeadlineEqualEta() public {
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        PQWallet.VerifierTuple memory t2 = tupleOf(v2);
        scheduleUpgrade(wallet, active, PK1, t2, deadline(1 hours));
        PQWallet.PendingAction memory p = wallet.pendingAction();
        vm.warp(p.eta);
        activateAs(wallet, active, PK1, abi.encode(t2), p.eta);
        assertEq(wallet.activeVerifier(), address(v2));
    }

    function testActivateRejectsWrongPayloadAndReplay() public {
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        MockVerifier128s v3 = new MockVerifier128s(SCHEME, V3);
        PQWallet.VerifierTuple memory t2 = tupleOf(v2);
        PQWallet.VerifierTuple memory t3 = tupleOf(v3);
        bytes32 ph = scheduleUpgrade(wallet, active, PK1, t2, deadline(1 hours));
        PQWallet.PendingAction memory p = wallet.pendingAction();
        vm.warp(p.eta);
        uint64 dl = deadline(1 hours);

        bytes32 wrongActivatePH = keccak256(abi.encode(keccak256("other")));
        allowAction(wallet, active, PK1, bytes32("activate"), wrongActivatePH, wallet.nonce(), dl);
        vm.expectRevert(InvalidSignature.selector);
        wallet.activate(abi.encode(t2), dl, dummySig());

        bytes32 activatePayloadHash = keccak256(abi.encode(ph));
        allowAction(wallet, active, PK1, bytes32("activate"), activatePayloadHash, wallet.nonce(), dl);
        vm.expectRevert(InvalidPayload.selector);
        wallet.activate(abi.encode(t3), dl, dummySig());

        activateAs(wallet, active, PK1, abi.encode(t2), dl);
        assertEq(wallet.pendingHash(), bytes32(0));
        uint64 dl2 = deadline(1 hours);
        bytes memory sp2 = abi.encode(t2);
        vm.expectRevert(NoPendingAction.selector);
        wallet.activate(sp2, dl2, dummySig());
    }

    function testUpgradeRejectsInvalidTargets() public {
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        PQWallet.VerifierTuple memory t2 = tupleOf(v2);
        uint64 dl = deadline(1 hours);

        // Same version as active rejected.
        MockVerifier128s sameVersion = new MockVerifier128s(SCHEME, V1);
        PQWallet.VerifierTuple memory sameTarget = tupleOf(sameVersion);
        bytes32 payloadHash = keccak256(abi.encode(sameTarget));
        allowAction(wallet, active, PK1, bytes32("upgrade"), payloadHash, wallet.nonce(), dl);
        vm.expectRevert(InvalidTargetVersion.selector);
        wallet.upgrade(sameTarget, dl, dummySig());

        // Wrong version view.
        PQWallet.VerifierTuple memory badVer = t2;
        badVer.version = V3;
        payloadHash = keccak256(abi.encode(badVer));
        dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("upgrade"), payloadHash, wallet.nonce(), dl);
        vm.expectRevert(InvalidVerifierVersion.selector);
        wallet.upgrade(badVer, dl, dummySig());

        // Wrong codehash.
        PQWallet.VerifierTuple memory badCode = t2;
        badCode.codehash = keccak256("bad-codehash");
        dl = deadline(1 hours);
        payloadHash = keccak256(abi.encode(badCode));
        allowAction(wallet, active, PK1, bytes32("upgrade"), payloadHash, wallet.nonce(), dl);
        vm.expectRevert(InvalidVerifierCodehash.selector);
        wallet.upgrade(badCode, dl, dummySig());

        // Address with no code.
        PQWallet.VerifierTuple memory noCode = PQWallet.VerifierTuple(address(0xCAFE), V2, keccak256("x"));
        dl = deadline(1 hours);
        payloadHash = keccak256(abi.encode(noCode));
        allowAction(wallet, active, PK1, bytes32("upgrade"), payloadHash, wallet.nonce(), dl);
        vm.expectRevert(InvalidVerifier.selector);
        wallet.upgrade(noCode, dl, dummySig());
    }

    function testActivationRevalidatesTargetCodeAndVersion() public {
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        PQWallet.VerifierTuple memory t2 = tupleOf(v2);
        bytes memory sp = abi.encode(t2);
        uint64 dl = deadline(1 hours);
        bytes32 ph = scheduleUpgrade(wallet, active, PK1, t2, dl);
        PQWallet.PendingAction memory p = wallet.pendingAction();
        vm.warp(p.eta);
        vm.etch(address(v2), "");
        dl = deadline(1 hours);
        bytes32 activatePH = keccak256(abi.encode(ph));
        allowAction(wallet, active, PK1, bytes32("activate"), activatePH, wallet.nonce(), dl);
        vm.expectRevert(InvalidVerifier.selector);
        wallet.activate(sp, dl, dummySig());

        vm.etch(address(v2), hex"60006000");
        dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("activate"), activatePH, wallet.nonce(), dl);
        vm.expectRevert(InvalidVerifierCodehash.selector);
        wallet.activate(sp, dl, dummySig());
    }

    function testSchedulingRevertsOnTimestampOverflow() public {
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        PQWallet.VerifierTuple memory target = tupleOf(v2);
        uint256 nearMax = uint256(type(uint64).max) - 48 hours - 7 days + 1;
        vm.warp(nearMax);
        uint64 dl = type(uint64).max;
        allowAction(wallet, active, PK1, bytes32("upgrade"), keccak256(abi.encode(target)), wallet.nonce(), dl);
        vm.expectRevert(TimestampOverflow.selector);
        wallet.upgrade(target, dl, dummySig());
        assertEq(wallet.nonce(), 0);
        assertEq(wallet.pendingHash(), bytes32(0));
    }

}
