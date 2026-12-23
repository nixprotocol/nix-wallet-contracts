// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PQWallet} from "../src/PQWallet.sol";
import {
    Expired,
    InvalidSignature,
    InvalidPublicKey,
    VerifierCallFailed,
    AuthEpochOverflow
} from "../src/Errors.sol";
import {MockVerifier128s} from "./mocks/MockVerifier128s.sol";
import {ReenterTarget} from "./mocks/ReenterTarget.sol";
import {PQWallet128sBase} from "./PQWallet128sBase.t.sol";

contract PQWallet128sActionsTest is PQWallet128sBase {
    function customActionDigest(
        uint256 chainId_,
        address wallet_,
        bytes32 scheme_,
        bytes32 actionType,
        bytes32 payloadHash,
        PQWallet.VerifierTuple memory auth,
        uint256 nonce_,
        uint256 feeAmount,
        address feeRecipient,
        uint64 deadline_
    ) internal pure returns (bytes32) {
        bytes memory head = abi.encode(
            keccak256("PQWALLET-ACTION/v1"),
            chainId_,
            wallet_,
            scheme_,
            nonce_,
            actionType,
            payloadHash
        );
        bytes memory tail = abi.encode(
            auth.verifier, auth.version, auth.codehash, feeAmount, feeRecipient, deadline_
        );
        return keccak256(bytes.concat(head, tail));
    }

    // ───────────── execute ─────────────

    function testExecuteDeadlineRules() public {
        vm.deal(address(wallet), 10);
        PQWallet.Call[] memory calls = oneCall(address(0xBEEF), 1, "");
        bytes32 payloadHash = keccak256(abi.encode(calls));
        uint64 dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("execute"), payloadHash, 0, dl);

        vm.expectRevert(Expired.selector);
        wallet.execute(calls, 0, dummySig());

        uint64 past = uint64(vm.getBlockTimestamp() - 1);
        active.allow(PK1, actionDigest(wallet, activeTuple, bytes32("execute"), payloadHash, 0, past));
        vm.expectRevert(Expired.selector);
        wallet.execute(calls, past, dummySig());

        uint64 nowTs = uint64(vm.getBlockTimestamp());
        active.allow(PK1, actionDigest(wallet, activeTuple, bytes32("execute"), payloadHash, 0, nowTs));
        wallet.execute(calls, nowTs, dummySig());
        assertEq(wallet.nonce(), 1);

        uint64 maxDl = type(uint64).max;
        active.allow(PK1, actionDigest(wallet, activeTuple, bytes32("execute"), payloadHash, 1, maxDl));
        wallet.execute(calls, maxDl, dummySig());
        assertEq(wallet.nonce(), 2);
    }

    function testExecuteEnvelopeFieldBinding() public {
        address recipient = address(0xBEEF);
        vm.deal(address(wallet), 10 ether);
        PQWallet.Call[] memory calls = oneCall(recipient, 1 ether, "");
        bytes32 payloadHash = keccak256(abi.encode(calls));
        uint64 dl = deadline(1 hours);

        active.allow(
            PK1, customActionDigest(CHAIN_ID + 1, address(wallet), SCHEME, bytes32("execute"), payloadHash, activeTuple, 0, 0, address(0), dl)
        );
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls, dl, dummySig());

        active.allow(
            PK1, customActionDigest(CHAIN_ID, address(0x1234), SCHEME, bytes32("execute"), payloadHash, activeTuple, 0, 0, address(0), dl)
        );
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls, dl, dummySig());

        active.allow(
            PK1, customActionDigest(CHAIN_ID, address(wallet), bytes32("other-scheme"), bytes32("execute"), payloadHash, activeTuple, 0, 0, address(0), dl)
        );
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls, dl, dummySig());

        active.allow(
            PK1, customActionDigest(CHAIN_ID, address(wallet), SCHEME, bytes32("cancel"), payloadHash, activeTuple, 0, 0, address(0), dl)
        );
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls, dl, dummySig());

        active.allow(
            PK1, customActionDigest(CHAIN_ID, address(wallet), SCHEME, bytes32("execute"), payloadHash, activeTuple, 0, 1, address(0), dl)
        );
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls, dl, dummySig());

        active.allow(
            PK1, customActionDigest(CHAIN_ID, address(wallet), SCHEME, bytes32("execute"), payloadHash, activeTuple, 0, 0, recipient, dl)
        );
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls, dl, dummySig());

        active.allow(
            PK1, customActionDigest(CHAIN_ID, address(wallet), SCHEME, bytes32("execute"), payloadHash, activeTuple, 5, 0, address(0), dl)
        );
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls, dl, dummySig());

        PQWallet.Call[] memory other = oneCall(recipient, 2 ether, "");
        active.allow(
            PK1, customActionDigest(CHAIN_ID, address(wallet), SCHEME, bytes32("execute"), keccak256(abi.encode(other)), activeTuple, 0, 0, address(0), dl)
        );
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls, dl, dummySig());

        assertEq(wallet.nonce(), 0);
        assertEq(recipient.balance, 0);

        allowAction(wallet, active, PK1, bytes32("execute"), payloadHash, 0, dl);
        wallet.execute(calls, dl, dummySig());
        assertEq(recipient.balance, 1 ether);
        assertEq(wallet.nonce(), 1);
    }

    function testExecuteReplayAndAtomicity() public {
        address recipient = address(0xBEEF);
        vm.deal(address(wallet), 5 ether);
        RevertingTarget rev = new RevertingTarget();
        PQWallet.Call[] memory calls = new PQWallet.Call[](2);
        calls[0] = PQWallet.Call(recipient, 1 ether, "");
        calls[1] = PQWallet.Call(address(rev), 1 ether, abi.encodeWithSelector(rev.fail.selector));
        bytes32 payloadHash = keccak256(abi.encode(calls));
        uint64 dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("execute"), payloadHash, 0, dl);
        vm.expectRevert();
        wallet.execute(calls, dl, dummySig());
        assertEq(wallet.nonce(), 0);
        assertEq(recipient.balance, 0);

        calls[1] = PQWallet.Call(address(rev), 0, "");
        payloadHash = keccak256(abi.encode(calls));
        allowAction(wallet, active, PK1, bytes32("execute"), payloadHash, 0, dl);
        wallet.execute(calls, dl, dummySig());
        assertEq(recipient.balance, 1 ether);
        assertEq(wallet.nonce(), 1);
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls, dl, dummySig());
        assertEq(recipient.balance, 1 ether);
        assertEq(wallet.nonce(), 1);
    }

    function testExecuteNonceConsumedBeforeCallsAndReentrancyLocked() public {
        ReenterTarget target = new ReenterTarget();
        target.setWallet(address(wallet));
        PQWallet.Call[] memory calls = new PQWallet.Call[](2);
        calls[0] = PQWallet.Call(address(target), 0, abi.encodeWithSelector(target.observe.selector, address(wallet)));
        calls[1] = PQWallet.Call(address(target), 0, abi.encodeWithSelector(target.poke.selector));
        uint64 dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("execute"), keccak256(abi.encode(calls)), 0, dl);
        wallet.execute(calls, dl, dummySig());
        assertEq(target.observedNonce(), 1);
        assertTrue(target.tried());
        assertTrue(target.reverted());
        assertEq(wallet.nonce(), 1);

        calls = oneCall(address(target), 0, abi.encodeWithSelector(target.poke.selector));
        dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("execute"), keccak256(abi.encode(calls)), 1, dl);
        wallet.execute(calls, dl, dummySig());
        assertEq(wallet.nonce(), 2);
    }

    function testVerifierFailureIsDistinctFromInvalidSignature() public {
        PQWallet.Call[] memory calls = oneCall(address(0xBEEF), 0, "");
        bytes32 payloadHash = keccak256(abi.encode(calls));
        uint64 dl = deadline(1 hours);
        active.allow(PK1, actionDigest(wallet, activeTuple, bytes32("execute"), payloadHash, 0, dl));

        active.setMode(1);
        vm.expectRevert(VerifierCallFailed.selector);
        wallet.execute(calls, dl, dummySig());

        active.setMode(2);
        vm.expectRevert(VerifierCallFailed.selector);
        wallet.execute(calls, dl, dummySig());

        active.setMode(3);
        vm.expectRevert(VerifierCallFailed.selector);
        wallet.execute(calls, dl, dummySig());

        active.setMode(0);
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls, dl, new bytes(10));

        vm.etch(address(active), "");
        vm.expectRevert(VerifierCallFailed.selector);
        wallet.execute(calls, dl, dummySig());
    }

    // ───────────── rotate ─────────────

    function testRotateSuccessAndPoP() public {
        uint64 dl = deadline(1 hours);
        bytes32 popDigest = popDigestFor(wallet, PK1, PK2, 0, dl);
        doRotate(wallet, active, PK1, PK2, popDigest, dl);

        assertEq(wallet.publicKey(), PK2);
        assertEq(wallet.nonce(), 1);
        assertEq(wallet.authEpoch(), 1);

        PQWallet.Call[] memory calls = oneCall(address(0xBEEF), 0, "");
        bytes32 payloadHash = keccak256(abi.encode(calls));
        dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("execute"), payloadHash, 1, dl);
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls, dl, dummySig());
        allowAction(wallet, active, PK2, bytes32("execute"), payloadHash, 1, dl);
        wallet.execute(calls, dl, dummySig());
        assertEq(wallet.nonce(), 2);
    }

    function testRotatePoPRules() public {
        uint64 dl = deadline(1 hours);
        bytes memory popSig = dummySig();
        bytes32 payloadHash = keccak256(abi.encode(PK2, popSig));
        allowAction(wallet, active, PK1, bytes32("rotate"), payloadHash, 0, dl);

        active.allow(PK1, popDigestFor(wallet, PK1, PK2, 0, dl));
        vm.expectRevert(InvalidSignature.selector);
        wallet.rotate(PK2, popSig, dl, dummySig());

        active.allow(PK2, popDigestFor(wallet, PK1, PK2, 0, dl + 1));
        vm.expectRevert(InvalidSignature.selector);
        wallet.rotate(PK2, popSig, dl, dummySig());

        active.allow(PK2, popDigestFor(wallet, PK1, PK2, 1, dl));
        vm.expectRevert(InvalidSignature.selector);
        wallet.rotate(PK2, popSig, dl, dummySig());

        active.allow(PK2, popDigestFor(wallet, PK1, PK2, 0, dl));
        vm.expectRevert(InvalidSignature.selector);
        wallet.rotate(PK2, new bytes(10), dl, dummySig());

        vm.expectRevert(InvalidPublicKey.selector);
        wallet.rotate(bytes32(0), popSig, dl, dummySig());

        wallet.rotate(PK2, popSig, dl, dummySig());
        assertEq(wallet.publicKey(), PK2);
    }

    function testRotateClearsPending() public {
        MockVerifier128s v2 = upgradeToMock(V2);
        MockVerifier128s v3 = new MockVerifier128s(SCHEME, V3);
        uint64 dl = deadline(1 hours);
        bytes32 ph = scheduleUpgrade(wallet, v2, PK1, tupleOf(v3), dl);
        assertTrue(ph != bytes32(0));
        assertTrue(wallet.pendingHash() != bytes32(0));

        dl = deadline(1 hours);
        uint256 nonce_ = wallet.nonce();
        bytes32 popDigest = popDigestFor(wallet, PK1, PK2, nonce_, dl);
        doRotate(wallet, v2, PK1, PK2, popDigest, dl);

        assertEq(wallet.pendingHash(), bytes32(0));
        assertEq(wallet.publicKey(), PK2);
        assertEq(wallet.activeVerifier(), address(v2));
        assertEq(wallet.authEpoch(), 2);
        dl = deadline(1 hours);
        bytes memory sp3 = abi.encode(tupleOf(v3));
        vm.expectRevert();
        wallet.activate(sp3, dl, dummySig());
    }

    function testRotateBlockedWhenActiveVerifierUnusable() public {
        uint64 dl = deadline(1 hours);
        bytes32 popDigest = popDigestFor(wallet, PK1, PK2, 0, dl);
        bytes32 payloadHash = keccak256(abi.encode(PK2, dummySig()));
        allowAction(wallet, active, PK1, bytes32("rotate"), payloadHash, 0, dl);
        active.allow(PK2, popDigest);

        active.setMode(1);
        vm.expectRevert(VerifierCallFailed.selector);
        wallet.rotate(PK2, dummySig(), dl, dummySig());
        assertEq(wallet.publicKey(), PK1);
        assertEq(wallet.nonce(), 0);

        active.setMode(0);
        vm.etch(address(active), "");
        vm.expectRevert(VerifierCallFailed.selector);
        wallet.rotate(PK2, dummySig(), dl, dummySig());
        assertEq(wallet.publicKey(), PK1);
    }

    function testRotateRevertsOnAuthEpochOverflow() public {
        uint64 dl = deadline(1 hours);
        bytes32 popDigest = popDigestFor(wallet, PK1, PK2, 0, dl);
        bytes memory popSig = dummySig();
        bytes32 payloadHash = keccak256(abi.encode(PK2, popSig));
        allowAction(wallet, active, PK1, bytes32("rotate"), payloadHash, 0, dl);
        active.allow(PK2, popDigest);

        // Slots: _active (0-2), publicKey (3), nonce (4), authEpoch (5).
        vm.store(address(wallet), bytes32(uint256(5)), bytes32(uint256(type(uint64).max)));
        assertEq(wallet.authEpoch(), type(uint64).max);

        vm.expectRevert(AuthEpochOverflow.selector);
        wallet.rotate(PK2, popSig, dl, dummySig());
        assertEq(wallet.publicKey(), PK1);
        assertEq(wallet.nonce(), 0);
        assertEq(wallet.authEpoch(), type(uint64).max);
    }

    function testAuthEpochPreventsMessageRevivalAcrossRotationAndRotationBack() public {
        bytes32 h = keccak256("hello");
        bytes32 epoch0Digest = messageDigestFor(wallet, h, 0);
        active.allow(PK1, epoch0Digest);
        assertEq(wallet.isValidSignature(h, dummySig()), wallet.ERC1271_MAGIC());

        uint64 dl = deadline(1 hours);
        bytes32 pop1 = popDigestFor(wallet, PK1, PK2, 0, dl);
        doRotate(wallet, active, PK1, PK2, pop1, dl);
        assertEq(wallet.authEpoch(), 1);
        assertEq(wallet.isValidSignature(h, dummySig()), wallet.ERC1271_FAILURE());

        dl = deadline(1 hours);
        bytes32 pop2 = popDigestFor(wallet, PK2, PK1, wallet.nonce(), dl);
        doRotate(wallet, active, PK2, PK1, pop2, dl);
        assertEq(wallet.publicKey(), PK1);
        assertEq(wallet.authEpoch(), 2);
        assertEq(wallet.isValidSignature(h, dummySig()), wallet.ERC1271_FAILURE());

        active.allow(PK1, messageDigestFor(wallet, h, 2));
        assertEq(wallet.isValidSignature(h, dummySig()), wallet.ERC1271_MAGIC());
    }

    function testAuthEpochPreventsMessageRevivalAcrossUpgrades() public {
        bytes32 h = keccak256("order");
        active.allow(PK1, messageDigestFor(wallet, h, 0));
        assertEq(wallet.isValidSignature(h, dummySig()), wallet.ERC1271_MAGIC());

        MockVerifier128s v2 = upgradeToMock(V2);
        assertEq(wallet.authEpoch(), 1);
        assertEq(wallet.isValidSignature(h, dummySig()), wallet.ERC1271_FAILURE());
        v2.allow(PK1, messageDigestFor(wallet, h, 1));
        assertEq(wallet.isValidSignature(h, dummySig()), wallet.ERC1271_MAGIC());

        MockVerifier128s v3 = new MockVerifier128s(SCHEME, V3);
        uint64 dl = deadline(1 hours);
        scheduleUpgrade(wallet, v2, PK1, tupleOf(v3), dl);
        vm.warp(wallet.pendingAction().eta);
        activateAs(wallet, v2, PK1, abi.encode(tupleOf(v3)), deadline(1 hours));
        assertEq(wallet.authEpoch(), 2);
        assertEq(wallet.activeVerifier(), address(v3));
        assertEq(wallet.isValidSignature(h, dummySig()), wallet.ERC1271_FAILURE());
        v3.allow(PK1, messageDigestFor(wallet, h, 2));
        assertEq(wallet.isValidSignature(h, dummySig()), wallet.ERC1271_MAGIC());
    }

    // ───────────── ERC-1271 / verifyMessage ─────────────

    function testErc1271AndVerifyMessageDomain() public {
        bytes32 h = keccak256("login-challenge");
        bytes32 epoch0 = messageDigestFor(wallet, h, 0);
        active.allow(PK1, epoch0);

        assertEq(wallet.isValidSignature(h, dummySig()), bytes4(0x1626ba7e));
        assertTrue(wallet.verifyMessage(h, dummySig()));
        assertFalse(wallet.verifyMessage(keccak256("other"), dummySig()));

        active.allow(PK1, messageDigestFor(wallet, h, 1));
        active.disallow(PK1, epoch0);
        assertEq(wallet.isValidSignature(h, dummySig()), bytes4(0xffffffff));
        assertFalse(wallet.verifyMessage(h, dummySig()));
    }

    function testErc1271MalformedLengthsAndVerifierFailures() public {
        bytes32 h = keccak256("x");
        active.allow(PK1, messageDigestFor(wallet, h, 0));
        assertEq(wallet.isValidSignature(h, new bytes(0)), bytes4(0xffffffff));
        assertEq(wallet.isValidSignature(h, new bytes(7855)), bytes4(0xffffffff));
        assertEq(wallet.isValidSignature(h, new bytes(7857)), bytes4(0xffffffff));
        assertFalse(wallet.verifyMessage(h, new bytes(0)));
        assertFalse(wallet.verifyMessage(h, new bytes(7857)));

        active.setMode(1);
        assertEq(wallet.isValidSignature(h, new bytes(5)), bytes4(0xffffffff));
        vm.expectRevert(VerifierCallFailed.selector);
        wallet.isValidSignature(h, dummySig());
        vm.expectRevert(VerifierCallFailed.selector);
        wallet.verifyMessage(h, dummySig());

        active.setMode(2);
        vm.expectRevert(VerifierCallFailed.selector);
        wallet.isValidSignature(h, dummySig());
        active.setMode(3);
        vm.expectRevert(VerifierCallFailed.selector);
        wallet.verifyMessage(h, dummySig());
        active.setMode(0);
        vm.etch(address(active), "");
        vm.expectRevert(VerifierCallFailed.selector);
        wallet.isValidSignature(h, dummySig());
    }

    // ───────────── receiver hooks / receive ─────────────

    function testReceiverHooksAndReceive() public {
        assertEq(wallet.onERC721Received(address(0), address(0), 0, ""), bytes4(0x150b7a02));
        assertEq(wallet.onERC1155Received(address(0), address(0), 0, 0, ""), bytes4(0xf23a6e61));
        uint256[] memory ids = new uint256[](0);
        uint256[] memory amounts = new uint256[](0);
        assertEq(wallet.onERC1155BatchReceived(address(0), address(0), ids, amounts, ""), bytes4(0xbc197c81));
        vm.deal(address(this), 1 ether);
        (bool ok,) = address(wallet).call{value: 0.5 ether}("");
        assertTrue(ok);
        assertEq(address(wallet).balance, 0.5 ether);
    }
}

contract RevertingTarget {
    function fail() external pure {
        revert("boom");
    }

    receive() external payable {}
}
