// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {PQWallet} from "../src/PQWallet.sol";
import {PQWalletFactory} from "../src/PQWalletFactory.sol";
import {MockVerifier128s} from "./mocks/MockVerifier128s.sol";

abstract contract PQWallet128sBase is Test {
    bytes32 internal constant SCHEME = bytes32("slh-dsa-sha2-128s");
    bytes32 internal constant V1 = bytes32("v1.0.0");
    bytes32 internal constant V2 = bytes32("v1.1.0");
    bytes32 internal constant V3 = bytes32("v1.2.0");
    bytes32 internal constant V4 = bytes32("v1.3.0");

    bytes32 internal constant PK1 = bytes32(uint256(0x1111111111111111111111111111111111111111111111111111111111111111));
    bytes32 internal constant PK2 = bytes32(uint256(0x2222222222222222222222222222222222222222222222222222222222222222));
    bytes32 internal constant PK3 = bytes32(uint256(0x3333333333333333333333333333333333333333333333333333333333333333));

    uint256 internal constant CHAIN_ID = 11155111;
    uint256 internal constant T0 = 1_800_000_000;

    MockVerifier128s internal active;
    PQWallet internal wallet;
    PQWallet.VerifierTuple internal activeTuple;

    function setUp() public virtual {
        vm.chainId(CHAIN_ID);
        vm.warp(T0);
        active = new MockVerifier128s(SCHEME, V1);
        activeTuple = tupleOf(active);
        wallet = new PQWallet(SCHEME, PK1, address(active), V1, address(active).codehash);
    }

    function tupleOf(MockVerifier128s v) internal view returns (PQWallet.VerifierTuple memory) {
        return PQWallet.VerifierTuple(address(v), v.version(), address(v).codehash);
    }

    function dummySig() internal pure returns (bytes memory) {
        return new bytes(7856);
    }

    // Use the cheatcode read so via-ir does not cache block.timestamp across vm.warp.
    function deadline(uint256 delta) internal view returns (uint64) {
        return uint64(vm.getBlockTimestamp() + delta);
    }

    function actionDigest(
        PQWallet w,
        PQWallet.VerifierTuple memory auth,
        bytes32 actionType,
        bytes32 payloadHash,
        uint256 nonce_,
        uint64 deadline_
    ) internal view returns (bytes32) {
        bytes memory head = abi.encode(
            keccak256("PQWALLET-ACTION/v1"),
            block.chainid,
            address(w),
            SCHEME,
            nonce_,
            actionType,
            payloadHash
        );
        bytes memory tail = abi.encode(
            auth.verifier, auth.version, auth.codehash, uint256(0), address(0), deadline_
        );
        return keccak256(bytes.concat(head, tail));
    }

    function pendingHashOf(
        uint8 kind,
        bytes32 payloadHash,
        PQWallet.VerifierTuple memory auth,
        PQWallet.VerifierTuple memory target,
        uint64 eta,
        uint64 expiry,
        uint256 schedulingNonce
    ) internal pure returns (bytes32) {
        bytes memory head = abi.encode(
            keccak256("PQWALLET-PENDING/v1"),
            kind,
            payloadHash,
            auth.verifier,
            auth.version,
            auth.codehash
        );
        bytes memory tail = abi.encode(
            target.verifier,
            target.version,
            target.codehash,
            eta,
            expiry,
            schedulingNonce
        );
        return keccak256(bytes.concat(head, tail));
    }

    function allowAction(
        PQWallet w,
        MockVerifier128s v,
        bytes32 pk,
        bytes32 actionType,
        bytes32 payloadHash,
        uint256 nonce_,
        uint64 deadline_
    ) internal returns (bytes32 digest) {
        digest = actionDigest(w, tupleOf(v), actionType, payloadHash, nonce_, deadline_);
        v.allow(pk, digest);
    }

    function oneCall(address target, uint256 value, bytes memory data)
        internal
        pure
        returns (PQWallet.Call[] memory calls)
    {
        calls = new PQWallet.Call[](1);
        calls[0] = PQWallet.Call(target, value, data);
    }

    function scheduleUpgrade(
        PQWallet w,
        MockVerifier128s authV,
        bytes32 pk,
        PQWallet.VerifierTuple memory target,
        uint64 dl
    ) internal returns (bytes32 ph) {
        bytes32 payloadHash = keccak256(abi.encode(target));
        allowAction(w, authV, pk, bytes32("upgrade"), payloadHash, w.nonce(), dl);
        ph = w.upgrade(target, dl, dummySig());
    }

    function activateAs(
        PQWallet w,
        MockVerifier128s authV,
        bytes32 pk,
        bytes memory scheduledPayload,
        uint64 dl
    ) internal {
        bytes32 ph = w.pendingHash();
        bytes32 activatePayloadHash = keccak256(abi.encode(ph));
        allowAction(w, authV, pk, bytes32("activate"), activatePayloadHash, w.nonce(), dl);
        w.activate(scheduledPayload, dl, dummySig());
    }

    function doReplaceUpgrade(
        PQWallet w,
        MockVerifier128s authV,
        bytes32 pk,
        bytes32 replacedPendingHash,
        PQWallet.VerifierTuple memory target,
        uint64 dl
    ) internal returns (bytes32 ph) {
        bytes memory newScheduled = abi.encode(target);
        bytes32 payloadHash = keccak256(abi.encode(replacedPendingHash, uint8(1), newScheduled));
        allowAction(w, authV, pk, bytes32("replace"), payloadHash, w.nonce(), dl);
        ph = w.replaceUpgrade(replacedPendingHash, target, dl, dummySig());
    }

    function doCancel(PQWallet w, MockVerifier128s authV, bytes32 pk, bytes32 ph, uint64 dl) internal {
        bytes32 payloadHash = keccak256(abi.encode(ph));
        allowAction(w, authV, pk, bytes32("cancel"), payloadHash, w.nonce(), dl);
        w.cancel(ph, dl, dummySig());
    }

    function doRotate(
        PQWallet w,
        MockVerifier128s authV,
        bytes32 pk,
        bytes32 newPk,
        bytes32 popDigest,
        uint64 dl
    ) internal {
        bytes memory popSig = dummySig();
        bytes32 payloadHash = keccak256(abi.encode(newPk, popSig));
        allowAction(w, authV, pk, bytes32("rotate"), payloadHash, w.nonce(), dl);
        authV.allow(newPk, popDigest);
        w.rotate(newPk, popSig, dl, dummySig());
    }

    function popDigestFor(PQWallet w, bytes32 currentPk, bytes32 newPk, uint256 nonce_, uint64 dl)
        internal
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                keccak256("PQWALLET-ROTATION-POP/v1"),
                block.chainid,
                address(w),
                SCHEME,
                nonce_,
                currentPk,
                newPk,
                dl
            )
        );
    }

    function messageDigestFor(PQWallet w, bytes32 hash, uint64 epoch) internal view returns (bytes32) {
        return keccak256(
            abi.encode(keccak256("PQWALLET-MESSAGE/v1"), block.chainid, address(w), epoch, hash)
        );
    }

    // Upgrade the wallet from `active` to a fresh mock `newVersion`. Afterwards the
    // new mock is active; there is no previous-verifier fallback state.
    function upgradeToMock(bytes32 newVersion) internal returns (MockVerifier128s next) {
        next = new MockVerifier128s(SCHEME, newVersion);
        PQWallet.VerifierTuple memory nextTuple = tupleOf(next);
        uint64 dl = deadline(1 hours);
        scheduleUpgrade(wallet, active, PK1, nextTuple, dl);
        PQWallet.PendingAction memory p = wallet.pendingAction();
        vm.warp(p.eta);
        dl = deadline(1 hours);
        activateAs(wallet, active, PK1, abi.encode(nextTuple), dl);
    }
}
