// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {PQWallet} from "../../src/PQWallet.sol";
import {MockVerifier128s} from "./MockVerifier128s.sol";

/// @notice Fuzz/invariant handler for the forward-only PQWallet 128s. Every operation wraps
///         the wallet call in try/catch and only increments counters on success; handler
///         functions never revert.
contract PQWallet128sHandler {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 internal constant SCHEME = 0x736c682d6473612d736861322d31323873000000000000000000000000000000;
    bytes32 internal constant ACTION_DOMAIN = keccak256("PQWALLET-ACTION/v1");
    bytes32 internal constant POP_DOMAIN = keccak256("PQWALLET-ROTATION-POP/v1");
    bytes32 internal constant PK1 = bytes32(uint256(0x1111111111111111111111111111111111111111111111111111111111111111));
    bytes32 internal constant PK2 = bytes32(uint256(0x2222222222222222222222222222222222222222222222222222222222222222));
    bytes32 internal constant PK3 = bytes32(uint256(0x3333333333333333333333333333333333333333333333333333333333333333));

    PQWallet public wallet;
    MockVerifier128s[4] internal mocks;
    bytes32[4] internal versions;
    address internal recipient = address(0xBEEF);

    uint256 public successCount;
    uint256 public totalSent;
    uint256 public lastEpoch;

    constructor() {
        versions[0] = bytes32("v1.0.0");
        versions[1] = bytes32("v1.1.0");
        versions[2] = bytes32("v1.2.0");
        versions[3] = bytes32("v1.3.0");
        for (uint256 i; i < 4; ++i) {
            mocks[i] = new MockVerifier128s(SCHEME, versions[i]);
        }
        wallet = new PQWallet(
            SCHEME, PK1, address(mocks[0]), versions[0], address(mocks[0]).codehash
        );
        vm.deal(address(wallet), 100 ether);
    }

    function _dummySig() internal pure returns (bytes memory) {
        return new bytes(7856);
    }

    function _idxOf(address a) internal view returns (uint256) {
        if (a == address(0)) return 255;
        for (uint256 i; i < 4; ++i) {
            if (address(mocks[i]) == a) return i;
        }
        return 255;
    }

    function _tuple(uint256 idx) internal view returns (PQWallet.VerifierTuple memory) {
        return PQWallet.VerifierTuple(address(mocks[idx]), versions[idx], address(mocks[idx]).codehash);
    }

    function _dl() internal view returns (uint64) {
        return uint64(vm.getBlockTimestamp() + 3600);
    }

    function _actionDigest(
        bytes32 actionType,
        bytes32 payloadHash,
        PQWallet.VerifierTuple memory auth,
        uint256 nonce_,
        uint64 dl
    ) internal view returns (bytes32) {
        bytes memory head = abi.encode(
            ACTION_DOMAIN,
            block.chainid,
            address(wallet),
            SCHEME,
            nonce_,
            actionType,
            payloadHash
        );
        bytes memory tail = abi.encode(
            auth.verifier, auth.version, auth.codehash, uint256(0), address(0), dl
        );
        return keccak256(bytes.concat(head, tail));
    }

    function _sync() internal {
        uint64 e = wallet.authEpoch();
        if (e > lastEpoch) lastEpoch = e;
    }

    function advanceTime(uint256 dt) external {
        dt = dt % (10 days + 1);
        vm.warp(vm.getBlockTimestamp() + dt);
        _sync();
    }

    function execute(uint256 callKind, uint256 value) external {
        uint256 activeIdx = _idxOf(wallet.activeVerifier());
        if (activeIdx == 255) return;
        uint256 bal = address(wallet).balance;
        uint256 v = bal == 0 ? 0 : value % (bal + 1);
        uint256 kind = callKind % 4;
        PQWallet.Call[] memory calls;
        if (kind == 0) {
            calls = new PQWallet.Call[](0);
            v = 0;
        } else if (kind == 3) {
            calls = new PQWallet.Call[](1);
            calls[0] = PQWallet.Call(address(this), 0, abi.encodeWithSelector(bytes4(0xdeadbeef)));
            v = 0;
        } else {
            calls = new PQWallet.Call[](1);
            bytes memory data = new bytes(0);
            if (kind == 2) data = hex"1234";
            calls[0] = PQWallet.Call(recipient, v, data);
        }
        uint64 dl = _dl();
        bytes32 payloadHash = keccak256(abi.encode(calls));
        bytes32 digest = _actionDigest(bytes32("execute"), payloadHash, _tuple(activeIdx), wallet.nonce(), dl);
        mocks[activeIdx].allow(wallet.publicKey(), digest);
        try wallet.execute(calls, dl, _dummySig()) {
            successCount++;
            totalSent += v;
        } catch {}
        _sync();
    }

    function scheduleUpgrade(uint8 targetIdx, bool doReplace) external {
        uint256 activeIdx = _idxOf(wallet.activeVerifier());
        if (activeIdx == 255) return;
        PQWallet.VerifierTuple memory target = _tuple(uint256(targetIdx) % 4);
        uint64 dl = _dl();
        if (doReplace) {
            bytes32 replaced = wallet.pendingHash();
            bytes memory newScheduled = abi.encode(target);
            bytes32 ph = keccak256(abi.encode(replaced, uint8(1), newScheduled));
            bytes32 digest = _actionDigest(bytes32("replace"), ph, _tuple(activeIdx), wallet.nonce(), dl);
            mocks[activeIdx].allow(wallet.publicKey(), digest);
            try wallet.replaceUpgrade(replaced, target, dl, _dummySig()) {
                successCount++;
            } catch {}
        } else {
            bytes32 ph = keccak256(abi.encode(target));
            bytes32 digest = _actionDigest(bytes32("upgrade"), ph, _tuple(activeIdx), wallet.nonce(), dl);
            mocks[activeIdx].allow(wallet.publicKey(), digest);
            try wallet.upgrade(target, dl, _dummySig()) {
                successCount++;
            } catch {}
        }
        _sync();
    }

    function activate() external {
        PQWallet.PendingAction memory p = wallet.pendingAction();
        if (p.hash == bytes32(0) || p.kind != 1) return;
        uint256 authIdx = _idxOf(p.authorizer.verifier);
        if (authIdx == 255) return;
        bytes memory sp = abi.encode(p.target);

        uint256 nowTs = vm.getBlockTimestamp();
        uint256 dlN = nowTs + 3600;
        if (dlN > uint256(p.expiry)) dlN = p.expiry;
        if (dlN < nowTs) return;
        uint64 dl = uint64(dlN);
        bytes32 actPH = keccak256(abi.encode(p.hash));
        bytes32 digest = _actionDigest(bytes32("activate"), actPH, p.authorizer, wallet.nonce(), dl);
        mocks[authIdx].allow(wallet.publicKey(), digest);
        try wallet.activate(sp, dl, _dummySig()) {
            successCount++;
        } catch {}
        _sync();
    }

    function cancel() external {
        bytes32 ph = wallet.pendingHash();
        if (ph == bytes32(0)) return;
        uint256 activeIdx = _idxOf(wallet.activeVerifier());
        if (activeIdx == 255) return;
        uint64 dl = _dl();
        bytes32 payloadHash = keccak256(abi.encode(ph));
        bytes32 digest = _actionDigest(bytes32("cancel"), payloadHash, _tuple(activeIdx), wallet.nonce(), dl);
        mocks[activeIdx].allow(wallet.publicKey(), digest);
        try wallet.cancel(ph, dl, _dummySig()) {
            successCount++;
        } catch {}
        _sync();
    }

    function rotate(uint8 keyChoice) external {
        uint256 activeIdx = _idxOf(wallet.activeVerifier());
        if (activeIdx == 255) return;
        uint256 k = uint256(keyChoice) % 3;
        bytes32 newPk = k == 0 ? PK1 : k == 1 ? PK2 : PK3;
        bytes32 currentPk = wallet.publicKey();
        uint256 nonce_ = wallet.nonce();
        uint64 dl = _dl();
        bytes memory popSig = _dummySig();
        bytes32 popDigest = keccak256(
            abi.encode(POP_DOMAIN, block.chainid, address(wallet), SCHEME, nonce_, currentPk, newPk, dl)
        );
        bytes32 payloadHash = keccak256(abi.encode(newPk, popSig));
        bytes32 digest = _actionDigest(bytes32("rotate"), payloadHash, _tuple(activeIdx), nonce_, dl);
        mocks[activeIdx].allow(currentPk, digest);
        mocks[activeIdx].allow(newPk, popDigest);
        try wallet.rotate(newPk, popSig, dl, _dummySig()) {
            successCount++;
        } catch {}
        _sync();
    }
}
