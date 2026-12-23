// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PQWallet} from "../src/PQWallet.sol";
import {Expired, InvalidDeadline, InvalidSignature} from "../src/Errors.sol";
import {MockVerifier128s} from "./mocks/MockVerifier128s.sol";
import {PQWallet128sBase} from "./PQWallet128sBase.t.sol";

contract PQWallet128sFuzzTest is PQWallet128sBase {
    function testFuzzExecuteDeadline(uint64 dl) public {
        uint64 nowTs = uint64(vm.getBlockTimestamp());
        PQWallet.Call[] memory calls = oneCall(address(0xBEEF), 0, "");
        bytes32 ph = keccak256(abi.encode(calls));
        if (dl == 0 || nowTs > uint256(dl)) {
            vm.expectRevert(Expired.selector);
            wallet.execute(calls, dl, dummySig());
            assertEq(wallet.nonce(), 0);
        } else {
            allowAction(wallet, active, PK1, bytes32("execute"), ph, 0, dl);
            wallet.execute(calls, dl, dummySig());
            assertEq(wallet.nonce(), 1);
        }
    }

    function testFuzzExecuteValue(uint96 amount) public {
        uint256 value = bound(uint256(amount), 0, 5 ether);
        vm.deal(address(wallet), 10 ether);
        address recipient = address(0xBEEF);
        PQWallet.Call[] memory calls = oneCall(recipient, value, "");
        bytes32 ph = keccak256(abi.encode(calls));
        uint64 dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("execute"), ph, 0, dl);
        wallet.execute(calls, dl, dummySig());
        assertEq(recipient.balance, value);
        assertEq(address(wallet).balance, 10 ether - value);
        assertEq(wallet.nonce(), 1);
    }

    function testFuzzActivationDeadlineWindow(uint64 dl) public {
        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        PQWallet.VerifierTuple memory t2 = tupleOf(v2);
        bytes32 ph = scheduleUpgrade(wallet, active, PK1, t2, deadline(1 hours));
        PQWallet.PendingAction memory p = wallet.pendingAction();
        vm.warp(p.eta);
        bytes memory sp = abi.encode(t2);
        bytes32 actPH = keccak256(abi.encode(ph));
        if (dl == 0 || p.eta > dl) {
            vm.expectRevert(Expired.selector);
            wallet.activate(sp, dl, dummySig());
            assertEq(wallet.nonce(), 1);
        } else if (dl > p.expiry) {
            vm.expectRevert(InvalidDeadline.selector);
            wallet.activate(sp, dl, dummySig());
            assertEq(wallet.nonce(), 1);
        } else {
            allowAction(wallet, active, PK1, bytes32("activate"), actPH, wallet.nonce(), dl);
            wallet.activate(sp, dl, dummySig());
            assertEq(wallet.activeVerifier(), address(v2));
            assertEq(wallet.nonce(), 2);
        }
    }

    function testFuzzWrongDigestAlwaysRejected(bytes32 wrongDigest) public {
        vm.assume(wrongDigest != keccak256(abi.encode(oneCall(address(0xBEEF), 0, ""))));
        PQWallet.Call[] memory calls = oneCall(address(0xBEEF), 0, "");
        uint64 dl = deadline(1 hours);
        active.allow(PK1, wrongDigest);
        vm.expectRevert(InvalidSignature.selector);
        wallet.execute(calls, dl, dummySig());
        assertEq(wallet.nonce(), 0);
    }
}
