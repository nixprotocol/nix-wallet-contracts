// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {PQWallet} from "../src/PQWallet.sol";
import {PQWalletFactory} from "../src/PQWalletFactory.sol";
import {SLHDSA_SHA2_128s_Verifier} from "../src/SLHDSA_SHA2_128s_Verifier.sol";
import {MockVerifier128s} from "./mocks/MockVerifier128s.sol";
import {PQWallet128sBase} from "./PQWallet128sBase.t.sol";

/// @notice Logs gas used by the measured paths; numbers are captured in README.md (Measured cost).
contract Measurements128sTest is PQWallet128sBase {
    function testMeasureMockWalletActions() public {
        vm.deal(address(wallet), 10 ether);
        PQWallet.Call[] memory calls = oneCall(address(0xBEEF), 0.1 ether, "");
        uint64 dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("execute"), keccak256(abi.encode(calls)), wallet.nonce(), dl);
        uint256 g0 = gasleft();
        wallet.execute(calls, dl, dummySig());
        emit log_named_uint("measure.execute", g0 - gasleft());

        MockVerifier128s v2 = new MockVerifier128s(SCHEME, V2);
        PQWallet.VerifierTuple memory t2 = tupleOf(v2);
        bytes32 upgradePayload = keccak256(abi.encode(t2));
        dl = deadline(1 hours);
        allowAction(wallet, active, PK1, bytes32("upgrade"), upgradePayload, wallet.nonce(), dl);
        g0 = gasleft();
        bytes32 ph = wallet.upgrade(t2, dl, dummySig());
        emit log_named_uint("measure.upgradeSchedule", g0 - gasleft());

        PQWallet.PendingAction memory p = wallet.pendingAction();
        vm.warp(p.eta);
        dl = deadline(1 hours);
        bytes32 actPayload = keccak256(abi.encode(ph));
        allowAction(wallet, active, PK1, bytes32("activate"), actPayload, wallet.nonce(), dl);
        g0 = gasleft();
        wallet.activate(abi.encode(t2), dl, dummySig());
        emit log_named_uint("measure.upgradeActivate", g0 - gasleft());

        dl = deadline(1 hours);
        bytes memory popSig = dummySig();
        bytes32 popDigest = popDigestFor(wallet, PK1, PK2, wallet.nonce(), dl);
        bytes32 rotPayload = keccak256(abi.encode(PK2, popSig));
        allowAction(wallet, v2, PK1, bytes32("rotate"), rotPayload, wallet.nonce(), dl);
        v2.allow(PK2, popDigest);
        g0 = gasleft();
        wallet.rotate(PK2, popSig, dl, dummySig());
        emit log_named_uint("measure.rotate", g0 - gasleft());

        MockVerifier128s v3 = new MockVerifier128s(SCHEME, V3);
        dl = deadline(1 hours);
        bytes32 ph2 = scheduleUpgrade(wallet, v2, PK2, tupleOf(v3), dl);
        dl = deadline(1 hours);
        allowAction(wallet, v2, PK2, bytes32("cancel"), keccak256(abi.encode(ph2)), wallet.nonce(), dl);
        g0 = gasleft();
        wallet.cancel(ph2, dl, dummySig());
        emit log_named_uint("measure.cancel", g0 - gasleft());
    }

    function testMeasureFactoryDeploy() public {
        PQWalletFactory factory = new PQWalletFactory();
        MockVerifier128s v = new MockVerifier128s(SCHEME, V1);
        uint256 g0 = gasleft();
        PQWallet w = factory.deployWallet(SCHEME, PK1, address(v), V1, address(v).codehash);
        emit log_named_uint("measure.factoryDeployWallet", g0 - gasleft());
        assertTrue(address(w) != address(0));
    }
}

contract MeasurementsRealVerifierTest is Test {
    address internal constant VADDR = address(uint160(0xa1));
    address payable internal constant WADDR = payable(address(uint160(0xb2)));
    address internal constant RECIPIENT = address(uint160(0xc3));

    function testMeasureVerifierGasAndRealExecute() public {
        vm.chainId(11155111);
        vm.warp(1_800_000_000);
        string memory json = vm.readFile("test-vectors/real-verifier-flow-vectors.json");
        bytes32 pk = vm.parseJsonBytes32(json, ".publicKeys.key1");
        bytes32 vch = vm.parseJsonBytes32(json, ".verifier.codehash");
        bytes memory dg = vm.parseJsonBytes(json, ".execute.envelopeDigest");
        bytes memory sig = vm.parseJsonBytes(json, ".execute.signature");
        bytes32 digest;
        assembly { digest := mload(add(dg, 32)) }
        SLHDSA_SHA2_128s_Verifier verifier = new SLHDSA_SHA2_128s_Verifier();
        uint256 g0 = gasleft();
        bool ok = verifier.verify(pk, digest, sig);
        uint256 verifyGas = g0 - gasleft();
        emit log_named_uint("measure.verifierVerifyRealSig", verifyGas);
        assertTrue(ok);

        // Etch the exact vector-bound verifier runtime (the local build differs
        // only in the trailing solc metadata hash; see the real-verifier test).
        vm.etch(VADDR, vm.parseJsonBytes(json, ".verifier.runtimeCodeHex"));
        PQWallet template = new PQWallet(bytes32("slh-dsa-sha2-128s"), pk, VADDR, bytes32("v1.0.0"), vch);
        vm.etch(WADDR, address(template).code);
        for (uint256 i; i < 24; ++i) vm.store(WADDR, bytes32(i), vm.load(address(template), bytes32(i)));
        PQWallet w = PQWallet(WADDR);
        vm.deal(WADDR, 2 ether);
        PQWallet.Call[] memory calls = new PQWallet.Call[](1);
        calls[0] = PQWallet.Call(RECIPIENT, 1 ether, "");
        uint64 dl = uint64(vm.parseJsonUint(json, ".deadline"));
        g0 = gasleft();
        w.execute(calls, dl, sig);
        uint256 execGas = g0 - gasleft();
        emit log_named_uint("measure.walletExecuteRealVerifier", execGas);
        assertEq(w.nonce(), 1);
    }
}
