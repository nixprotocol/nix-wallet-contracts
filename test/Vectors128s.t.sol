// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {PQWallet} from "../src/PQWallet.sol";
import {Vectors128sData as V} from "./Vectors128sData.sol";

/// @notice Format/encoding vectors for the on-chain actions plus release, handoff,
///         log, and witness encodings used by off-chain components not shipped in
///         this repository (covered here as pure encoding compatibility vectors).
contract Vectors128sTest is Test {
    address internal constant WALLET = 0x1111111111111111111111111111111111111111;
    address internal constant ACTIVE = 0x2222222222222222222222222222222222222222;
    address internal constant TARGET = 0x4444444444444444444444444444444444444444;
    address internal constant TARGET2 = 0x4445444444444444444444444444444444444444;
    address internal constant RECIPIENT = 0x8888888888888888888888888888888888888888;
    address internal constant TOKEN = 0x6666666666666666666666666666666666666666;
    address internal constant FEE_RECIPIENT = 0x9999999999999999999999999999999999999999;
    uint256 internal constant CHAIN_ID = 11155111;
    uint64 internal constant DEADLINE = 1800003600;

    function activeTuple() internal pure returns (PQWallet.VerifierTuple memory) {
        return PQWallet.VerifierTuple(ACTIVE, bytes32("v1.0.0"), bytes32(uint256(0xaa) * 0x0101010101010101010101010101010101010101010101010101010101010101));
    }

    function targetTuple() internal pure returns (PQWallet.VerifierTuple memory) {
        return PQWallet.VerifierTuple(TARGET, bytes32("v1.1.0"), bytes32(uint256(0xcc) * 0x0101010101010101010101010101010101010101010101010101010101010101));
    }

    function target2Tuple() internal pure returns (PQWallet.VerifierTuple memory) {
        return PQWallet.VerifierTuple(TARGET2, bytes32("v1.2.0"), bytes32(uint256(0xdd) * 0x0101010101010101010101010101010101010101010101010101010101010101));
    }

    function testDomainsAndLabels() public pure {
        assertEq(keccak256("PQWALLET-ACTION/v1"), V.DOMAIN_ACTION);
        assertEq(keccak256("PQWALLET-PENDING/v1"), V.DOMAIN_PENDING);
        assertEq(keccak256("PQWALLET-ROTATION-POP/v1"), V.DOMAIN_ROTATION_POP);
        assertEq(keccak256("PQWALLET-MESSAGE/v1"), V.DOMAIN_MESSAGE);
        assertEq(keccak256("PQWALLET-RELEASE-RECORD/v1"), V.DOMAIN_RELEASE_RECORD);
        assertEq(keccak256("PQWALLET-RELEASE/v1"), V.DOMAIN_RELEASE_SIGNING);
        assertEq(keccak256("PQWALLET-RELEASE-HANDOFF/v1"), V.DOMAIN_RELEASE_HANDOFF);
        assertEq(keccak256("PQWALLET-FACTORY-SALT/v2"), V.DOMAIN_FACTORY_SALT);
        assertEq(keccak256("PQWALLET-LOG-CHECKPOINT/v1"), V.DOMAIN_LOG_CHECKPOINT);
        assertEq(keccak256("PQWALLET-LOG-LEAF/v1"), V.DOMAIN_LOG_LEAF);
        assertEq(keccak256("PQWALLET-LOG-NODE/v1"), V.DOMAIN_LOG_NODE);
        assertEq(keccak256("PQWALLET-WITNESS-ATTEST/v1"), V.DOMAIN_WITNESS_ATTEST);

        assertEq(bytes32("slh-dsa-sha2-128s"), V.LABEL_SCHEME);
        assertEq(bytes32("v1.0.0"), V.LABEL_VERSION);
        assertEq(bytes32("execute"), V.LABEL_ACTION_EXECUTE);
        assertEq(bytes32("rotate"), V.LABEL_ACTION_ROTATE);
        assertEq(bytes32("upgrade"), V.LABEL_ACTION_UPGRADE);
        assertEq(bytes32("activate"), V.LABEL_ACTION_ACTIVATE);
        assertEq(bytes32("cancel"), V.LABEL_ACTION_CANCEL);
        assertEq(bytes32("replace"), V.LABEL_ACTION_REPLACE);
    }

    function testActionPayloadEncodings() public pure {
        bytes memory transferData = abi.encodeWithSelector(bytes4(0xa9059cbb), RECIPIENT, uint256(42));
        assertEq(transferData.length, 68);
        PQWallet.Call[] memory execCalls = new PQWallet.Call[](2);
        execCalls[0] = PQWallet.Call(RECIPIENT, 1234567890000000000, "");
        execCalls[1] = PQWallet.Call(TOKEN, 0, transferData);
        assertEq(keccak256(abi.encode(execCalls)), V.PAYLOAD_EXECUTE);

        bytes memory popSig = new bytes(7856);
        for (uint256 i; i < 7856; ++i) popSig[i] = 0xab;
        assertEq(keccak256(abi.encode(bytes32(uint256(0x02) * 0x0101010101010101010101010101010101010101010101010101010101010101), popSig)), V.PAYLOAD_ROTATE);
        assertEq(keccak256(abi.encode(targetTuple())), V.PAYLOAD_UPGRADE);
        assertEq(keccak256(abi.encode(V.PENDING_UPGRADE)), V.PAYLOAD_ACTIVATE);
        assertEq(keccak256(abi.encode(V.PENDING_UPGRADE)), V.PAYLOAD_CANCEL);
        bytes memory newScheduled = abi.encode(target2Tuple());
        assertEq(keccak256(abi.encode(V.PENDING_UPGRADE, uint8(1), newScheduled)), V.PAYLOAD_REPLACE);
    }

    function _envDigest(
        bytes32 actionType, bytes32 payloadHash, PQWallet.VerifierTuple memory auth,
        uint256 nonce_, uint256 feeAmount, address feeRecipient, uint64 deadline
    ) internal pure returns (bytes32) {
        bytes memory head = abi.encode(
            V.DOMAIN_ACTION, CHAIN_ID, WALLET, V.LABEL_SCHEME, nonce_, actionType, payloadHash
        );
        bytes memory tail = abi.encode(
            auth.verifier, auth.version, auth.codehash, feeAmount, feeRecipient, deadline
        );
        bytes memory enc = bytes.concat(head, tail);
        assertEq(enc.length, 13 * 32);
        return keccak256(enc);
    }

    function testEnvelopeEncodings() public pure {
        PQWallet.VerifierTuple memory a = activeTuple();
        assertEq(_envDigest(V.LABEL_ACTION_EXECUTE, V.PAYLOAD_EXECUTE, a, 0, 0, address(0), DEADLINE), V.ENV_EXECUTE);
        assertEq(_envDigest(V.LABEL_ACTION_ROTATE, V.PAYLOAD_ROTATE, a, 1, 0, address(0), DEADLINE), V.ENV_ROTATE);
        assertEq(_envDigest(V.LABEL_ACTION_UPGRADE, V.PAYLOAD_UPGRADE, a, 2, 0, address(0), DEADLINE), V.ENV_UPGRADE);
        assertEq(_envDigest(V.LABEL_ACTION_ACTIVATE, V.PAYLOAD_ACTIVATE, a, 3, 0, address(0), DEADLINE), V.ENV_ACTIVATE);
        assertEq(_envDigest(V.LABEL_ACTION_CANCEL, V.PAYLOAD_CANCEL, a, 4, 0, address(0), DEADLINE), V.ENV_CANCEL);
        assertEq(_envDigest(V.LABEL_ACTION_REPLACE, V.PAYLOAD_REPLACE, a, 5, 0, address(0), DEADLINE), V.ENV_REPLACE);
        assertEq(_envDigest(V.LABEL_ACTION_EXECUTE, V.PAYLOAD_EXECUTE, a, 0, 1, FEE_RECIPIENT, DEADLINE), V.ENV_FEE_NONZERO);
    }

    function testPendingEncodings() public pure {
        PQWallet.VerifierTuple memory a = activeTuple();
        PQWallet.VerifierTuple memory t = targetTuple();
        bytes memory head = abi.encode(
            V.DOMAIN_PENDING, uint8(1), V.PAYLOAD_UPGRADE, a.verifier, a.version, a.codehash
        );
        bytes memory tail = abi.encode(
            t.verifier, t.version, t.codehash, uint64(1800172800), uint64(1800777600), uint256(7)
        );
        bytes memory enc = bytes.concat(head, tail);
        assertEq(enc.length, 12 * 32);
        assertEq(keccak256(enc), V.PENDING_UPGRADE);
    }

    function testRotationPopMessageAndFactoryEncodings() public pure {
        bytes memory pop = abi.encode(
            V.DOMAIN_ROTATION_POP, CHAIN_ID, WALLET, V.LABEL_SCHEME, uint256(1),
            bytes32(uint256(0x01) * 0x0101010101010101010101010101010101010101010101010101010101010101),
            bytes32(uint256(0x02) * 0x0101010101010101010101010101010101010101010101010101010101010101),
            DEADLINE
        );
        assertEq(keccak256(pop), V.POP_DIGEST);
        bytes memory msgEnc = abi.encode(
            V.DOMAIN_MESSAGE, CHAIN_ID, WALLET, uint64(3), keccak256("NixWallet example message v1")
        );
        assertEq(keccak256(msgEnc), V.MESSAGE_DIGEST);
        bytes memory saltBytes = abi.encode(
            V.DOMAIN_FACTORY_SALT, V.LABEL_SCHEME,
            bytes32(uint256(0x01) * 0x0101010101010101010101010101010101010101010101010101010101010101),
            ACTIVE, V.LABEL_VERSION,
            bytes32(uint256(0xaa) * 0x0101010101010101010101010101010101010101010101010101010101010101)
        );
        assertEq(keccak256(saltBytes), V.FACTORY_SALT);
        bytes memory ctorArgs = abi.encode(
            V.LABEL_SCHEME,
            bytes32(uint256(0x01) * 0x0101010101010101010101010101010101010101010101010101010101010101),
            ACTIVE, V.LABEL_VERSION,
            bytes32(uint256(0xaa) * 0x0101010101010101010101010101010101010101010101010101010101010101)
        );
        assertEq(keccak256(ctorArgs), V.FACTORY_CTOR_ARGS_HASH);
    }

    function _recordBytes(
        bytes32 keySetId, uint256 releaseEpoch, uint256 releaseVersion,
        bytes32 previousRecordHash, uint256 releaseExpiry, V.Entry[] memory entries
    ) internal pure returns (bytes memory) {
        bytes memory head = abi.encode(
            V.DOMAIN_RELEASE_RECORD, uint256(1), keySetId, releaseEpoch, uint256(CHAIN_ID),
            releaseVersion, previousRecordHash, releaseExpiry
        );
        bytes memory tail = abi.encode(entries);
        bytes memory arrayData = new bytes(tail.length - 32);
        for (uint256 i = 32; i < tail.length; ++i) arrayData[i - 32] = tail[i];
        return bytes.concat(head, abi.encode(uint256(9 * 32)), arrayData);
    }

    function testReleaseRecordEncodings() public pure {
        V.Entry[] memory e1 = V.genesisEntries();
        bytes memory b1 = _recordBytes(
            V.RECORD_GENESIS_KEYSET_ID, V.RECORD_GENESIS_EPOCH, V.RECORD_GENESIS_VERSION,
            V.RECORD_GENESIS_PREVIOUS, V.RECORD_GENESIS_EXPIRY, e1
        );
        assertEq(b1.length, 9 * 32 + 32 + e1.length * 11 * 32);
        assertEq(keccak256(b1), V.RECORD_GENESIS_HASH);
        assertEq(keccak256(abi.encode(V.DOMAIN_RELEASE_SIGNING, keccak256(b1))), V.RECORD_GENESIS_DIGEST);

        V.Entry[] memory e2 = V.secondEntries();
        bytes memory b2 = _recordBytes(
            V.RECORD_SECOND_KEYSET_ID, V.RECORD_SECOND_EPOCH, V.RECORD_SECOND_VERSION,
            V.RECORD_SECOND_PREVIOUS, V.RECORD_SECOND_EXPIRY, e2
        );
        assertEq(keccak256(b2), V.RECORD_SECOND_HASH);

        V.Entry[] memory e3 = V.newSetEntries();
        bytes memory b3 = _recordBytes(
            V.RECORD_NEW_RESULTING_KEYSET_ID, V.RECORD_NEW_RESULTING_EPOCH, V.RECORD_NEW_RESULTING_VERSION,
            V.RECORD_NEW_RESULTING_PREVIOUS, V.RECORD_NEW_RESULTING_EXPIRY, e3
        );
        assertEq(keccak256(b3), V.RECORD_NEW_RESULTING_HASH);
    }

    function testKeysetHandoffAndContainerEncodings() public pure {
        bytes32[5] memory oldKs = V.oldKeySet();
        bytes32[5] memory newKs = V.newKeySet();
        assertEq(keccak256(abi.encode(oldKs)), V.KEYSET_OLD_ID);
        assertEq(keccak256(abi.encode(newKs)), V.KEYSET_NEW_ID);
        bytes memory hb = bytes.concat(
            abi.encode(
                V.HANDOFF_SCHEMA, V.HANDOFF_CHAIN, V.HANDOFF_OLD_KEYSET_ID, V.HANDOFF_NEW_KEYSET_ID,
                V.HANDOFF_OLD_EPOCH, V.HANDOFF_NEW_EPOCH
            ),
            abi.encode(newKs),
            abi.encode(
                V.HANDOFF_RELEASE_VERSION, V.HANDOFF_PREVIOUS_RECORD_HASH,
                V.HANDOFF_RESULTING_RECORD_HASH, V.HANDOFF_EXPIRY
            )
        );
        assertEq(hb.length, 15 * 32);
        assertEq(keccak256(hb), V.HANDOFF_HASH);
        assertEq(keccak256(abi.encode(V.DOMAIN_RELEASE_HANDOFF, keccak256(hb))), V.HANDOFF_DIGEST);

        (bytes32[3] memory ids, bytes[3] memory sigs) = V.synthSigs();
        ReleaseSig[] memory rs = new ReleaseSig[](3);
        for (uint256 i; i < 3; ++i) rs[i] = ReleaseSig(ids[i], sigs[i]);
        assertEq(keccak256(abi.encode(V.SYNTH_KEYSET_ID, rs)), V.SYNTH_CONTAINER_KECCAK);
    }

    struct ReleaseSig {
        bytes32 signerId;
        bytes signature;
    }

    function _node(bytes32 l, bytes32 r) internal pure returns (bytes32) {
        return keccak256(abi.encode(V.DOMAIN_LOG_NODE, l, r));
    }

    function testLogEncodings() public pure {
        bytes32 l0 = keccak256(abi.encode(V.DOMAIN_LOG_LEAF, V.LOG_ENTRY_0));
        bytes32 l1 = keccak256(abi.encode(V.DOMAIN_LOG_LEAF, V.LOG_ENTRY_1));
        bytes32 l2 = keccak256(abi.encode(V.DOMAIN_LOG_LEAF, V.LOG_ENTRY_2));
        bytes32 l3 = keccak256(abi.encode(V.DOMAIN_LOG_LEAF, V.LOG_ENTRY_3));
        assertEq(l0, V.LOG_LEAF_0);
        assertEq(l1, V.LOG_LEAF_1);
        assertEq(l2, V.LOG_LEAF_2);
        assertEq(l3, V.LOG_LEAF_3);
        bytes32 root2 = _node(l0, l1);
        assertEq(root2, V.LOG_ROOT_2);
        assertEq(_node(root2, _node(l2, l3)), V.LOG_ROOT_4);
    }
}
