// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISLHDSA128sVerifier} from "./interfaces/ISLHDSA128sVerifier.sol";
import {VerifierChecks} from "./libraries/VerifierChecks.sol";
import {
    InvalidSchemeVersion,
    InvalidPublicKey,
    InvalidTargetVersion,
    VerifierCallFailed,
    InvalidSignature,
    Expired,
    InvalidDeadline,
    Reentrancy,
    InvalidPayload,
    InvalidPendingHash,
    PendingSlotOccupied,
    NoPendingAction,
    PendingHashMismatch,
    TimelockNotElapsed,
    PendingExpired,
    InvalidPendingKind,
    StaleAuthorizer,
    CallFailed,
    TimestampOverflow,
    AuthEpochOverflow
} from "./Errors.sol";

/// @title PQWallet (SLH-DSA-SHA2-128s, forward-only verifier upgrades)
/// @notice Smart-contract wallet authenticated by final-FIPS-205 SLH-DSA-SHA2-128s.
///         No owner, no admin, no pause, no proxy/diamond/delegatecall/selfdestruct,
///         no on-chain manifest/registry. Verifier changes are forward-only,
///         timelocked, and expiring; there is no rollback, previous-verifier
///         fallback, or recovery-sweep path.
contract PQWallet {
    bytes32 public constant SCHEME_VERSION_ID = VerifierChecks.SCHEME_VERSION_ID;
    bytes32 public constant ACTION_DOMAIN = keccak256("PQWALLET-ACTION/v1");
    bytes32 public constant PENDING_DOMAIN = keccak256("PQWALLET-PENDING/v1");
    bytes32 public constant ROTATION_POP_DOMAIN = keccak256("PQWALLET-ROTATION-POP/v1");
    bytes32 public constant MESSAGE_DOMAIN = keccak256("PQWALLET-MESSAGE/v1");

    uint64 public constant VERIFIER_CHANGE_DELAY = 48 hours;
    uint64 public constant PENDING_ACTION_EXPIRY = 7 days;
    uint256 public constant SIGNATURE_LENGTH = 7856;
    bytes4 public constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 public constant ERC1271_FAILURE = 0xffffffff;

    uint8 public constant KIND_UPGRADE = 1;

    bytes32 private constant EXECUTE_TYPE = bytes32("execute");
    bytes32 private constant ROTATE_TYPE = bytes32("rotate");
    bytes32 private constant UPGRADE_TYPE = bytes32("upgrade");
    bytes32 private constant ACTIVATE_TYPE = bytes32("activate");
    bytes32 private constant CANCEL_TYPE = bytes32("cancel");
    bytes32 private constant REPLACE_TYPE = bytes32("replace");

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    struct VerifierTuple {
        address verifier;
        bytes32 version;
        bytes32 codehash;
    }

    struct PendingAction {
        uint8 kind;
        bytes32 payloadHash;
        VerifierTuple authorizer;
        VerifierTuple target;
        uint64 eta;
        uint64 expiry;
        uint256 schedulingNonce;
        bytes32 hash;
    }

    VerifierTuple private _active;

    bytes32 public publicKey;
    uint256 public nonce;
    uint64 public authEpoch;

    PendingAction private _pending;
    uint256 private _locked = 1;

    event WalletInitialized(
        bytes32 indexed schemeVersionId,
        bytes32 indexed publicKey,
        address indexed activeVerifier,
        bytes32 activeVersion,
        bytes32 activeCodehash
    );
    event Received(address indexed from, uint256 amount);
    event ActionExecuted(
        bytes32 indexed actionType, uint256 indexed actionNonce, address indexed authorizer, bytes32 payloadHash
    );
    event PendingScheduled(
        bytes32 indexed pendingHash,
        uint8 indexed kind,
        bytes32 payloadHash,
        address indexed authorizer,
        bytes32 authorizerVersion,
        bytes32 authorizerCodehash,
        address targetVerifier,
        bytes32 targetVersion,
        bytes32 targetCodehash,
        uint64 eta,
        uint64 expiry,
        uint256 schedulingNonce
    );
    event PendingReplaced(
        bytes32 indexed oldPendingHash,
        bytes32 indexed newPendingHash,
        uint8 indexed newKind,
        uint256 schedulingNonce
    );
    event PendingCancelled(bytes32 indexed pendingHash, address indexed cancelledBy);
    event PendingActivated(
        bytes32 indexed pendingHash,
        uint8 indexed kind,
        uint256 actionNonce,
        address authorizer,
        address newActiveVerifier,
        bytes32 newActiveVersion,
        bytes32 newActiveCodehash
    );
    event PublicKeyRotated(bytes32 oldPublicKey, bytes32 newPublicKey, uint64 newAuthEpoch);

    modifier nonReentrant() {
        if (_locked != 1) revert Reentrancy();
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor(
        bytes32 schemeVersionId_,
        bytes32 publicKey_,
        address activeVerifier_,
        bytes32 activeVersion_,
        bytes32 activeCodehash_
    ) {
        if (schemeVersionId_ != SCHEME_VERSION_ID) revert InvalidSchemeVersion();
        if (!VerifierChecks.isCanonicalPublicKey(publicKey_)) revert InvalidPublicKey();
        VerifierChecks.validateVerifier(activeVerifier_, activeVersion_, activeCodehash_);

        _active = VerifierTuple(activeVerifier_, activeVersion_, activeCodehash_);
        publicKey = publicKey_;
        // nonce, authEpoch, and the pending slot start at zero (empty).

        emit WalletInitialized(
            schemeVersionId_, publicKey_, activeVerifier_, activeVersion_, activeCodehash_
        );
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    // ─────────────────────────── views ───────────────────────────

    function activeVerifierTuple() external view returns (VerifierTuple memory) {
        return _active;
    }

    function activeVerifier() external view returns (address) {
        return _active.verifier;
    }

    function activeVersion() external view returns (bytes32) {
        return _active.version;
    }

    function activeCodehash() external view returns (bytes32) {
        return _active.codehash;
    }

    function pendingAction() external view returns (PendingAction memory) {
        return _pending;
    }

    function pendingHash() external view returns (bytes32) {
        return _pending.hash;
    }

    // ─────────────────────────── immediate actions ───────────────────────────

    function execute(Call[] calldata calls, uint64 deadline, bytes calldata signature) external nonReentrant {
        _checkDeadline(deadline);
        bytes32 payloadHash = keccak256(abi.encode(calls));
        VerifierTuple memory auth = _active;
        bytes32 digest = _actionDigest(EXECUTE_TYPE, payloadHash, auth, nonce, deadline);
        _requireVerified(auth, publicKey, digest, signature);

        uint256 usedNonce = nonce;
        nonce = usedNonce + 1;

        uint256 len = calls.length;
        for (uint256 i; i < len; ++i) {
            Call calldata c = calls[i];
            (bool ok, bytes memory ret) = c.target.call{value: c.value}(c.data);
            if (!ok) revert CallFailed(i, ret);
        }

        emit ActionExecuted(EXECUTE_TYPE, usedNonce, auth.verifier, payloadHash);
    }

    function rotate(bytes32 newPublicKey, bytes calldata popSignature, uint64 deadline, bytes calldata signature)
        external
        nonReentrant
    {
        _checkDeadline(deadline);
        if (!VerifierChecks.isCanonicalPublicKey(newPublicKey)) revert InvalidPublicKey();

        bytes32 payloadHash = keccak256(abi.encode(newPublicKey, popSignature));
        VerifierTuple memory auth = _active;
        uint256 currentNonce = nonce;
        bytes32 currentKey = publicKey;

        bytes32 digest = _actionDigest(ROTATE_TYPE, payloadHash, auth, currentNonce, deadline);
        _requireVerified(auth, currentKey, digest, signature);

        bytes32 popDigest = keccak256(
            abi.encode(
                ROTATION_POP_DOMAIN,
                block.chainid,
                address(this),
                SCHEME_VERSION_ID,
                currentNonce,
                currentKey,
                newPublicKey,
                deadline
            )
        );
        if (!_verifySig(auth, newPublicKey, popDigest, popSignature)) revert InvalidSignature();

        nonce = currentNonce + 1;
        publicKey = newPublicKey;
        uint64 newEpoch = _incAuthEpoch();

        bytes32 cancelled = _pending.hash;
        if (cancelled != bytes32(0)) {
            _clearPending();
            emit PendingCancelled(cancelled, msg.sender);
        }

        emit PublicKeyRotated(currentKey, newPublicKey, newEpoch);
        emit ActionExecuted(ROTATE_TYPE, currentNonce, auth.verifier, payloadHash);
    }

    function cancel(bytes32 pendingHash_, uint64 deadline, bytes calldata signature) external nonReentrant {
        _checkDeadline(deadline);
        if (pendingHash_ == bytes32(0) || _pending.hash != pendingHash_) revert PendingHashMismatch();

        bytes32 payloadHash = keccak256(abi.encode(pendingHash_));
        VerifierTuple memory auth = _active;
        uint256 usedNonce = nonce;
        bytes32 digest = _actionDigest(CANCEL_TYPE, payloadHash, auth, usedNonce, deadline);
        _requireVerified(auth, publicKey, digest, signature);

        _clearPending();
        nonce = usedNonce + 1;
        emit PendingCancelled(pendingHash_, msg.sender);
        emit ActionExecuted(CANCEL_TYPE, usedNonce, auth.verifier, payloadHash);
    }

    // ─────────────────────────── forward-only upgrade scheduling ───────────────────────────

    function upgrade(VerifierTuple calldata target, uint64 deadline, bytes calldata signature)
        external
        nonReentrant
        returns (bytes32 pendingHash_)
    {
        _checkDeadline(deadline);
        _requireSlotEmptyOrExpired();

        VerifierTuple memory auth = _active;
        bytes32 payloadHash = keccak256(abi.encode(target));
        bytes32 digest = _actionDigest(UPGRADE_TYPE, payloadHash, auth, nonce, deadline);
        _requireVerified(auth, publicKey, digest, signature);

        VerifierTuple memory targetM = target;
        _validateUpgradeScheduling(targetM);

        pendingHash_ = _writePending(KIND_UPGRADE, payloadHash, auth, targetM, nonce);
        nonce = nonce + 1;
    }

    // ─────────────────────────── replace (hash-bound, any slot state) ───────────────────────────

    function replaceUpgrade(bytes32 replacedPendingHash, VerifierTuple calldata target, uint64 deadline, bytes calldata signature)
        external
        nonReentrant
        returns (bytes32 newPendingHash)
    {
        _checkDeadline(deadline);
        if (replacedPendingHash != _pending.hash) revert PendingHashMismatch();

        VerifierTuple memory auth = _active;
        bytes memory newScheduledPayload = abi.encode(target);
        bytes32 newPayloadHash = keccak256(newScheduledPayload);
        bytes32 payloadHash = keccak256(abi.encode(replacedPendingHash, KIND_UPGRADE, newScheduledPayload));
        uint256 currentNonce = nonce;
        bytes32 digest = _actionDigest(REPLACE_TYPE, payloadHash, auth, currentNonce, deadline);
        _requireVerified(auth, publicKey, digest, signature);

        VerifierTuple memory targetM = target;
        _validateUpgradeScheduling(targetM);

        bytes32 oldHash = _pending.hash;
        newPendingHash = _writePending(KIND_UPGRADE, newPayloadHash, auth, targetM, currentNonce);
        nonce = currentNonce + 1;
        emit PendingReplaced(oldHash, newPendingHash, KIND_UPGRADE, currentNonce);
    }

    // ─────────────────────────── activation ───────────────────────────

    function activate(bytes calldata scheduledPayload, uint64 deadline, bytes calldata signature)
        external
        nonReentrant
    {
        _checkDeadline(deadline);
        PendingAction memory p = _pending;
        if (p.hash == bytes32(0)) revert NoPendingAction();
        if (block.timestamp < uint256(p.eta)) revert TimelockNotElapsed();
        if (block.timestamp > uint256(p.expiry)) revert PendingExpired();
        if (deadline < p.eta || deadline > p.expiry) revert InvalidDeadline();
        if (_pendingHashOf(p) != p.hash) revert InvalidPendingHash();

        if (!_tupleEquals(p.authorizer, _active)) revert StaleAuthorizer();

        uint256 usedNonce = nonce;
        bytes32 activatePayloadHash = keccak256(abi.encode(p.hash));
        bytes32 digest = _actionDigest(ACTIVATE_TYPE, activatePayloadHash, p.authorizer, usedNonce, deadline);
        _requireVerified(p.authorizer, publicKey, digest, signature);

        if (keccak256(scheduledPayload) != p.payloadHash) revert InvalidPayload();
        if (p.kind != KIND_UPGRADE) revert InvalidPendingKind();

        VerifierTuple memory target = abi.decode(scheduledPayload, (VerifierTuple));
        _validateUpgradeActivation(p, target);

        nonce = usedNonce + 1;
        _clearPending();
        _active = target;
        _incAuthEpoch();

        emit PendingActivated(
            p.hash,
            p.kind,
            usedNonce,
            p.authorizer.verifier,
            target.verifier,
            target.version,
            target.codehash
        );
    }

    // ─────────────────────────── ERC-1271 / messages ───────────────────────────

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (signature.length != SIGNATURE_LENGTH) return ERC1271_FAILURE;
        bytes32 digest = keccak256(abi.encode(MESSAGE_DOMAIN, block.chainid, address(this), authEpoch, hash));
        return _verifySig(_active, publicKey, digest, signature) ? ERC1271_MAGIC : ERC1271_FAILURE;
    }

    function verifyMessage(bytes32 message, bytes calldata signature) external view returns (bool) {
        if (signature.length != SIGNATURE_LENGTH) return false;
        bytes32 digest = keccak256(abi.encode(MESSAGE_DOMAIN, block.chainid, address(this), authEpoch, message));
        return _verifySig(_active, publicKey, digest, signature);
    }

    // ─────────────────────────── receiver hooks ───────────────────────────

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return 0x150b7a02;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return 0xf23a6e61;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return 0xbc197c81;
    }

    // ─────────────────────────── internal validation helpers ───────────────────────────

    function _checkDeadline(uint64 deadline) internal view {
        if (deadline == 0 || block.timestamp > uint256(deadline)) revert Expired();
    }

    function _requireSlotEmptyOrExpired() internal view {
        if (_pending.hash != bytes32(0) && block.timestamp <= uint256(_pending.expiry)) {
            revert PendingSlotOccupied();
        }
    }

    function _actionDigest(
        bytes32 actionType,
        bytes32 payloadHash,
        VerifierTuple memory auth,
        uint256 actionNonce,
        uint64 deadline
    ) internal view returns (bytes32) {
        // All components are static, so concatenating two abi.encode chunks is
        // byte-identical to a single abi.encode of all 13 fields (and avoids a
        // via-ir stack-too-deep in the ABI encoder).
        bytes memory head = abi.encode(
            ACTION_DOMAIN, block.chainid, address(this), SCHEME_VERSION_ID, actionNonce, actionType, payloadHash
        );
        bytes memory tail = abi.encode(
            auth.verifier, auth.version, auth.codehash, uint256(0), address(0), deadline
        );
        return keccak256(bytes.concat(head, tail));
    }

    function _pendingHashOf(PendingAction memory p) internal pure returns (bytes32) {
        bytes memory head = abi.encode(
            PENDING_DOMAIN, p.kind, p.payloadHash, p.authorizer.verifier, p.authorizer.version, p.authorizer.codehash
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

    function _scheduleWindow() internal view returns (uint64 eta, uint64 expiry) {
        uint256 eta256 = block.timestamp + uint256(VERIFIER_CHANGE_DELAY);
        uint256 expiry256 = eta256 + uint256(PENDING_ACTION_EXPIRY);
        if (expiry256 > type(uint64).max) revert TimestampOverflow();
        eta = uint64(eta256);
        expiry = uint64(expiry256);
    }

    function _writePending(
        uint8 kind,
        bytes32 payloadHash,
        VerifierTuple memory authorizer,
        VerifierTuple memory target,
        uint256 schedulingNonce
    ) internal returns (bytes32 hash_) {
        (uint64 eta, uint64 expiry) = _scheduleWindow();
        PendingAction memory p = PendingAction({
            kind: kind,
            payloadHash: payloadHash,
            authorizer: authorizer,
            target: target,
            eta: eta,
            expiry: expiry,
            schedulingNonce: schedulingNonce,
            hash: bytes32(0)
        });
        hash_ = _pendingHashOf(p);
        if (hash_ == bytes32(0)) revert InvalidPendingHash();
        p.hash = hash_;

        _pending.kind = p.kind;
        _pending.payloadHash = p.payloadHash;
        _pending.authorizer = p.authorizer;
        _pending.target = p.target;
        _pending.eta = p.eta;
        _pending.expiry = p.expiry;
        _pending.schedulingNonce = p.schedulingNonce;
        _pending.hash = p.hash;

        emit PendingScheduled(
            hash_,
            kind,
            payloadHash,
            authorizer.verifier,
            authorizer.version,
            authorizer.codehash,
            target.verifier,
            target.version,
            target.codehash,
            eta,
            expiry,
            schedulingNonce
        );
    }

    function _clearPending() internal {
        delete _pending;
    }

    function _incAuthEpoch() internal returns (uint64) {
        if (authEpoch == type(uint64).max) revert AuthEpochOverflow();
        authEpoch += 1;
        return authEpoch;
    }

    function _verifySig(VerifierTuple memory auth, bytes32 pk, bytes32 digest, bytes calldata sig)
        internal
        view
        returns (bool)
    {
        if (sig.length != SIGNATURE_LENGTH) return false;
        address verifier_ = auth.verifier;
        if (verifier_ == address(0) || verifier_.code.length == 0) revert VerifierCallFailed();
        if (verifier_.codehash != auth.codehash) revert VerifierCallFailed();

        (bool ok, bytes memory ret) =
            verifier_.staticcall(abi.encodeCall(ISLHDSA128sVerifier.verify, (pk, digest, sig)));
        if (!ok) revert VerifierCallFailed();
        if (ret.length != 32) revert VerifierCallFailed();
        uint256 value = abi.decode(ret, (uint256));
        if (value > 1) revert VerifierCallFailed();
        return value == 1;
    }

    function _requireVerified(
        VerifierTuple memory auth,
        bytes32 pk,
        bytes32 digest,
        bytes calldata sig
    ) internal view {
        if (!_verifySig(auth, pk, digest, sig)) revert InvalidSignature();
    }

    function _tupleEquals(VerifierTuple memory a, VerifierTuple memory b) internal pure returns (bool) {
        return a.verifier == b.verifier && a.version == b.version && a.codehash == b.codehash;
    }

    function _validateUpgradeScheduling(VerifierTuple memory target) internal view {
        VerifierChecks.validateVerifier(target.verifier, target.version, target.codehash);
        // Forward-only: target must be a different verifier version. Distinct verifier
        // deployments never share a version label.
        if (target.version == _active.version) revert InvalidTargetVersion();
    }

    function _validateUpgradeActivation(PendingAction memory p, VerifierTuple memory target) internal view {
        if (!_tupleEquals(target, p.target)) revert InvalidPayload();
        VerifierChecks.validateVerifier(target.verifier, target.version, target.codehash);
        if (target.version == _active.version) revert InvalidTargetVersion();
    }
}
