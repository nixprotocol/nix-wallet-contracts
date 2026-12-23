// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// Shared custom errors for the 128s wallet, factory, and verifier checks.

error InvalidSchemeVersion();
error InvalidPublicKey();
error InvalidVerifier();
error InvalidVerifierVersion();
error InvalidVerifierCodehash();
error InvalidTargetVersion();
error VerifierCallFailed();
error InvalidSignature();
error Expired();
error InvalidDeadline();
error Reentrancy();
error InvalidPayload();
error InvalidPendingHash();
error PendingSlotOccupied();
error NoPendingAction();
error PendingHashMismatch();
error TimelockNotElapsed();
error PendingExpired();
error InvalidPendingKind();
error StaleAuthorizer();
error CallFailed(uint256 index, bytes reason);
error TimestampOverflow();
error AuthEpochOverflow();
error WalletExists();
error AddressMismatch();
