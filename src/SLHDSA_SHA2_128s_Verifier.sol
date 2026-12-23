// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title SLHDSA_SHA2_128s_Verifier
/// @notice In-house final FIPS 205 SLH-DSA-SHA2-128s verifier, pure mode with
///         empty context. Parameters: n=16, h=63, d=7, h'=9, a=12, k=14,
///         w=16, m=30. Public key: 32 bytes (PK.seed || PK.root). Signature:
///         exactly 7,856 bytes. The 32-byte `digest` is FIPS 205 message M;
///         pure/empty-context wraps it as M' = 0x00 || 0x00 || M.
/// @dev    Uses the SHA-256 precompile at address 0x02. Returns false for a
///         wrong-length signature; reverts only on an EVM/precompile failure
///         (missing precompile, failed staticcall, or non-32-byte return).
///         Values are immutable (constants); there is no storage, owner, proxy,
///         delegatecall, or selfdestruct.
contract SLHDSA_SHA2_128s_Verifier {
    bytes32 public constant SCHEME_VERSION_ID =
        0x736c682d6473612d736861322d31323873000000000000000000000000000000; // "slh-dsa-sha2-128s"
    bytes32 public constant VERIFIER_VERSION =
        0x76312e302e300000000000000000000000000000000000000000000000000000; // "v1.0.0"

    uint256 public constant SIGNATURE_LENGTH = 7856;

    function schemeVersionId() external pure returns (bytes32) {
        return SCHEME_VERSION_ID;
    }

    function version() external pure returns (bytes32) {
        return VERIFIER_VERSION;
    }

    /// @notice Verify a SLH-DSA-SHA2-128s signature over a 32-byte digest.
    /// @dev NOT memory-safe: the assembly uses scratch memory and returns or
    ///      reverts inside the assembly block.
    function verify(bytes32 publicKey, bytes32 digest, bytes calldata signature)
        external
        view
        returns (bool)
    {
        assembly {
            function shacall(len) -> out {
                if iszero(staticcall(gas(), 0x02, 0x00, len, 0x300, 0x20)) { revert(0, 0) }
                if iszero(eq(returndatasize(), 0x20)) { revert(0, 0) }
                out := mload(0x300)
            }

            // F: T_1 with payload of 16 bytes: prefix (64) + ADRSc (22) + 16 = 102 = 0x66
            function h1(adr, x) -> out {
                mstore(0x40, adr)
                mstore(0x56, x)
                out := shacall(0x66)
            }

            // H: T_2 with payload of 32 bytes: 64 + 22 + 32 = 118 = 0x76
            function h2(adr, x, y) -> out {
                mstore(0x40, adr)
                mstore(0x56, x)
                mstore(0x66, y)
                out := shacall(0x76)
            }

            if iszero(eq(signature.length, 7856)) {
                mstore(0x00, 0)
                return(0x00, 0x20)
            }

            // Memory map:
            //   0x000..0x286  hash input (prefix 0x00..0x40, ADRSc 0x40..0x56, payload 0x56..)
            //   0x300..0x320  SHA-256 output scratch
            //   0x340         pubRoot (top 16 bytes of word)
            //   0x360         seed (top 16 bytes of word)
            //   0x380         signature calldata offset
            //   0x3A0         idxTree (54 bits)
            //   0x3C0         idxLeaf (9 bits)
            //   0x3E0         stable copy of the 32-byte H_msg MGF1 block
            //   0x400         current hypertree tree index
            //   0x420         current hypertree leaf index
            //   0x440         current node (top 16 bytes of word)
            //   0x500..0x960  temp values (35 x 32-byte slots; FORS uses 14)

            let N_MASK := 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000000000000000000000000000
            let seed := and(publicKey, N_MASK)
            let pubRoot := shl(128, publicKey)
            let sigBase := signature.offset
            mstore(0x360, seed)
            mstore(0x340, pubRoot)
            mstore(0x380, sigBase)

            // ── H_msg: SHA-256(R || PK.seed || PK.root || 0x00 0x00 || M) ──
            mstore(0x00, calldataload(sigBase)) // R in top 16 bytes
            mstore(0x10, seed)
            mstore(0x20, pubRoot)
            mstore(0x30, 0)
            mstore(0x32, digest)
            if iszero(staticcall(gas(), 0x02, 0x00, 0x52, 0x300, 0x20)) { revert(0, 0) }
            if iszero(eq(returndatasize(), 0x20)) { revert(0, 0) }

            // MGF1-SHA-256(R || PK.seed || inner || I2OSP(0,4))[0..30]
            mstore(0x00, calldataload(sigBase))
            mstore(0x10, seed)
            mstore(0x20, mload(0x300))
            mstore(0x40, 0)
            if iszero(staticcall(gas(), 0x02, 0x00, 0x44, 0x300, 0x20)) { revert(0, 0) }
            if iszero(eq(returndatasize(), 0x20)) { revert(0, 0) }

            let dWord := mload(0x300)
            // Keep a stable copy of the 32-byte MGF1 block: 0x300 is reused as the
            // SHA-256 output scratch by every F/H/T call.
            mstore(0x3E0, dWord)
            // md[21..28] big-endian low 54 bits; md[28..30] big-endian low 9 bits
            mstore(0x3A0, and(shr(32, dWord), 0x3FFFFFFFFFFFFF))
            mstore(0x3C0, and(shr(16, dWord), 0x1FF))

            // Restore PK.seed || zeros(48) prefix for F/H/T.
            mstore(0x00, seed)
            mstore(0x20, 0)

            // ── FORS verify (k=14, a=12) ──
            let forsBase := or(
                or(shl(184, mload(0x3A0)), shl(176, 3)),
                shl(144, mload(0x3C0))
            )
            for { let t := 0 } lt(t, 14) { t := add(t, 1) } {
                let bitPos := mul(t, 12)
                let chunk := shr(232, mload(add(0x3E0, shr(3, bitPos))))
                let idx := and(shr(sub(12, and(bitPos, 7)), chunk), 0xFFF)
                let treeOff := add(sigBase, add(16, mul(t, 208)))
                let sk := and(calldataload(treeOff), N_MASK)
                // Leaf: FORS_TREE height 0, index (t << 12) | idx
                let node := and(
                    h1(or(forsBase, shl(80, or(shl(12, t), idx))), sk),
                    N_MASK
                )
                let authPtr := add(treeOff, 16)
                let pathIdx := idx
                for { let j := 0 } lt(j, 12) { j := add(j, 1) } {
                    let sibling := and(calldataload(add(authPtr, shl(4, j))), N_MASK)
                    let parentIdx := shr(1, pathIdx)
                    let adr2 := or(
                        or(forsBase, shl(112, add(j, 1))),
                        shl(80, or(shl(sub(11, j), t), parentIdx))
                    )
                    let out
                    switch and(pathIdx, 1)
                    case 0 { out := h2(adr2, node, sibling) }
                    default { out := h2(adr2, sibling, node) }
                    node := and(out, N_MASK)
                    pathIdx := parentIdx
                }
                mstore(add(0x500, shl(5, t)), node)
            }

            // T_14: FORS_ROOTS (type 4), kp = idxLeaf, tree = idxTree
            mstore(
                0x40,
                or(or(shl(184, mload(0x3A0)), shl(176, 4)), shl(144, mload(0x3C0)))
            )
            for { let t := 0 } lt(t, 14) { t := add(t, 1) } {
                mstore(add(0x56, shl(4, t)), mload(add(0x500, shl(5, t))))
            }
            mstore(0x440, and(shacall(0x136), N_MASK))
            mstore(0x400, mload(0x3A0))
            mstore(0x420, mload(0x3C0))

            // ── Hypertree WOTS+ / XMSS (d=7, h'=9, w=16, len=35) ──
            for { let layer := 0 } lt(layer, 7) { layer := add(layer, 1) } {
                let cur := mload(0x440)
                let tree := mload(0x400)
                let leaf := mload(0x420)

                let csum := 0
                for { let i := 0 } lt(i, 32) { i := add(i, 1) } {
                    let d := and(shr(sub(252, shl(2, i)), cur), 0xF)
                    csum := add(csum, sub(15, d))
                }

                let wotsBase := or(or(shl(248, layer), shl(184, tree)), shl(144, leaf))
                let wotsPtr := add(sigBase, add(2928, mul(layer, 704)))
                for { let i := 0 } lt(i, 35) { i := add(i, 1) } {
                    let d := 0
                    switch lt(i, 32)
                    case 1 { d := and(shr(sub(252, shl(2, i)), cur), 0xF) }
                    default {
                        switch sub(i, 32)
                        case 0 { d := and(shr(8, csum), 0xF) }
                        case 1 { d := and(shr(4, csum), 0xF) }
                        default { d := and(csum, 0xF) }
                    }
                    let val := and(calldataload(add(wotsPtr, shl(4, i))), N_MASK)
                    for { let s := 0 } lt(s, sub(15, d)) { s := add(s, 1) } {
                        val := and(
                            h1(or(wotsBase, or(shl(112, i), shl(80, add(d, s)))), val),
                            N_MASK
                        )
                    }
                    mstore(add(0x500, shl(5, i)), val)
                }

                // T_35: WOTS_PK (type 1), kp = leaf, tree, layer
                mstore(
                    0x40,
                    or(
                        or(shl(248, layer), shl(184, tree)),
                        or(shl(176, 1), shl(144, leaf))
                    )
                )
                for { let i := 0 } lt(i, 35) { i := add(i, 1) } {
                    mstore(add(0x56, shl(4, i)), mload(add(0x500, shl(5, i))))
                }
                let node := and(shacall(0x286), N_MASK)
                let authPtr := add(wotsPtr, 560)
                let mIdx := leaf
                for { let hh := 0 } lt(hh, 9) { hh := add(hh, 1) } {
                    let sibling := and(calldataload(add(authPtr, shl(4, hh))), N_MASK)
                    let parentIdx := shr(1, mIdx)
                    let treeAdr := or(
                        or(shl(248, layer), shl(184, tree)),
                        or(
                            shl(176, 2),
                            or(shl(112, add(hh, 1)), shl(80, parentIdx))
                        )
                    )
                    let out
                    switch and(mIdx, 1)
                    case 0 { out := h2(treeAdr, node, sibling) }
                    default { out := h2(treeAdr, sibling, node) }
                    node := and(out, N_MASK)
                    mIdx := parentIdx
                }

                mstore(0x440, node)
                mstore(0x400, shr(9, tree))
                mstore(0x420, and(tree, 0x1FF))
            }

            let ok := eq(mload(0x440), mload(0x340))
            mstore(0x00, ok)
            return(0x00, 0x20)
        }
    }
}
