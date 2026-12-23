// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PQWallet} from "../../src/PQWallet.sol";

/// @notice Attempts a state-changing wallet re-entry during an execute call.
contract ReenterTarget {
    address public wallet;
    bool public tried;
    bool public reverted;
    uint256 public observedNonce;

    function setWallet(address wallet_) external {
        wallet = wallet_;
    }

    function poke() external {
        _attempt();
    }

    function observe(address wallet_) external {
        observedNonce = PQWallet(payable(wallet_)).nonce();
    }

    receive() external payable {
        _attempt();
    }

    function _attempt() internal {
        tried = true;
        (bool ok,) =
            wallet.call(abi.encodeWithSelector(PQWallet.cancel.selector, bytes32(0), uint64(0), ""));
        reverted = !ok;
    }
}
