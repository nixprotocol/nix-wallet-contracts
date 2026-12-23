// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Minimal ERC-20 test double with configurable return behaviour.
contract MockERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint8 public returnMode; // 0 true, 1 false, 2 empty, 3 revert, 4 malformed (16 bytes)

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function setReturnMode(uint8 mode) external {
        returnMode = mode;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        if (returnMode == 3) revert("token revert");
        if (returnMode == 4) {
            assembly {
                mstore(0, 1)
                return(0, 16)
            }
        }
        if (returnMode == 2) {
            balanceOf[msg.sender] -= amount;
            balanceOf[to] += amount;
            emit Transfer(msg.sender, to, amount);
            assembly {
                return(0, 0)
            }
        }
        if (returnMode == 1) return false;
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        if (returnMode == 3) revert("token revert");
        if (returnMode == 4) {
            assembly {
                mstore(0, 1)
                return(0, 16)
            }
        }
        if (returnMode == 2) {
            allowance[msg.sender][spender] = amount;
            emit Approval(msg.sender, spender, amount);
            assembly {
                return(0, 0)
            }
        }
        if (returnMode == 1) return false;
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }
}
