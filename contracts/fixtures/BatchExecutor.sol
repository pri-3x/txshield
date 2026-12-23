// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.24;

/// Not deployed anywhere. TxShield simulates a wallet batch (EIP-5792
/// wallet_sendCalls) by giving the sender's address this code for the length
/// of one simulation, so every call comes from the sender, in order, and all
/// of them fail together. internal/simulator/batch.go holds its bytecode; an
/// integration test checks that the two match.
contract BatchExecutor {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    function executeBatch(Call[] calldata calls) external payable {
        require(msg.sender == address(this));
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok, bytes memory ret) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }
    }

    receive() external payable {}

    /// Accepts NFTs, and like a plain account ignores every other call.
    fallback() external payable {
        // onERC721Received, onERC1155Received, onERC1155BatchReceived
        if (msg.sig == 0x150b7a02 || msg.sig == 0xf23a6e61 || msg.sig == 0xbc197c81) {
            bytes32 answer = bytes32(msg.sig);
            assembly {
                mstore(0, answer)
                return(0, 32)
            }
        }
    }
}
