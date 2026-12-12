
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {
    ECDSA
} from "../lib/openzeppelin-contracts/contracts/utils/cryptography/ECDSA.sol";

import {
    MessageHashUtils
} from "../lib/openzeppelin-contracts/contracts/utils/cryptography/MessageHashUtils.sol";

contract EIP191Verifier {

    // Plain-text message ka EIP-191 hash.
    function getMessageHash(
        string memory message
    ) public pure returns (bytes32) {

        return MessageHashUtils.toEthSignedMessageHash(
            bytes(message)
        );
    }

    // Signature se original signer recover karo.
    function recoverSigner(
        string memory message,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) public pure returns (address) {

        bytes32 digest = getMessageHash(message);

        return ECDSA.recover(digest, v, r, s);
    }

    // Expected signer ke saath recovered address compare karo.
    function verifyMessage(
        address expectedSigner,
        string memory message,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external pure returns (bool) {

        require(
            expectedSigner != address(0),
            "Invalid expected signer"
        );

        address recovered = recoverSigner(
            message,
            v,
            r,
            s
        );

        return recovered == expectedSigner;
    }
}
