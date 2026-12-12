
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {EIP191Verifier} from "../src/EIP191Verifier.sol";

contract EIP191VerifierTest is Test {

    EIP191Verifier verifier;

    uint256 constant ALICE_PRIVATE_KEY = 0xA11CE;

    address alice;
    address bob;

    string constant ORIGINAL_MESSAGE =
        "I authorize 100 tokens to Bob";

    function setUp() public {
        alice = vm.addr(ALICE_PRIVATE_KEY);
        bob = makeAddr("Bob");

        verifier = new EIP191Verifier();
    }

    // Alice ki wallet signature simulate karo.
    function _signMessage(
        string memory message
    ) internal returns (
        uint8 v,
        bytes32 r,
        bytes32 s
    ) {
        bytes32 digest = verifier.getMessageHash(message);

        return vm.sign(ALICE_PRIVATE_KEY, digest);
    }

    // Test 1: Original message ki signature valid hai.
    function test_ValidSignature() public {
        (uint8 v, bytes32 r, bytes32 s) =
            _signMessage(ORIGINAL_MESSAGE);

        address recovered = verifier.recoverSigner(
            ORIGINAL_MESSAGE,
            v,
            r,
            s
        );

        assertEq(recovered, alice);

        assertTrue(
            verifier.verifyMessage(
                alice,
                ORIGINAL_MESSAGE,
                v,
                r,
                s
            )
        );
    }

    // Test 2: Ek word change karne par signature match nahi karegi.
    function test_ChangingOneWordInvalidatesSignature() public {
        (uint8 v, bytes32 r, bytes32 s) =
            _signMessage(ORIGINAL_MESSAGE);

        string memory changedMessage =
            "I authorize 200 tokens to Bob";

        bool result = verifier.verifyMessage(
            alice,
            changedMessage,
            v,
            r,
            s
        );

        assertFalse(result);

        address recovered = verifier.recoverSigner(
            changedMessage,
            v,
            r,
            s
        );

        assertTrue(recovered != alice);
    }

    // Test 3: Wrong expected signer reject hota hai.
    function test_WrongSignerRejected() public {
        (uint8 v, bytes32 r, bytes32 s) =
            _signMessage(ORIGINAL_MESSAGE);

        bool result = verifier.verifyMessage(
            bob,
            ORIGINAL_MESSAGE,
            v,
            r,
            s
        );

        assertFalse(result);
    }
}
