// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {IMLDSAVerifier} from "../interfaces/IMLDSAVerifier.sol";

/**
 * @title ML-DSA Signature Verification Library
 * @dev Library for verifying ML-DSA-44 (FIPS 204) signatures with a verifier contract that follows
 * the interface of the ZKNOX verifier, see {IMLDSAVerifier}.
 * @custom:security-contact bounty@safe.global
 */
library MLDSA {
    /**
     * @notice The length in bytes of an ML-DSA-44 signature.
     */
    uint256 internal constant SIGNATURE_LENGTH = 2420;

    /**
     * @notice Verifies an ML-DSA-44 signature of a message, with the empty context.
     * @dev This never reverts for a misbehaving verifier or public key: a verifier that reverts
     * (as the ZKNOX verifier does on a public key contract that it cannot read), has no code, or
     * returns anything but an ABI-encoded `true` makes the signature invalid.
     * @param verifier The ML-DSA verifier contract to use.
     * @param publicKey The contract that holds the expanded public key.
     * @param message The signed message.
     * @param signature The ML-DSA signature bytes.
     * @return success Whether the signature is valid.
     */
    function verifySignature(IMLDSAVerifier verifier, address publicKey, bytes memory message, bytes calldata signature)
        internal
        view
        returns (bool success)
    {
        // The verifier reverts on any other length, after it has read the public key.
        if (signature.length != SIGNATURE_LENGTH) {
            return false;
        }

        bytes memory data = abi.encodeCall(IMLDSAVerifier.verify, (abi.encodePacked(publicKey), message, signature, ""));

        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            // staticcall to the verifier with the return size given as 32 bytes. Note that an
            // account without code returns no data, so the return data size must be checked: the
            // scratch space is otherwise left as it was. Yul evaluates the arguments of a call
            // right to left, hence the separate statements.
            if staticcall(gas(), verifier, add(data, 0x20), mload(data), 0, 32) {
                success := and(eq(returndatasize(), 32), eq(mload(0), 1))
            }
        }
    }
}
