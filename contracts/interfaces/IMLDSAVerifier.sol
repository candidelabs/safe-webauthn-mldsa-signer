// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

/**
 * @title ML-DSA Verifier Interface
 * @dev Interface of the ML-DSA-44 (FIPS 204, formerly Dilithium2) signature verifier of
 * https://github.com/ZKNoxHQ/ETHDILITHIUM (`ZKNOX_dilithium`). The verifier does not take the
 * 1312-byte public key of the standard, but the address of a contract whose code holds the key
 * *expanded*: the matrix that the standard derives from the key at every verification, computed
 * once. See {PublicKeyStorage}.
 * @custom:security-contact bounty@safe.global
 */
interface IMLDSAVerifier {
    /**
     * @notice Verifies an ML-DSA-44 signature of a message, with a context ("pure" ML-DSA).
     * @dev The verifier reverts on a signature of another length than 2420 bytes, and on a public
     * key contract that it cannot read.
     * @param pk The address of the contract that holds the expanded public key, as 20 bytes.
     * @param m The signed message.
     * @param signature The 2420-byte signature.
     * @param ctx The context of the signature, at most 255 bytes.
     * @return success Whether the signature is valid.
     */
    function verify(bytes memory pk, bytes memory m, bytes memory signature, bytes memory ctx) external view returns (bool success);
}
