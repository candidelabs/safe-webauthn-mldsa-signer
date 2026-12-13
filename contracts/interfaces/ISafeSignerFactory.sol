// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {IMLDSAVerifier} from "./IMLDSAVerifier.sol";

/**
 * @title Signer Factory for ML-DSA Signing Schemes
 * @dev Interface for a factory contract that can create ERC-1271 compatible signers, and verify
 * signatures for ML-DSA signing schemes.
 *
 * An ML-DSA public key is too large for the code of a signer: a signer is created for the address
 * of a contract that holds the key, expanded as the verifier takes it, which the factory creates
 * too, at an address that follows from the key.
 * @custom:security-contact bounty@safe.global
 */
interface ISafeSignerFactory {
    /**
     * @notice Emitted when a new signer is created.
     * @param signer The signer address.
     * @param publicKey The contract that holds the expanded public key.
     * @param verifier The ML-DSA verifier to use.
     */
    event Created(address indexed signer, address publicKey, IMLDSAVerifier verifier);

    /**
     * @notice Emitted when the contract that holds a public key is created.
     * @param publicKey The contract that holds the expanded public key.
     * @param publicKeyHash The Keccak-256 hash of the expanded public key.
     */
    event PublicKeyCreated(address indexed publicKey, bytes32 indexed publicKeyHash);

    /**
     * @notice Gets the address of the contract that holds the specified public key.
     * @dev The address is unique for the expanded public key. The contract is not guaranteed to
     * be created yet.
     * @param expandedPublicKey The expanded public key, as the ML-DSA verifier reads it.
     * @return publicKey The address of the contract that holds it.
     */
    function getPublicKey(bytes calldata expandedPublicKey) external view returns (address publicKey);

    /**
     * @notice Creates the contract that holds the specified public key.
     * @dev This must not revert if the contract already exists.
     * @param expandedPublicKey The expanded public key, as the ML-DSA verifier reads it.
     * @return publicKey The address of the contract that holds it.
     */
    function createPublicKey(bytes calldata expandedPublicKey) external returns (address publicKey);

    /**
     * @notice Gets the unique signer address for the specified data.
     * @dev The unique signer address must be unique for some given data. The signer is not
     * guaranteed to be created yet.
     * @param publicKey The contract that holds the expanded public key.
     * @param verifier The ML-DSA verifier to use.
     * @return signer The signer address.
     */
    function getSigner(address publicKey, IMLDSAVerifier verifier) external view returns (address signer);

    /**
     * @notice Create a new unique signer for the specified data.
     * @dev The unique signer address must be unique for some given data. This must not revert if
     * the unique owner already exists.
     * @param publicKey The contract that holds the expanded public key.
     * @param verifier The ML-DSA verifier to use.
     * @return signer The signer address.
     */
    function createSigner(address publicKey, IMLDSAVerifier verifier) external returns (address signer);

    /**
     * @notice Verifies a signature for the specified address without deploying it.
     * @dev This must be equivalent to first deploying the signer with the factory, and then
     * verifying the signature with it directly:
     * `factory.createSigner(signerData).isValidSignature(message, signature)`
     * @param message The signed message.
     * @param signature The signature bytes.
     * @param publicKey The contract that holds the expanded public key.
     * @param verifier The ML-DSA verifier to use.
     * @return magicValue Returns the ERC-1271 magic value when the signature is valid. Reverting or
     * returning any other value implies an invalid signature.
     */
    function isValidSignatureForSigner(bytes32 message, bytes calldata signature, address publicKey, IMLDSAVerifier verifier)
        external
        view
        returns (bytes4 magicValue);
}
