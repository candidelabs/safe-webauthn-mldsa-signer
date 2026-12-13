// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.30;

import {IMLDSAVerifier} from "./interfaces/IMLDSAVerifier.sol";
import {ISafeSignerFactory} from "./interfaces/ISafeSignerFactory.sol";
import {PublicKeyStorage} from "./libraries/PublicKeyStorage.sol";
import {SafeWebAuthnMLDSASignerProxy} from "./SafeWebAuthnMLDSASignerProxy.sol";
import {SafeWebAuthnMLDSASignerSingleton} from "./SafeWebAuthnMLDSASignerSingleton.sol";

/**
 * @title Safe WebAuthn ML-DSA Signer Factory
 * @dev A factory contract for creating WebAuthn ML-DSA signers, and the contracts that hold their
 * public keys. Additionally, the factory supports signature verification without deploying a
 * signer proxies.
 * @custom:security-contact bounty@safe.global
 */
contract SafeWebAuthnMLDSASignerFactory is ISafeSignerFactory {
    /**
     * @notice The {SafeWebAuthnMLDSASignerSingleton} implementation to that is used for signature
     * verification by this contract and any proxies it deploys.
     */
    SafeWebAuthnMLDSASignerSingleton public immutable SINGLETON;

    /**
     * @notice Creates a new WebAuthn ML-DSA Safe signer factory contract.
     * @dev The {SafeWebAuthnMLDSASignerSingleton} singleton implementation is created with as part
     * of this constructor. This ensures that the singleton contract is known, and lets us make
     * certain assumptions about how it works.
     */
    constructor() {
        SINGLETON = new SafeWebAuthnMLDSASignerSingleton();
    }

    /**
     * @inheritdoc ISafeSignerFactory
     */
    function getPublicKey(bytes calldata expandedPublicKey) public view override returns (address publicKey) {
        publicKey = PublicKeyStorage.predict(expandedPublicKey, address(this));
    }

    /**
     * @inheritdoc ISafeSignerFactory
     */
    function createPublicKey(bytes calldata expandedPublicKey) external override returns (address publicKey) {
        publicKey = getPublicKey(expandedPublicKey);

        if (_hasNoCode(publicKey)) {
            // The event comes before the creation, and not after an external call: if the creation
            // fails, the transaction reverts, and the event with it.
            emit PublicKeyCreated(publicKey, keccak256(expandedPublicKey));
            address created = PublicKeyStorage.write(expandedPublicKey);
            assert(created == publicKey);
        }
    }

    /**
     * @inheritdoc ISafeSignerFactory
     */
    function getSigner(address publicKey, IMLDSAVerifier verifier) public view override returns (address signer) {
        // the creation code of a proxy followed by its constructor arguments, as CREATE2 hashes it
        bytes32 codeHash =
            keccak256(bytes.concat(type(SafeWebAuthnMLDSASignerProxy).creationCode, abi.encode(address(SINGLETON), publicKey, verifier)));
        signer = address(uint160(uint256(keccak256(abi.encodePacked(hex"ff", address(this), bytes32(0), codeHash)))));
    }

    /**
     * @inheritdoc ISafeSignerFactory
     */
    function createSigner(address publicKey, IMLDSAVerifier verifier) external override returns (address signer) {
        signer = getSigner(publicKey, verifier);

        if (_hasNoCode(signer)) {
            // The event comes before the creation, and not after an external call: if the creation
            // fails, the transaction reverts, and the event with it.
            emit Created(signer, publicKey, verifier);
            SafeWebAuthnMLDSASignerProxy created =
                new SafeWebAuthnMLDSASignerProxy{salt: bytes32(0)}(address(SINGLETON), publicKey, verifier);
            assert(address(created) == signer);
        }
    }

    /**
     * @inheritdoc ISafeSignerFactory
     */
    function isValidSignatureForSigner(bytes32 message, bytes calldata signature, address publicKey, IMLDSAVerifier verifier)
        external
        view
        override
        returns (bytes4 magicValue)
    {
        address singleton = address(SINGLETON);
        bytes memory data =
            abi.encodePacked(abi.encodeWithSignature("isValidSignature(bytes32,bytes)", message, signature), publicKey, verifier);

        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            // staticcall to the singleton contract with return size given as 32 bytes. The
            // singleton contract is known and immutable so it is safe to specify return size.
            if staticcall(gas(), singleton, add(data, 0x20), mload(data), 0, 32) { magicValue := mload(0) }
        }
    }

    /**
     * @dev Checks if the provided account has no code.
     * @param account The address of the account to check.
     * @return result True if the account has no code, false otherwise.
     */
    function _hasNoCode(address account) internal view returns (bool result) {
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            result := iszero(extcodesize(account))
        }
    }
}
