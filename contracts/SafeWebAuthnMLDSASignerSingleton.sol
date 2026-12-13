// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {SignatureValidator} from "./base/SignatureValidator.sol";
import {IMLDSAVerifier} from "./interfaces/IMLDSAVerifier.sol";
import {WebAuthn} from "./libraries/WebAuthn.sol";

/**
 * @title Safe WebAuthn ML-DSA Signer Singleton
 * @dev A singleton contract that implements WebAuthn signature verification for credentials of the
 * ML-DSA-44 algorithm (FIPS 204), a post-quantum signature scheme. This singleton contract must be
 * used with the specialized proxy {SafeWebAuthnMLDSASignerProxy}, as it encodes the credential
 * configuration (the contract that holds the public key, and the ML-DSA verifier to use) in
 * calldata, which is required by this implementation.
 * @custom:security-contact bounty@safe.global
 */
contract SafeWebAuthnMLDSASignerSingleton is SignatureValidator {
    /**
     * @inheritdoc SignatureValidator
     */
    function _verifySignature(bytes32 message, bytes calldata signature) internal view virtual override returns (bool success) {
        (address publicKey, IMLDSAVerifier verifier) = getConfiguration();
        success = WebAuthn.verifySignature(message, signature, WebAuthn.USER_VERIFICATION, publicKey, verifier);
    }

    /**
     * @notice Returns the public key contract and the ML-DSA verifier used for signature
     * validation. The values are expected to appended to calldata by the caller. See the
     * {SafeWebAuthnMLDSASignerProxy} contract implementation.
     * @return publicKey The contract that holds the expanded ML-DSA public key.
     * @return verifier The ML-DSA verifier.
     */
    function getConfiguration() public pure returns (address publicKey, IMLDSAVerifier verifier) {
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            publicKey := shr(96, calldataload(sub(calldatasize(), 40)))
            verifier := shr(96, calldataload(sub(calldatasize(), 20)))
        }
    }
}
