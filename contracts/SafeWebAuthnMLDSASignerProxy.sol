// SPDX-License-Identifier: LGPL-3.0-only
/* solhint-disable no-complex-fallback */
pragma solidity ^0.8.20;

import {IMLDSAVerifier} from "./interfaces/IMLDSAVerifier.sol";

/**
 * @title Safe WebAuthn ML-DSA Signer Proxy
 * @dev A specialized proxy to a {SafeWebAuthnMLDSASignerSingleton} signature validator
 * implementation for Safe accounts. Using a proxy pattern for the signature validator greatly
 * reduces deployment gas costs.
 * @custom:security-contact bounty@safe.global
 */
contract SafeWebAuthnMLDSASignerProxy {
    /**
     * @notice The {SafeWebAuthnMLDSASignerSingleton} implementation to proxy to.
     */
    address internal immutable _SINGLETON;

    /**
     * @notice The contract that holds the expanded ML-DSA public key of the WebAuthn credential.
     */
    address internal immutable _PUBLIC_KEY;

    /**
     * @notice The ML-DSA verifier used for signature verification.
     */
    IMLDSAVerifier internal immutable _VERIFIER;

    /**
     * @notice Creates a new WebAuthn ML-DSA Safe Signer Proxy.
     * @param singleton The {SafeWebAuthnMLDSASignerSingleton} implementation to proxy to.
     * @param publicKey The contract that holds the expanded ML-DSA public key of the WebAuthn credential.
     * @param verifier The ML-DSA verifier used for signature verification.
     */
    constructor(address singleton, address publicKey, IMLDSAVerifier verifier) {
        // The factory passes the singleton that it created. The checks are in the constructor only:
        // they add nothing to the code of a signer.
        require(singleton != address(0), "singleton is the zero address");
        require(publicKey != address(0), "public key is the zero address");
        _SINGLETON = singleton;
        _PUBLIC_KEY = publicKey;
        _VERIFIER = verifier;
    }

    /**
     * @dev Fallback function forwards all transactions and returns all received return data.
     */
    fallback() external payable {
        address singleton = _SINGLETON;
        address publicKey = _PUBLIC_KEY;
        IMLDSAVerifier verifier = _VERIFIER;

        // Note that we **intentionally** do not mark this assembly block as "memory-safe" even if it
        // is, as doing so causes the optimizer to behave sub-optimally. The proxy is compiled in
        // its own compilation unit anyway, so it does not affect optimizations to the rest of the
        // contracts (in particular, {SafeWebAuthnMLDSASignerFactory}).
        // solhint-disable-next-line no-inline-assembly
        assembly {
            // Forward the call to the singleton implementation. We append the configuration to the
            // calldata instead of having the singleton implementation read it from storage. This is
            // both more gas efficient and required for ERC-4337 compatibility. The two addresses
            // are packed, and each one is written at the start of a word, so writing them in order
            // makes the second overwrite only the padding of the first. This computes `data` to be
            // `abi.encodePacked(msg.data, publicKey, verifier)`.
            let ptr := mload(0x40)
            calldatacopy(ptr, 0x00, calldatasize())
            mstore(add(ptr, calldatasize()), shl(96, publicKey))
            mstore(add(ptr, add(calldatasize(), 0x14)), shl(96, verifier))

            let success := delegatecall(gas(), singleton, ptr, add(calldatasize(), 0x28), 0, 0)
            returndatacopy(ptr, 0x00, returndatasize())
            if success { return(ptr, returndatasize()) }
            revert(ptr, returndatasize())
        }
    }
}
