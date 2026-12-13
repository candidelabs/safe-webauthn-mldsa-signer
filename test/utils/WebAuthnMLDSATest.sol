// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.30;

import {ZKNOX_dilithium} from "ETHDILITHIUM/ZKNOX_dilithium.sol";
import {Test} from "forge-std/Test.sol";

import {IMLDSAVerifier} from "../../contracts/interfaces/IMLDSAVerifier.sol";
import {SafeWebAuthnMLDSASignerFactory} from "../../contracts/SafeWebAuthnMLDSASignerFactory.sol";

/**
 * @dev What the tests share: the ML-DSA verifier (ZKNoxHQ/ETHDILITHIUM, built from lib/ETHDILITHIUM), the factory,
 * the official build of the Safe 1.5.0 contracts, and a WebAuthn authenticator whose credentials are ML-DSA-44 keys.
 *
 * The authenticator is `script/webauthn_mldsa.py`, which the tests run (FFI): it signs with the Python reference
 * signer of the verifier, that `make install-signer` installs. Another Python can be given in MLDSA_PYTHON.
 */
abstract contract WebAuthnMLDSATest is Test {
    /// The authenticator flags of an assertion: the user is present, and verified.
    uint8 internal constant USER_PRESENT = 0x01;
    uint8 internal constant USER_VERIFIED = 0x04;

    ZKNOX_dilithium internal mldsa;
    SafeWebAuthnMLDSASignerFactory internal factory;

    function setUp() public virtual {
        mldsa = new ZKNOX_dilithium();
        factory = new SafeWebAuthnMLDSASignerFactory();
    }

    function _verifier() internal view returns (IMLDSAVerifier) {
        return IMLDSAVerifier(address(mldsa));
    }

    // ---------------------------------------------------------------- the authenticator

    function _authenticator(string memory command, string memory seed, string memory challenge, string memory flags)
        private
        returns (bytes memory)
    {
        string memory python = vm.envOr("MLDSA_PYTHON", string("lib/ETHDILITHIUM/pythonref/myenv/bin/python"));
        bool isKey = bytes(challenge).length == 0;
        string[] memory arguments = new string[](isKey ? 4 : 6);
        arguments[0] = python;
        arguments[1] = "script/webauthn_mldsa.py";
        arguments[2] = command;
        arguments[3] = seed;
        if (!isKey) {
            arguments[4] = challenge;
            arguments[5] = flags;
        }
        // If this fails, the Python signer is not installed: run `make install-signer`, or set MLDSA_PYTHON.
        return vm.ffi(arguments);
    }

    /// The expanded public key of the credential of a seed, as the verifier reads it.
    function _expandedPublicKey(bytes32 seed) internal returns (bytes memory) {
        return _authenticator("key", vm.toString(seed), "", "");
    }

    /// A WebAuthn assertion of a challenge by the credential of a seed, with user verification: the signature as a
    /// signer takes it, `abi.encode(bytes authenticatorData, string clientDataFields, bytes signature)`.
    function _assertion(bytes32 seed, bytes32 challenge) internal returns (bytes memory) {
        return _assertion(seed, challenge, USER_PRESENT | USER_VERIFIED);
    }

    function _assertion(bytes32 seed, bytes32 challenge, uint8 flags) internal returns (bytes memory) {
        return _authenticator("assert", vm.toString(seed), vm.toString(challenge), vm.toString(uint256(flags)));
    }

    /// The contract that holds the public key of the credential of a seed, created.
    function _createPublicKey(bytes32 seed) internal returns (address) {
        return factory.createPublicKey(_expandedPublicKey(seed));
    }

    // ---------------------------------------------------------------- Safe

    /// The creation code of a contract of the official Safe 1.5.0 build (the npm package safe-global/safe-smart-account 1.5.0).
    function _safeCode(string memory name) internal view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile("test/fixtures/safe-1.5.0.json"), string.concat(".", name));
    }

    function _create(bytes memory code, bytes memory arguments) internal returns (address created) {
        code = bytes.concat(code, arguments);
        assembly ("memory-safe") {
            created := create(0, add(code, 0x20), mload(code))
        }
        require(created != address(0), "the creation failed");
    }

    /// A contract signature of a Safe: the owner, the offset of the signature bytes and the type 0; then the bytes.
    function _contractSignature(address owner, bytes memory signature) internal pure returns (bytes memory) {
        return abi.encodePacked(uint256(uint160(owner)), uint256(65), uint8(0), signature.length, signature);
    }
}
