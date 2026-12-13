// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.30;

import {SignatureValidator} from "../base/SignatureValidator.sol";
import {IMLDSAVerifier} from "../interfaces/IMLDSAVerifier.sol";
import {ISafe} from "../interfaces/ISafe.sol";
import {WebAuthn} from "../libraries/WebAuthn.sol";

/**
 * @title Safe WebAuthn ML-DSA Shared Signer
 * @dev A contract for verifying WebAuthn ML-DSA signatures shared by all Safe accounts. This
 * contract uses storage from the Safe account itself for full ERC-4337 compatibility.
 */
contract SafeWebAuthnMLDSASharedSigner is SignatureValidator {
    /**
     * @notice Data associated with a WebAuthn ML-DSA signer. It represents the contract that holds
     * the signer's expanded public key as well as the ML-DSA verifier to use. This is stored in
     * account storage starting at the storage slot {SIGNER_SLOT}.
     */
    struct Signer {
        address publicKey;
        IMLDSAVerifier verifier;
    }

    /**
     * @notice The storage slot of the mapping from shared WebAuthn ML-DSA signer address to signer data.
     * @custom:computed-as keccak256("SafeWebAuthnMLDSASharedSigner.signer") - 1
     * @dev This value is intentionally computed to be a hash -1 as a precaution to avoid any
     * potential issues from unintended hash collisions, and have enough space for all the signer
     * fields. Also, this is the slot of a `mapping(address self => Signer)` to ensure that multiple
     * {SafeWebAuthnMLDSASharedSigner} instances can coexist with the same account.
     */
    uint256 private constant _SIGNER_MAPPING_SLOT = 0x5e0733a9d47fe6804c2efb72f331112ce4e9e9d245ab6601a97bf8823aa9e3ca;

    /**
     * @notice Address of the shared signer contract itself.
     * @dev This is used for determining whether or not the contract is being `DELEGATECALL`-ed when
     * setting signer data.
     */
    address private immutable _SELF;

    /**
     * @notice The starting storage slot on the account containing the signer data.
     */
    uint256 public immutable SIGNER_SLOT;

    /**
     * @notice Emitted when the shared signer is configured for an account.
     * @dev Note that the configured account is not included in the event data. Since configuration
     * is done as a `DELEGATECALL`, the contract emitting the event is the configured account. This
     * is also why the event name is prefixed with `SafeWebAuthnMLDSASharedSigner`, in order to
     * avoid event `topic0` collisions with other contracts (seeing as "configured" is a common
     * term).
     * @param publicKey The contract that holds the expanded public key.
     * @param verifier The ML-DSA verifier to use.
     */
    event SafeWebAuthnMLDSASharedSignerConfigured(address indexed publicKey, IMLDSAVerifier verifier);

    /**
     * @notice An error indicating a `CALL` to a function that should only be `DELEGATECALL`-ed.
     */
    error NotDelegateCalled();

    /**
     * @notice Create a new shared WebAuthn ML-DSA signer instance.
     */
    constructor() {
        _SELF = address(this);
        SIGNER_SLOT = uint256(keccak256(abi.encode(address(this), _SIGNER_MAPPING_SLOT)));
    }

    /**
     * @notice Validates the call is done via `DELEGATECALL`.
     */
    modifier onlyDelegateCall() {
        if (address(this) == _SELF) {
            revert NotDelegateCalled();
        }
        _;
    }

    /**
     * @notice Return the signer configuration for the specified account.
     * @dev The calling account must be a Safe, as the signer data is stored in the Safe's storage
     * and must be read with the {StorageAccessible} support from the Safe.
     * @param account The account to request signer data for.
     */
    function getConfiguration(address account) public view returns (Signer memory signer) {
        bytes memory getStorageAtData = abi.encodeCall(ISafe(account).getStorageAt, (SIGNER_SLOT, 2));

        // Call the {StorageAccessible.getStorageAt} with assembly. This allows us to return a
        // zeroed out signer configuration instead of reverting for `account`s that are not Safes.
        // We also, expect the implementation to behave **exactly** like the Safe's - that is it
        // should encode the return data using a standard ABI encoding:
        // - The first 32 bytes is the offset of the values bytes array, always `0x20`
        // - The second 32 bytes is the length of the values bytes array, always `0x40`
        // - the following 2 words (64 bytes) are the values of the signer configuration.

        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            // Note that Yul expressions are evaluated in reverse order, so the `staticcall` is the
            // first thing to be evaluated in the nested `and` expression.
            if and(
                and(
                    // The offset of the ABI encoded bytes is 0x20, this should always be the case
                    // for standard ABI encoding of `(bytes)` tuple that `getStorageAt` returns.
                    eq(mload(0x00), 0x20),
                    // The length of the encoded bytes is exactly 0x40 bytes (i.e. 2 words, which is
                    // exactly how much we read from the Safe's storage in the `getStorageAt` call).
                    eq(mload(0x20), 0x40)
                ),
                and(
                    // The length of the return data should be exactly 0x80 bytes, which should
                    // always be the case for the Safe's `getStorageAt` implementation.
                    eq(returndatasize(), 0x80),
                    // The call succeeded. We write the first two words of the return data into the
                    // scratch space, as we need to inspect them before copying the signer
                    // signer configuration to our `signer` memory pointer.
                    staticcall(gas(), account, add(getStorageAtData, 0x20), mload(getStorageAtData), 0x00, 0x40)
                )
            ) {
                // Copy only the storage values from the return data to our `signer` memory address.
                // This only happens on success, so the `signer` value will be zeroed out if any of
                // the above conditions fail, indicating that no signer is configured.
                returndatacopy(signer, 0x40, 0x40)

                // The words are the account's, which can write anything to its own storage: keep
                // only the 20 bytes of each address, so that the values are valid for their types.
                let addressMask := 0xffffffffffffffffffffffffffffffffffffffff
                mstore(signer, and(mload(signer), addressMask))
                mstore(add(signer, 0x20), and(mload(add(signer, 0x20)), addressMask))
            }
        }
    }

    /**
     * @notice Sets the signer configuration for the calling account.
     * @dev The Safe must call this function with a `DELEGATECALL`, as the signer data is stored in
     * the Safe account's storage.
     * @param signer The new signer data to set for the calling account.
     */
    function configure(Signer memory signer) external onlyDelegateCall {
        uint256 signerSlot = SIGNER_SLOT;
        Signer storage signerStorage;

        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            signerStorage.slot := signerSlot
        }

        signerStorage.publicKey = signer.publicKey;
        signerStorage.verifier = signer.verifier;

        emit SafeWebAuthnMLDSASharedSignerConfigured(signer.publicKey, signer.verifier);
    }

    /**
     * @inheritdoc SignatureValidator
     */
    function _verifySignature(bytes32 message, bytes calldata signature) internal view virtual override returns (bool isValid) {
        Signer memory signer = getConfiguration(msg.sender);

        // Make sure that the signer is configured in the first place.
        if (signer.publicKey == address(0)) {
            return false;
        }

        isValid = WebAuthn.verifySignature(message, signature, WebAuthn.USER_VERIFICATION, signer.publicKey, signer.verifier);
    }
}
