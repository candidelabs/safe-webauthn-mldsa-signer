// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.30;

import {IMLDSAVerifier} from "../contracts/interfaces/IMLDSAVerifier.sol";
import {ISafeSignerFactory} from "../contracts/interfaces/ISafeSignerFactory.sol";
import {ERC1271} from "../contracts/libraries/ERC1271.sol";
import {SafeWebAuthnMLDSASignerFactory} from "../contracts/SafeWebAuthnMLDSASignerFactory.sol";
import {SafeWebAuthnMLDSASignerSingleton} from "../contracts/SafeWebAuthnMLDSASignerSingleton.sol";
import {ISafe} from "./utils/ISafe.sol";
import {WebAuthnMLDSATest} from "./utils/WebAuthnMLDSATest.sol";

interface ISigner {
    function isValidSignature(bytes32 message, bytes calldata signature) external view returns (bytes4 magicValue);

    function isValidSignature(bytes memory data, bytes calldata signature) external view returns (bytes4 magicValue);

    function getConfiguration() external view returns (address publicKey, IMLDSAVerifier verifier);
}

contract RevertingVerifier {
    fallback() external {
        revert("nope");
    }
}

/// Accepts everything, with the return value given: a 32-byte `true`, or something else.
contract ConstantVerifier {
    uint256 internal immutable _SIZE;
    uint256 internal immutable _VALUE;

    constructor(uint256 size, uint256 value) {
        _SIZE = size;
        _VALUE = value;
    }

    fallback() external {
        uint256 size = _SIZE;
        uint256 value = _VALUE;
        assembly {
            mstore(0, value)
            mstore(32, value)
            return(0, size)
        }
    }
}

contract SafeWebAuthnMLDSASignerTest is WebAuthnMLDSATest {
    bytes32 internal constant SEED = keccak256("a WebAuthn credential");
    bytes32 internal constant OTHER_SEED = keccak256("another WebAuthn credential");
    /// The preimage of `MESSAGE`, for the legacy ERC-1271 entry point.
    bytes internal constant MESSAGE_DATA = "Safe WebAuthn ML-DSA signer test message";
    bytes32 internal constant MESSAGE = keccak256(MESSAGE_DATA);

    bytes internal expandedPublicKey;
    address internal publicKey;
    ISigner internal signer;
    /// A WebAuthn assertion of `MESSAGE` by the credential of `SEED`.
    bytes internal signature;

    function setUp() public override {
        super.setUp();
        expandedPublicKey = _expandedPublicKey(SEED);
        publicKey = factory.createPublicKey(expandedPublicKey);
        signer = ISigner(factory.createSigner(publicKey, _verifier()));
        signature = _assertion(SEED, MESSAGE);
    }

    function _decode(bytes memory encoded)
        internal
        pure
        returns (bytes memory authenticatorData, string memory clientDataFields, bytes memory mldsaSignature)
    {
        return abi.decode(encoded, (bytes, string, bytes));
    }

    // ---------------------------------------------------------------- public keys

    function test_PublicKey_IsStoredAsCodeAtAnAddressOfTheKey() public {
        assertEq(expandedPublicKey.length, 22400);
        // the code is the key after a zero byte: a contract that cannot be called
        assertEq(publicKey.code, bytes.concat(hex"00", expandedPublicKey));
        assertEq(factory.getPublicKey(expandedPublicKey), publicKey);

        bytes memory other = _expandedPublicKey(OTHER_SEED);
        address predicted = factory.getPublicKey(other);
        assertNotEq(predicted, publicKey);
        assertEq(predicted.code.length, 0);

        vm.expectEmit(address(factory));
        emit ISafeSignerFactory.PublicKeyCreated(predicted, keccak256(other));
        assertEq(factory.createPublicKey(other), predicted);
        assertEq(predicted.code, bytes.concat(hex"00", other));
    }

    function test_PublicKey_CreationIsIdempotent() public {
        vm.recordLogs();
        assertEq(factory.createPublicKey(expandedPublicKey), publicKey);
        assertEq(vm.getRecordedLogs().length, 0, "an existing public key is created again");
    }

    function testFuzz_PublicKey_AddressIsOfTheData(bytes calldata data) public {
        address predicted = factory.getPublicKey(data);
        assertEq(factory.createPublicKey(data), predicted);
        assertEq(predicted.code, bytes.concat(hex"00", data));
    }

    // ---------------------------------------------------------------- factory

    function test_Factory_DeploysSingleton() public view {
        assertGt(address(factory.SINGLETON()).code.length, 0);
    }

    function test_Factory_CreatesSignerAtPredictedAddress() public {
        address otherKey = _createPublicKey(OTHER_SEED);
        address predicted = factory.getSigner(otherKey, _verifier());
        assertEq(predicted.code.length, 0);

        vm.expectEmit(address(factory));
        emit ISafeSignerFactory.Created(predicted, otherKey, _verifier());
        address created = factory.createSigner(otherKey, _verifier());

        assertEq(created, predicted);
        assertGt(created.code.length, 0);
    }

    function test_Factory_CreateSignerIsIdempotent() public {
        vm.recordLogs();
        assertEq(factory.createSigner(publicKey, _verifier()), address(signer));
        assertEq(vm.getRecordedLogs().length, 0, "an existing signer is created again");
    }

    function test_Factory_SignerAddressDependsOnEveryField() public view {
        address a = factory.getSigner(publicKey, _verifier());
        assertEq(a, address(signer));
        assertNotEq(a, factory.getSigner(address(1), _verifier()));
        assertNotEq(a, factory.getSigner(publicKey, IMLDSAVerifier(address(1))));
        // the key and the verifier are not interchangeable
        assertNotEq(a, factory.getSigner(address(mldsa), IMLDSAVerifier(publicKey)));
    }

    function testFuzz_Factory_GetSignerMatchesCreateSigner(address anyKey, address anyVerifier) public {
        vm.assume(anyKey != address(0));
        address predicted = factory.getSigner(anyKey, IMLDSAVerifier(anyVerifier));
        assertEq(factory.createSigner(anyKey, IMLDSAVerifier(anyVerifier)), predicted);
    }

    function test_Factory_DoesNotCreateSignerWithoutPublicKey() public {
        vm.expectRevert();
        factory.createSigner(address(0), _verifier());
    }

    function test_Factory_VerifiesWithoutDeployingSigner() public {
        SafeWebAuthnMLDSASignerFactory other = new SafeWebAuthnMLDSASignerFactory();
        assertEq(other.getSigner(publicKey, _verifier()).code.length, 0);

        assertEq(other.isValidSignatureForSigner(MESSAGE, signature, publicKey, _verifier()), ERC1271.MAGIC_VALUE);
        assertEq(other.isValidSignatureForSigner(~MESSAGE, signature, publicKey, _verifier()), bytes4(0));
        assertEq(other.isValidSignatureForSigner(MESSAGE, signature, publicKey, IMLDSAVerifier(address(0xdead))), bytes4(0));
        assertEq(other.isValidSignatureForSigner(MESSAGE, signature, address(0xdead), _verifier()), bytes4(0));
    }

    // ---------------------------------------------------------------- proxy and configuration

    function test_Proxy_ForwardsConfiguration() public view {
        (address configuredKey, IMLDSAVerifier configuredVerifier) = signer.getConfiguration();
        assertEq(configuredKey, publicKey);
        assertEq(address(configuredVerifier), address(mldsa));
    }

    function testFuzz_Proxy_ForwardsConfiguration(address anyKey, address anyVerifier, bytes calldata extra) public {
        vm.assume(anyKey != address(0));
        address created = factory.createSigner(anyKey, IMLDSAVerifier(anyVerifier));

        // whatever the length of the calldata the configuration is appended to
        (bool success, bytes memory result) = created.staticcall(abi.encodePacked(ISigner.getConfiguration.selector, extra));
        assertTrue(success);
        assertEq(result, abi.encode(anyKey, anyVerifier));
    }

    function test_Singleton_ReadsConfigurationFromCalldata() public view {
        (bool success, bytes memory result) = address(factory.SINGLETON())
            .staticcall(abi.encodePacked(SafeWebAuthnMLDSASignerSingleton.getConfiguration.selector, publicKey, address(mldsa)));
        assertTrue(success);
        assertEq(result, abi.encode(publicKey, address(mldsa)));
    }

    function test_Proxy_BubblesReverts() public {
        (bool success,) = address(signer).call(abi.encodeWithSignature("doesNotExist()"));
        assertFalse(success);
    }

    // ---------------------------------------------------------------- ERC-1271

    function test_IsValidSignature() public view {
        assertEq(signer.isValidSignature(MESSAGE, signature), ERC1271.MAGIC_VALUE);
    }

    function test_IsValidSignature_Legacy() public view {
        assertEq(signer.isValidSignature(MESSAGE_DATA, signature), ERC1271.LEGACY_MAGIC_VALUE);
        assertEq(signer.isValidSignature(bytes.concat(MESSAGE_DATA, "!"), signature), bytes4(0));
    }

    function test_IsValidSignature_Gas() public {
        (,, bytes memory mldsaSignature) = _decode(signature);
        bytes memory data = abi.encodeWithSignature("isValidSignature(bytes32,bytes)", MESSAGE, signature);
        address target = address(signer);
        (bool success, bytes memory result) = target.staticcall(data); // warms the accounts
        assertTrue(success);
        assertEq(abi.decode(result, (bytes4)), ERC1271.MAGIC_VALUE);

        uint256 used = gasleft();
        assembly ("memory-safe") {
            pop(staticcall(gas(), target, add(data, 0x20), mload(data), 0, 0))
        }
        used -= gasleft();
        emit log_named_uint("isValidSignature(bytes32,bytes) execution gas (warm)", used);
        emit log_named_uint("WebAuthn signature bytes", signature.length);
        emit log_named_uint("ML-DSA signature bytes", mldsaSignature.length);
        emit log_named_uint("expanded public key bytes", expandedPublicKey.length);
    }

    function test_IsValidSignature_RejectsOtherMessage() public view {
        assertEq(signer.isValidSignature(~MESSAGE, signature), bytes4(0));
        assertEq(signer.isValidSignature(bytes32(0), signature), bytes4(0));
    }

    function test_IsValidSignature_RejectsOtherKey() public {
        ISigner other = ISigner(factory.createSigner(_createPublicKey(OTHER_SEED), _verifier()));
        assertEq(other.isValidSignature(MESSAGE, signature), bytes4(0));
        // which accepts the assertions of its own credential
        assertEq(other.isValidSignature(MESSAGE, _assertion(OTHER_SEED, MESSAGE)), ERC1271.MAGIC_VALUE);
    }

    /// A bit of the ML-DSA signature, in each of its three parts: the challenge, the response and the hint.
    function test_IsValidSignature_RejectsTamperedMLDSASignature() public view {
        (bytes memory authenticatorData, string memory clientDataFields, bytes memory mldsaSignature) = _decode(signature);
        uint256[4] memory positions = [uint256(0), 31, 1000, 2336];
        for (uint256 i = 0; i < positions.length; i++) {
            mldsaSignature[positions[i]] ^= 0x01;
            assertEq(signer.isValidSignature(MESSAGE, abi.encode(authenticatorData, clientDataFields, mldsaSignature)), bytes4(0));
            mldsaSignature[positions[i]] ^= 0x01;
        }
        assertEq(signer.isValidSignature(MESSAGE, abi.encode(authenticatorData, clientDataFields, mldsaSignature)), ERC1271.MAGIC_VALUE);
    }

    function test_IsValidSignature_RejectsOtherSignatureLengths() public view {
        (bytes memory authenticatorData, string memory clientDataFields, bytes memory mldsaSignature) = _decode(signature);
        assertEq(mldsaSignature.length, 2420);
        assertEq(
            signer.isValidSignature(MESSAGE, abi.encode(authenticatorData, clientDataFields, bytes.concat(mldsaSignature, hex"00"))),
            bytes4(0)
        );
        assertEq(signer.isValidSignature(MESSAGE, abi.encode(authenticatorData, clientDataFields, "")), bytes4(0));
        assembly ("memory-safe") {
            mstore(mldsaSignature, sub(mload(mldsaSignature), 1))
        }
        assertEq(signer.isValidSignature(MESSAGE, abi.encode(authenticatorData, clientDataFields, mldsaSignature)), bytes4(0));
    }

    /// What the authenticator signed is the authenticator data and the client data: neither can be changed.
    function test_IsValidSignature_RejectsTamperedAssertion() public view {
        (bytes memory authenticatorData, string memory clientDataFields, bytes memory mldsaSignature) = _decode(signature);

        bytes memory otherData = bytes.concat(authenticatorData);
        otherData[36] ^= 0x01; // the signature counter
        assertEq(signer.isValidSignature(MESSAGE, abi.encode(otherData, clientDataFields, mldsaSignature)), bytes4(0));

        string memory otherFields = '"origin":"https://safe.example","crossOrigin":false';
        assertEq(signer.isValidSignature(MESSAGE, abi.encode(authenticatorData, otherFields, mldsaSignature)), bytes4(0));
    }

    /// The signer asks for user verification: an assertion without it is refused, though its signature is valid.
    function test_IsValidSignature_RequiresUserVerification() public {
        bytes memory presenceOnly = _assertion(SEED, MESSAGE, USER_PRESENT);
        assertEq(signer.isValidSignature(MESSAGE, presenceOnly), bytes4(0));
        assertEq(signer.isValidSignature(MESSAGE, _assertion(SEED, MESSAGE, USER_VERIFIED)), ERC1271.MAGIC_VALUE);
    }

    /// Authenticator data too short to have flags is refused, and does not revert.
    function test_IsValidSignature_RejectsShortAuthenticatorData() public view {
        (, string memory clientDataFields, bytes memory mldsaSignature) = _decode(signature);
        assertEq(signer.isValidSignature(MESSAGE, abi.encode(new bytes(32), clientDataFields, mldsaSignature)), bytes4(0));
        assertEq(signer.isValidSignature(MESSAGE, abi.encode("", clientDataFields, mldsaSignature)), bytes4(0));
    }

    /// The encoding of a signature is bounded, so that bytes cannot be added to it for the Safe to pay for.
    function test_IsValidSignature_RejectsPaddedEncoding() public view {
        assertEq(signer.isValidSignature(MESSAGE, bytes.concat(signature, hex"00")), bytes4(0));
        assertEq(signer.isValidSignature(MESSAGE, bytes.concat(signature, bytes32(0))), bytes4(0));
    }

    // ---------------------------------------------------------------- misbehaving verifiers and keys

    function _withVerifier(address anyVerifier) internal returns (bytes4) {
        ISigner other = ISigner(factory.createSigner(publicKey, IMLDSAVerifier(anyVerifier)));
        return other.isValidSignature(MESSAGE, signature);
    }

    function test_Verifier_WithoutCodeIsRejected() public {
        assertEq(_withVerifier(address(0)), bytes4(0));
        assertEq(_withVerifier(makeAddr("an account without code")), bytes4(0));
        // a precompile that returns its input, which starts with a non-zero word
        assertEq(_withVerifier(address(4)), bytes4(0));
    }

    function test_Verifier_RevertingIsRejected() public {
        assertEq(_withVerifier(address(new RevertingVerifier())), bytes4(0));
    }

    function test_Verifier_MalformedResultIsRejected() public {
        assertEq(_withVerifier(address(new ConstantVerifier(32, 1))), ERC1271.MAGIC_VALUE, "the control verifier is rejected");
        assertEq(_withVerifier(address(new ConstantVerifier(32, 0))), bytes4(0));
        assertEq(_withVerifier(address(new ConstantVerifier(32, 2))), bytes4(0));
        assertEq(_withVerifier(address(new ConstantVerifier(31, 1))), bytes4(0));
        assertEq(_withVerifier(address(new ConstantVerifier(64, 1))), bytes4(0));
        assertEq(_withVerifier(address(new ConstantVerifier(0, 1))), bytes4(0));
    }

    /// The verifier reverts on a public key that it cannot read: the signature is then invalid, the signer does not revert.
    function test_PublicKey_UnreadableIsRejected() public {
        address[3] memory keys = [makeAddr("an account without code"), address(mldsa), factory.createPublicKey("not a public key")];
        for (uint256 i = 0; i < keys.length; i++) {
            ISigner other = ISigner(factory.createSigner(keys[i], _verifier()));
            assertEq(other.isValidSignature(MESSAGE, signature), bytes4(0));
        }
    }

    // ---------------------------------------------------------------- Safe

    /// A Safe 1.5.0 owned by the WebAuthn ML-DSA signer alone executes a transaction signed with the credential.
    function test_Safe_ExecutesTransactionSignedWithWebAuthnMLDSA() public {
        ISafe safe = ISafe(_create(_safeCode("SafeProxy"), abi.encode(_create(_safeCode("Safe"), ""))));
        address[] memory owners = new address[](1);
        owners[0] = address(signer);
        safe.setup(owners, 1, address(0), "", address(0), address(0), 0, payable(address(0)));
        vm.deal(address(safe), 1 ether);

        address recipient = address(0xbeef);
        bytes32 safeTxHash =
            safe.getTransactionHash(recipient, 0.25 ether, "", ISafe.Operation.Call, 0, 0, 0, address(0), address(0), safe.nonce());
        bytes memory signatures = _contractSignature(address(signer), _assertion(SEED, safeTxHash));

        // an assertion of another challenge is refused by the Safe
        vm.expectRevert("GS024");
        safe.execTransaction(
            recipient,
            0.25 ether,
            "",
            ISafe.Operation.Call,
            0,
            0,
            0,
            address(0),
            payable(address(0)),
            _contractSignature(address(signer), signature)
        );

        uint256 gas = gasleft();
        bool success =
            safe.execTransaction(recipient, 0.25 ether, "", ISafe.Operation.Call, 0, 0, 0, address(0), payable(address(0)), signatures);
        emit log_named_uint("Safe.execTransaction execution gas", gas - gasleft());

        assertTrue(success);
        assertEq(recipient.balance, 0.25 ether);
        assertEq(safe.nonce(), 1);

        // and not a second time
        vm.expectRevert("GS024");
        safe.execTransaction(recipient, 0.25 ether, "", ISafe.Operation.Call, 0, 0, 0, address(0), payable(address(0)), signatures);
    }
}
