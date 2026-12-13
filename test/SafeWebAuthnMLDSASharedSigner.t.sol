// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.30;

import {SafeWebAuthnMLDSASharedSigner} from "../contracts/4337/SafeWebAuthnMLDSASharedSigner.sol";
import {IMLDSAVerifier} from "../contracts/interfaces/IMLDSAVerifier.sol";
import {ERC1271} from "../contracts/libraries/ERC1271.sol";
import {ISafe} from "./utils/ISafe.sol";
import {WebAuthnMLDSATest} from "./utils/WebAuthnMLDSATest.sol";

/// An account that is not a Safe: what it answers to `getStorageAt`, or to anything else, is set by the test.
contract MockAccount {
    bytes internal _result;
    bool internal _reverts;

    function set(bytes memory result, bool reverts) external {
        _result = result;
        _reverts = reverts;
    }

    fallback() external {
        bytes memory result = _result;
        bool reverts = _reverts;
        assembly {
            if reverts { revert(add(result, 0x20), mload(result)) }
            return(add(result, 0x20), mload(result))
        }
    }
}

contract SafeWebAuthnMLDSASharedSignerTest is WebAuthnMLDSATest {
    /// keccak256("SafeWebAuthnMLDSASharedSigner.signer") - 1
    uint256 internal constant SIGNER_MAPPING_SLOT = 0x5e0733a9d47fe6804c2efb72f331112ce4e9e9d245ab6601a97bf8823aa9e3ca;
    bytes32 internal constant SEED = keccak256("a WebAuthn credential");
    bytes32 internal constant MESSAGE = keccak256("Safe WebAuthn ML-DSA signer test message");

    SafeWebAuthnMLDSASharedSigner internal sharedSigner;
    address internal safeSingleton;
    address internal publicKey;

    function setUp() public override {
        super.setUp();
        sharedSigner = new SafeWebAuthnMLDSASharedSigner();
        safeSingleton = _create(_safeCode("Safe"), "");
        publicKey = _createPublicKey(SEED);
    }

    function _signer() internal view returns (SafeWebAuthnMLDSASharedSigner.Signer memory) {
        return SafeWebAuthnMLDSASharedSigner.Signer({publicKey: publicKey, verifier: _verifier()});
    }

    function _newSafeProxy() internal returns (ISafe) {
        return ISafe(_create(_safeCode("SafeProxy"), abi.encode(safeSingleton)));
    }

    /// The `setup` of a Safe configures the shared signer, with a `DELEGATECALL`, and makes it the only owner.
    function _setup(ISafe safe, SafeWebAuthnMLDSASharedSigner shared, SafeWebAuthnMLDSASharedSigner.Signer memory signer) internal {
        address[] memory owners = new address[](1);
        owners[0] = address(shared);
        safe.setup(owners, 1, address(shared), abi.encodeCall(shared.configure, (signer)), address(0), address(0), 0, payable(address(0)));
    }

    function _safeOwnedBySharedSigner() internal returns (ISafe safe) {
        safe = _newSafeProxy();
        _setup(safe, sharedSigner, _signer());
    }

    function _assertEq(SafeWebAuthnMLDSASharedSigner.Signer memory a, SafeWebAuthnMLDSASharedSigner.Signer memory b) internal pure {
        assertEq(a.publicKey, b.publicKey);
        assertEq(address(a.verifier), address(b.verifier));
    }

    function _assertNotConfigured(address account) internal view {
        SafeWebAuthnMLDSASharedSigner.Signer memory none;
        _assertEq(sharedSigner.getConfiguration(account), none);
    }

    // ---------------------------------------------------------------- getConfiguration

    function test_GetConfiguration_ReturnsConfigurationOfAccount() public {
        ISafe safe = _safeOwnedBySharedSigner();
        _assertEq(sharedSigner.getConfiguration(address(safe)), _signer());
    }

    function testFuzz_GetConfiguration_ReturnsWhatIsConfigured(address anyKey, address anyVerifier) public {
        SafeWebAuthnMLDSASharedSigner.Signer memory signer =
            SafeWebAuthnMLDSASharedSigner.Signer({publicKey: anyKey, verifier: IMLDSAVerifier(anyVerifier)});
        ISafe safe = _newSafeProxy();
        _setup(safe, sharedSigner, signer);
        _assertEq(sharedSigner.getConfiguration(address(safe)), signer);
    }

    function test_GetConfiguration_IsEmptyForAccountNotConfigured() public {
        SafeWebAuthnMLDSASharedSigner other = new SafeWebAuthnMLDSASharedSigner();
        ISafe safe = _newSafeProxy();
        _setup(safe, other, _signer());

        _assertNotConfigured(address(safe));
        _assertNotConfigured(makeAddr("an account without code"));
    }

    function test_GetConfiguration_IsEmptyIfReadingStorageRevertsOrIsNotStandard() public {
        MockAccount account = new MockAccount();
        bytes memory words = abi.encode(publicKey, address(mldsa));

        // the control: the encoding of the Safe
        account.set(abi.encode(words), false);
        _assertEq(sharedSigner.getConfiguration(address(account)), _signer());

        account.set(abi.encode(words), true); // a revert
        _assertNotConfigured(address(account));
        account.set(abi.encodePacked(uint256(0x40), uint256(0x40), words), false); // another offset
        _assertNotConfigured(address(account));
        account.set(abi.encodePacked(uint256(0x20), uint256(0x20), words), false); // another length
        _assertNotConfigured(address(account));
        account.set(abi.encodePacked(abi.encode(words), uint256(0)), false); // more data
        _assertNotConfigured(address(account));
    }

    /// The account can write anything to its storage: what does not belong to an address is not returned.
    function test_GetConfiguration_KeepsOnlyTheBytesOfEachAddress() public {
        MockAccount account = new MockAccount();
        uint256 high = uint256(type(uint96).max) << 160;
        account.set(abi.encode(abi.encode(uint256(uint160(publicKey)) | high, uint256(uint160(address(mldsa))) | high)), false);

        (bool success, bytes memory result) =
            address(sharedSigner).staticcall(abi.encodeCall(sharedSigner.getConfiguration, (address(account))));
        assertTrue(success);
        assertEq(result, abi.encode(publicKey, address(mldsa)));
    }

    function test_GetConfiguration_IsStoredInMappingKeyedBySharedSigner() public {
        uint256 slot = uint256(keccak256(abi.encode(address(sharedSigner), SIGNER_MAPPING_SLOT)));
        assertEq(sharedSigner.SIGNER_SLOT(), slot);
        assertEq(SIGNER_MAPPING_SLOT, uint256(keccak256("SafeWebAuthnMLDSASharedSigner.signer")) - 1);

        ISafe safe = _safeOwnedBySharedSigner();
        assertEq(vm.load(address(safe), bytes32(slot)), bytes32(uint256(uint160(publicKey))));
        assertEq(vm.load(address(safe), bytes32(slot + 1)), bytes32(uint256(uint160(address(mldsa)))));
    }

    // ---------------------------------------------------------------- configure

    function test_Configure_EmitsEventFromAccount() public {
        ISafe safe = _newSafeProxy();
        vm.expectEmit(address(safe));
        emit SafeWebAuthnMLDSASharedSigner.SafeWebAuthnMLDSASharedSignerConfigured(publicKey, _verifier());
        _setup(safe, sharedSigner, _signer());
    }

    function test_Configure_RevertsIfNotDelegateCalled() public {
        vm.expectRevert(SafeWebAuthnMLDSASharedSigner.NotDelegateCalled.selector);
        sharedSigner.configure(_signer());
    }

    // ---------------------------------------------------------------- isValidSignature

    function test_IsValidSignature_ForConfiguredAccount() public {
        ISafe safe = _safeOwnedBySharedSigner();
        bytes memory signature = _assertion(SEED, MESSAGE);

        vm.startPrank(address(safe));
        assertEq(sharedSigner.isValidSignature(MESSAGE, signature), ERC1271.MAGIC_VALUE);
        assertEq(sharedSigner.isValidSignature(~MESSAGE, signature), bytes4(0));
        assertEq(sharedSigner.isValidSignature(MESSAGE, _assertion(SEED, MESSAGE, USER_PRESENT)), bytes4(0));
        vm.stopPrank();
    }

    /// The configuration is the caller's: the assertion of an account's credential is of no use to another caller.
    function test_IsValidSignature_RejectsForAccountNotConfigured() public {
        ISafe safe = _safeOwnedBySharedSigner();
        bytes memory signature = _assertion(SEED, MESSAGE);
        SafeWebAuthnMLDSASharedSigner other = new SafeWebAuthnMLDSASharedSigner();

        assertEq(sharedSigner.isValidSignature(MESSAGE, signature), bytes4(0)); // called by this contract
        vm.prank(makeAddr("an account without code"));
        assertEq(sharedSigner.isValidSignature(MESSAGE, signature), bytes4(0));
        vm.prank(address(safe));
        assertEq(other.isValidSignature(MESSAGE, signature), bytes4(0));
    }

    // ---------------------------------------------------------------- Safe

    /// A Safe 1.5.0 whose only owner is the shared signer, configured in its `setup` (so with no contract to create
    /// but the Safe itself, the public key contract existing already), executes a transaction signed with the credential.
    function test_Safe_ExecutesTransactionSignedWithWebAuthnMLDSA() public {
        ISafe safe = _safeOwnedBySharedSigner();
        vm.deal(address(safe), 1 ether);

        address recipient = address(0xbeef);
        bytes32 safeTxHash =
            safe.getTransactionHash(recipient, 0.25 ether, "", ISafe.Operation.Call, 0, 0, 0, address(0), address(0), safe.nonce());
        bytes memory signatures = _contractSignature(address(sharedSigner), _assertion(SEED, safeTxHash));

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
            _contractSignature(address(sharedSigner), _assertion(SEED, MESSAGE))
        );

        uint256 gas = gasleft();
        bool success =
            safe.execTransaction(recipient, 0.25 ether, "", ISafe.Operation.Call, 0, 0, 0, address(0), payable(address(0)), signatures);
        emit log_named_uint("Safe.execTransaction execution gas", gas - gasleft());

        assertTrue(success);
        assertEq(recipient.balance, 0.25 ether);
        assertEq(safe.nonce(), 1);
    }
}
