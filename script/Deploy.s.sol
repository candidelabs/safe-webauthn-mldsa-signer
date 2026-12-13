// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity 0.8.30;

import {ZKNOX_dilithium} from "ETHDILITHIUM/ZKNOX_dilithium.sol";
import {Script, console} from "forge-std/Script.sol";

import {SafeWebAuthnMLDSASharedSigner} from "../contracts/4337/SafeWebAuthnMLDSASharedSigner.sol";
import {SafeWebAuthnMLDSASignerFactory} from "../contracts/SafeWebAuthnMLDSASignerFactory.sol";

/**
 * @title Deployment of the ML-DSA Verifier, the Signer Factory and the Shared Signer
 * @dev Each contract is deployed with CREATE2 through the deterministic deployment proxy, so that its address is
 * the same on every chain (for the same salt, and the same build). A contract that is already at its address on the
 * chain is skipped: the script can be run again.
 *
 * The values it takes are in `.env.example`:
 *
 *     source .env
 *     forge script script/Deploy.s.sol --rpc-url $RPC_URL                                         # a dry run
 *     forge script script/Deploy.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast  # the deployment
 */
contract Deploy is Script {
    /// @dev The deterministic deployment proxy (Arachnid's), which Foundry deploys a `new Contract{salt: ...}` with.
    address internal constant DETERMINISTIC_FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;

    function run()
        external
        returns (ZKNOX_dilithium verifier, SafeWebAuthnMLDSASignerFactory factory, SafeWebAuthnMLDSASharedSigner sharedSigner)
    {
        bytes32 salt = vm.envOr("SALT", bytes32(0));
        require(DETERMINISTIC_FACTORY.code.length > 0, "the deterministic deployment proxy is not deployed on this chain");
        console.log("Chain:", block.chainid);
        console.log("Salt:", vm.toString(salt));

        // the ML-DSA-44 verifier of ZKNoxHQ/ETHDILITHIUM, built from lib/ETHDILITHIUM
        verifier = ZKNOX_dilithium(_predict("ZKNOX_dilithium", type(ZKNOX_dilithium).creationCode, salt));
        if (address(verifier).code.length == 0) {
            vm.broadcast();
            _deployed(address(new ZKNOX_dilithium{salt: salt}()), address(verifier));
        }

        factory = SafeWebAuthnMLDSASignerFactory(
            _predict("SafeWebAuthnMLDSASignerFactory", type(SafeWebAuthnMLDSASignerFactory).creationCode, salt)
        );
        if (address(factory).code.length == 0) {
            vm.broadcast();
            _deployed(address(new SafeWebAuthnMLDSASignerFactory{salt: salt}()), address(factory));
        }
        // the factory creates the singleton of the signers, at an address that follows from its own
        console.log("SafeWebAuthnMLDSASignerSingleton:", address(factory.SINGLETON()));

        sharedSigner = SafeWebAuthnMLDSASharedSigner(
            _predict("SafeWebAuthnMLDSASharedSigner", type(SafeWebAuthnMLDSASharedSigner).creationCode, salt)
        );
        if (address(sharedSigner).code.length == 0) {
            vm.broadcast();
            _deployed(address(new SafeWebAuthnMLDSASharedSigner{salt: salt}()), address(sharedSigner));
        }
    }

    /// @dev The address of a contract, deployed or not, and whether it is deployed already.
    function _predict(string memory name, bytes memory creationCode, bytes32 salt) internal view returns (address predicted) {
        predicted = vm.computeCreate2Address(salt, keccak256(creationCode), DETERMINISTIC_FACTORY);
        console.log(string.concat(name, ":"), predicted, predicted.code.length > 0 ? "(already deployed, skipped)" : "(to deploy)");
    }

    function _deployed(address created, address predicted) internal pure {
        require(created == predicted, "the deployment is not at the predicted address");
    }
}
