// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

/**
 * @title ML-DSA Public Key Storage
 * @dev Library for storing an expanded ML-DSA public key as the code of a contract, at an address
 * that follows from the key alone. An expanded ML-DSA-44 public key is some 22 kilobytes: too
 * large for the code of a signer proxy, and far cheaper to read as code than from storage.
 *
 * The contract is the one that the SSTORE2 library (0xsequence/sstore2) writes, which is how the
 * ML-DSA verifier reads a key: its code is a zero byte, so that it cannot be called, followed by
 * the data. Unlike SSTORE2, it is created with CREATE2.
 * @custom:security-contact bounty@safe.global
 */
library PublicKeyStorage {
    /**
     * @notice The creation code of the contract that holds the given data.
     * @dev The creation code copies what follows it to memory and returns it as the code of the
     * contract: `PUSH4 size, DUP1, PUSH1 14, PUSH1 0, CODECOPY, PUSH1 0, RETURN`, 14 bytes, then
     * the code, a `STOP` followed by the data.
     * @param data The data to hold.
     * @return code The creation code.
     */
    function creationCode(bytes memory data) internal pure returns (bytes memory code) {
        // forge-lint: disable-next-line(unsafe-typecast)
        code = abi.encodePacked(hex"63", uint32(data.length + 1), hex"80600e6000396000f3", hex"00", data);
    }

    /**
     * @notice The address of the contract that holds the given data, created or not.
     * @param data The data to hold.
     * @param deployer The contract that creates it, with {write}.
     * @return pointer The address of the contract.
     */
    function predict(bytes memory data, address deployer) internal pure returns (address pointer) {
        bytes32 codeHash = keccak256(creationCode(data));
        pointer = address(uint160(uint256(keccak256(abi.encodePacked(hex"ff", deployer, bytes32(0), codeHash)))));
    }

    /**
     * @notice Creates the contract that holds the given data.
     * @dev Reverts if the contract exists already, or if the data is too large for the code of a
     * contract.
     * @param data The data to hold.
     * @return pointer The address of the contract.
     */
    function write(bytes memory data) internal returns (address pointer) {
        bytes memory code = creationCode(data);
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            pointer := create2(0, add(code, 0x20), mload(code), 0)
        }
        require(pointer != address(0), "public key not stored");
    }
}
