# Safe WebAuthn ML-DSA Signer

A post-quantum passkey owner for [Safe](https://github.com/safe-global/safe-smart-account) accounts: an ERC-1271
signer contract that verifies WebAuthn assertions whose credential is of the ML-DSA-44 algorithm (FIPS 204, formerly
Dilithium2), with the ML-DSA verifier of [ZKNoxHQ/ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM). It is the
Safe [passkey module](https://github.com/safe-fndn/safe-modules/tree/main/modules/passkey) with ML-DSA in the place
of ES256 (P-256).

> [!WARNING]
> Not audited, and not for production. The ML-DSA verifier it relies on is, in the words of its authors, "an
> experimental work, not audited: DO NOT USE IN PRODUCTION, LOSS OF FUND WILL OCCUR". A verification takes about
> 8.1 million gas.

## Contracts

| Contract                                                                              | Passkey counterpart           | Role                                                                                                  |
| ------------------------------------------------------------------------------------- | ----------------------------- | ----------------------------------------------------------------------------------------------------- |
| [`SafeWebAuthnMLDSASignerFactory`](contracts/SafeWebAuthnMLDSASignerFactory.sol)       | `SafeWebAuthnSignerFactory`   | Creates signers, and the contracts that hold their public keys, at deterministic (CREATE2) addresses. |
| [`SafeWebAuthnMLDSASignerProxy`](contracts/SafeWebAuthnMLDSASignerProxy.sol)           | `SafeWebAuthnSignerProxy`     | The signer: a 214-byte proxy that appends its configuration to the calldata it forwards.              |
| [`SafeWebAuthnMLDSASignerSingleton`](contracts/SafeWebAuthnMLDSASignerSingleton.sol)   | `SafeWebAuthnSignerSingleton` | The implementation behind every proxy: ERC-1271 `isValidSignature`.                                    |
| [`SafeWebAuthnMLDSASharedSigner`](contracts/4337/SafeWebAuthnMLDSASharedSigner.sol)    | `SafeWebAuthnSharedSigner`    | One signer for every Safe, configured in the Safe's own storage: for ERC-4337 account creation.       |
| [`WebAuthn`](contracts/libraries/WebAuthn.sol)                                         | `WebAuthn`                    | The client data, the signing message and the authenticator flags, as in the passkey module.           |
| [`MLDSA`](contracts/libraries/MLDSA.sol)                                               | `P256`                        | Calls the verifier; one that reverts, has no code or does not return `true` makes a signature invalid. |
| [`PublicKeyStorage`](contracts/libraries/PublicKeyStorage.sol)                         | none                          | Stores a public key as the code of a contract, at an address that follows from the key.               |

`base/SignatureValidator.sol`, `libraries/ERC1271.sol` and `interfaces/ISafe.sol` are the passkey module's files,
unchanged. The verifier itself is not copied here: it is built from the submodule `lib/ETHDILITHIUM`, pinned to commit
`06f38c1`, with its authors' compiler settings.

## How it differs from the passkey module

**The signature.** A WebAuthn assertion is a signature of `authenticatorData || SHA-256(clientDataJSON)` by the
algorithm of the credential. ES256 signs the SHA-256 digest of that message; ML-DSA signs the message itself ("pure"
ML-DSA, with the empty context). The signature of a signer is

```solidity
abi.encode(bytes authenticatorData, string clientDataFields, bytes signature)   // signature: 2420 bytes
```

where the passkey module has the two words `r` and `s`. As there, the encoding is bounded, so that bytes cannot be
added to a signature for the Safe to pay for, and user verification is required.

**The public key.** An ML-DSA-44 public key is 1312 bytes, and the verifier does not take it as it is: it reads the
key *expanded* (the matrix that the standard derives from the key at every verification, computed once), 22,400
bytes, from the code of a contract. So a signer is not configured with a public key, but with the address of the
contract that holds it:

```solidity
address publicKey = factory.createPublicKey(expandedPublicKey);   // about 4.6 million gas, once for a key
address signer = factory.createSigner(publicKey, verifier);       // then make `signer` an owner of the Safe
```

The factory creates that contract with CREATE2, so its address, and the signer's, follow from the key: they are the
same on every chain, and known before anything is deployed (`getPublicKey`, `getSigner`). A signer can also be
created for a key contract made elsewhere (by the verifier's own `setKey`, for instance), whose address then does not
follow from the key.

> [!IMPORTANT]
> **The expanded key is trusted as it is.** Nothing on chain checks that an expanded key is the expansion of an
> ML-DSA public key: a signer whose key was expanded wrongly may accept signatures that its owner did not make.
> Expand a key with the verifier's own tooling (`script/webauthn_mldsa.py key` here, for tests), and check a new
> signer with a signature before it owns anything.

**No precompile.** The passkey module tries a P-256 precompile before its fallback verifier. There is no ML-DSA
precompile ([EIP-8051](https://eips.ethereum.org/EIPS/eip-8051) and
[EIP-8355](https://eips.ethereum.org/EIPS/eip-8355) are drafts, with different interfaces), and a signer that calls
an address without code is refused by ERC-4337 bundlers. A signer has one verifier, a contract.

## ERC-4337

A user operation may create one contract during its validation, the account itself, so a Safe created by its first
user operation cannot have a signer of the factory as its owner unless the signer exists already. As in the passkey
module, `SafeWebAuthnMLDSASharedSigner` is a single contract that is the owner of every such Safe, and reads the key
contract and the verifier of the Safe that calls it from that Safe's storage, written by a `DELEGATECALL` to
`configure` in the Safe's `setup`. The contract that holds the public key has to exist before: anyone can create it.

Two things to know before relying on it:

- **The gas.** A verification is about 8.1 million gas, all of it in the validation of the user operation: above
  what many bundlers accept for `verificationGasLimit`, and half of the 16.7 million gas that a transaction can use.
- **It is not tested through an EntryPoint, or against a bundler's validation rules.** The signers use no storage
  but the Safe's, and read the public key from the code of a contract that exists, which those rules allow.

## Gas

Measured by the tests (`make bench`), warm accounts, execution only:

| Call                                                                         | Gas       |
| ---------------------------------------------------------------------------- | --------- |
| `isValidSignature(bytes32,bytes)` on a signer proxy                          | 8,081,793 |
| `Safe.execTransaction` (Safe 1.5.0, one WebAuthn ML-DSA owner, ETH transfer) | 8,266,057 |
| the same, the owner being the shared signer                                  | 8,220,571 |

The signature of a signer is 2752 bytes of calldata. The verifier's authors report about 0.93 million gas for
ML-DSA-44 on an experimental branch of theirs, with another interface (the public key in the calldata of every
verification); this repository uses their main branch.

## Development

Requires [Foundry](https://getfoundry.sh), and Python for the tests.

```sh
git submodule update --init --recursive
make install-signer     # the Python reference signer of the verifier, which the tests sign with
forge test
```

**The tests sign in Python.** There is no ML-DSA signer in Solidity: the tests run `script/webauthn_mldsa.py` (FFI),
which plays the part of a WebAuthn authenticator whose credential is an ML-DSA-44 key, with the Python reference
signer of the verifier (`lib/ETHDILITHIUM/pythonref`). `make install-signer` creates its environment with the
verifier's own makefile, which uses `python3`; if its dependencies do not install with yours, give it another
(`make install-signer PY=python3.13`), or point the tests at any Python that has them: `MLDSA_PYTHON=/path/to/python`.

They cover the public key contracts, the factory, the proxy's forwarding of the configuration, both ERC-1271 entry
points, the rejection of tampered signatures, assertions and encodings, user verification, misbehaving verifiers and
unreadable keys, the shared signer, and Safes 1.5.0 that execute a transaction signed with a WebAuthn ML-DSA
credential. The Safe is deployed from its official build (`test/fixtures/safe-1.5.0.json`, the creation code of the
npm package `@safe-global/safe-smart-account@1.5.0`).

### Deployment

`script/Deploy.s.sol` deploys the verifier, the signer factory (which creates the singleton) and the shared signer,
each with CREATE2 through the deterministic deployment proxy (`0x4e59b44847b379578588920cA78FbF26c0B4956C`), so
that their addresses are the same on every chain. A contract that is already at its address on the chain is skipped:
the script can be run again. The values it takes are described in [`.env.example`](.env.example):

```sh
cp .env.example .env    # and fill it in
source .env
forge script script/Deploy.s.sol --rpc-url $RPC_URL                                          # a dry run: the addresses
forge script script/Deploy.s.sol --rpc-url $RPC_URL --private-key $PRIVATE_KEY --broadcast \
    --verify --etherscan-api-key $ETHERSCAN_API_KEY
```

The contracts are compiled for the Osaka EVM version, as the verifier is by its authors: the chain has to support it.

## What a wallet needs

- **An authenticator that makes ML-DSA credentials.** WebAuthn names the algorithm of a credential by its COSE
  identifier, and ML-DSA-44 has one in an IETF draft. Whether a given authenticator or browser makes such credentials
  is to be checked: this repository tests with a simulated one.
- **The expansion of the public key**, off chain, before `createPublicKey`.

## Not included

Relative to the passkey module: no Hardhat / TypeScript tooling, no tests through an ERC-4337 EntryPoint or against a
bundler, and no other verifier than ML-DSA-44 (the verifier's Keccak-based variant, "ETHDilithium", is cheaper but is
not what an authenticator signs with).

## Acknowledgements

- **[ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM)**, of ZKNOX: the ML-DSA-44 verifier, and the expanded form of the public key that it reads.
- **The [Safe passkey module](https://github.com/safe-fndn/safe-modules/tree/main/modules/passkey)**, of Safe: the signer proxy, singleton, factory and shared signer that these contracts follow.

## License

The signer contracts derive from the Safe passkey module and are `LGPL-3.0-only`. The verifier is its authors', under
the MIT license.
