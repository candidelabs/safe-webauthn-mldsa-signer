#!/usr/bin/env python3
"""ML-DSA-44 keys and WebAuthn assertions for the tests of the Safe WebAuthn ML-DSA signers, with the Python
reference signer of the ML-DSA verifier (lib/ETHDILITHIUM/pythonref).

    webauthn_mldsa.py key <seed>                         the expanded public key of a seed
    webauthn_mldsa.py assert <seed> <challenge> [flags]  a WebAuthn assertion of a challenge by the key of a seed

The seed and the challenge are 32 bytes of hexadecimal; the flags are the byte of the authenticator flags, a number (by
default 0x05: user present and user verified). The output is hexadecimal:

- `key`: the expanded public key as the verifier reads it, `abi.encode(bytes aHat, bytes tr, bytes t1)`;
- `assert`: the signature as a signer takes it,
  `abi.encode(bytes authenticatorData, string clientDataFields, bytes signature)`.

It plays the part of a WebAuthn authenticator whose credential is of the ML-DSA-44 algorithm: the signature is the
"pure" ML-DSA signature, with the empty context, of `authenticatorData || SHA-256(clientDataJSON)`.

Run it with the Python of the reference signer (`make install-signer`). THIS IS FOR TESTS: the keys are derived
from seeds given on the command line.
"""

import base64
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib", "ETHDILITHIUM", "pythonref"))

from dilithium_py.dilithium.default_parameters import Dilithium2 as D  # noqa: E402
from dilithium_py.shake.shake_wrapper import shake128, shake256  # noqa: E402
from eth_abi import encode  # noqa: E402

# the relying party of the credential, and what a client adds to the client data
RP_ID = b"safe.global"
CLIENT_DATA_FIELDS = '"origin":"https://safe.global","crossOrigin":false'


def word(text):
    value = bytes.fromhex(text.removeprefix("0x"))
    if len(value) != 32:
        raise SystemExit("expected 32 bytes of hexadecimal")
    return value


def keys(seed):
    return D.key_derive(seed, _xof=shake256, _xof2=shake128)


def expanded_public_key(pk):
    """The public key as the verifier reads it (pythonref/prepare_pk_for_deployment.py): the matrix A in the NTT
    domain, the hash tr of the key, and t1 scaled by 2^d in the NTT domain, 8 coefficients a word."""
    rho, t1 = D._unpack_pk(pk)
    a_hat = D._expand_matrix_from_seed(rho, _xof=shake128)
    tr = D._h(pk, 64, _xof=shake256)
    t1 = t1.scale(1 << D.d).to_ntt()
    a_hat_words = [[[int(x) for x in column] for column in row] for row in a_hat.compact_256(32)]
    t1_words = [[int(x) for x in row[0]] for row in t1.compact_256(32)]
    return encode(
        ["bytes", "bytes", "bytes"],
        [encode(["uint256[][][]"], [a_hat_words]), tr, encode(["uint256[][]"], [t1_words])],
    )


def assertion(seed, challenge, flags):
    pk, sk = keys(seed)
    authenticator_data = hashlib.sha256(RP_ID).digest() + bytes([flags]) + (1).to_bytes(4, "big")
    client_data_json = '{"type":"webauthn.get","challenge":"%s",%s}' % (
        base64.urlsafe_b64encode(challenge).rstrip(b"=").decode(),
        CLIENT_DATA_FIELDS,
    )
    message = authenticator_data + hashlib.sha256(client_data_json.encode()).digest()
    signature = D.sign(sk, message, deterministic=True, _xof=shake256, _xof2=shake128)
    assert D.verify(pk, message, signature, _xof=shake256, _xof2=shake128) and len(signature) == 2420
    return encode(["bytes", "string", "bytes"], [authenticator_data, CLIENT_DATA_FIELDS, signature])


def main(argv):
    if len(argv) == 3 and argv[1] == "key":
        out = expanded_public_key(keys(word(argv[2]))[0])
    elif len(argv) in (4, 5) and argv[1] == "assert":
        out = assertion(word(argv[2]), word(argv[3]), int(argv[4], 0) if len(argv) == 5 else 0x05)
    else:
        raise SystemExit(__doc__)
    sys.stdout.write("0x" + out.hex())


if __name__ == "__main__":
    main(sys.argv)
