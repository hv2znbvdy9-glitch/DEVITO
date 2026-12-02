"""Local AVA matrix, hash-chain and AES-GCM integration self-test."""

import hashlib
import json
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


EXPECTED_HASH = "2eeb746c0e17066d7af6130e43f03e01ffc2c476657d2f486261c60940ffa660"
A = ((1, 2), (3, 4))
I = ((1, 0), (0, 1))
X = ((1,), (2,))


def multiply(a, b):
    return tuple(tuple(sum(u * v for u, v in zip(row, col)) for col in zip(*b)) for row in a)


def add(a, b):
    return tuple(tuple(u + v for u, v in zip(row, other)) for row, other in zip(a, b))


def scale(a, k):
    return tuple(tuple(k * value for value in row) for row in a)


def run_selftest():
    v = add(A, scale(I, 2))
    y = multiply(A, multiply(v, multiply(A, X)))
    q = add(multiply(multiply(A, v), A), scale(I, 2))
    p = add(add(multiply(multiply(A, A), A), scale(multiply(A, A), 2)), scale(I, 2))
    if y != ((199,), (435,)) or q != p or q != ((53, 74), (111, 164)):
        raise ValueError("AVA/G15 reference mismatch")

    data = json.dumps({"AVA": y, "Q": q}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    h1 = hashlib.sha256(bytes(32) + b"AVA-01610-15769").digest()
    digest = hashlib.sha256(h1 + data).hexdigest()
    if digest != EXPECTED_HASH or hashlib.sha256(h1 + data + b"!").hexdigest() == digest:
        raise ValueError("AVE hash mismatch; stopping self-test")

    aes = AESGCM(AESGCM.generate_key(bit_length=256))
    nonce = os.urandom(12)
    encrypted = aes.encrypt(nonce, data, None)
    if aes.decrypt(nonce, encrypted, None) != data:
        raise ValueError("CRYPTO round-trip mismatch")
    altered = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
    try:
        aes.decrypt(nonce, altered, None)
    except InvalidTag:
        pass
    else:
        raise ValueError("CRYPTO accepted an altered tag")
    return y, q, digest, nonce, encrypted[:-16], encrypted[-16:]


def main():
    try:
        y, q, digest, nonce, ciphertext, tag = run_selftest()
    except (ValueError, InvalidTag) as exc:
        print("FAIL:", exc, file=sys.stderr)
        return 1
    print("AVA =", y)
    print("G15 =", q)
    print("AVE SHA256 =", digest)
    print("CRYPTO Nonce =", nonce.hex())
    print("CRYPTO C =", ciphertext.hex())
    print("CRYPTO Tag =", tag.hex())
    print("TESTS AVA/G15/AVE/CRYPTO: (True, True, True, True)")
    print("PASS 4/4")
    return 0


if __name__ == "__main__":
    sys.exit(main())
