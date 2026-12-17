"""secp256k1 signatures as the Cosmos SDK writes them: ECDSA over SHA-256 of the input, the nonce
from RFC 6979 (HMAC-SHA-256), 64 bytes r || s with s in the lower half of the group order.

This is not constant time and it is for test keys only; no network knows the keys of the vectors.
Taken from aura-chain-sdk a70520fa testdata/gen/secp256k1.py, with high_s added for the vectors
that a verifier must refuse.
"""

import hashlib
import hmac

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return (x, (slope * (a[0] - x) - a[1]) % P)


def _mul(k, point):
    result = None
    while k:
        if k & 1:
            result = _add(result, point)
        point = _add(point, point)
        k >>= 1
    return result


def public_key(private_key):
    """The 33 bytes compressed public key of the 32 bytes private key."""
    x, y = _mul(int.from_bytes(private_key, "big"), G)
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


def _rfc6979_nonces(private_key, digest):
    """The candidates of k of RFC 6979 section 3.2 for SHA-256 and the order N (256 bits)."""
    x = private_key
    h1 = (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            yield candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign(private_key, message):
    """The 64 bytes signature r || s, with low s, of SHA-256 of message."""
    digest = hashlib.sha256(message).digest()
    z = int.from_bytes(digest, "big")
    d = int.from_bytes(private_key, "big")
    for k in _rfc6979_nonces(private_key, digest):
        r = _mul(k, G)[0] % N
        if r == 0:
            continue
        s = pow(k, -1, N) * (z + r * d) % N
        if s == 0:
            continue
        if s > N // 2:
            s = N - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def high_s(signature):
    """The same signature with s in the upper half: valid ECDSA that the chain refuses."""
    r, s = signature[:32], int.from_bytes(signature[32:], "big")
    return r + (N - s).to_bytes(32, "big")
