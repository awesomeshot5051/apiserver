#!/usr/bin/env python3
"""Derives, with an independent implementation (OpenSSL through the `cryptography` package, plus plain Python integer
arithmetic for the curve), every constant that LoginTranscriptTest and Ed25519VerifierTest hold as a literal:

  * the RFC 8032 section 7.1 test 1 and test 2 keys and signatures,
  * the golden login and reauthentication transcripts and a signature over the login one,
  * hostile public keys (order 2, order 4, order 8, mixed order, non-canonical, off the curve) and a malleated signature.

Run it with `python3 -m pip install cryptography` once, then `python3 derive_login_v2_vectors.py`, and compare the output with
the literals in the two test classes. It writes nothing and needs no network.
"""
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def raw_pub(sk):
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def rfc8032_vectors():
    t1 = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
    print("T1 pub", raw_pub(t1).hex())
    print("T1 sig", t1.sign(b"").hex())
    t2 = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"))
    print("T2 pub", raw_pub(t2).hex())
    print("T2 sig", t2.sign(bytes([0x72])).hex())
    return t1


def field(b):
    return struct.pack(">I", len(b)) + b


def transcript(label, version, scheme, server, user, challenge, pk, thumbprint, salt, kdf):
    out = field(label.encode()) + field(struct.pack(">i", version)) + field(scheme.encode()) + field(server.encode())
    out += field(user.encode()) + field(challenge) + field(pk) + field(thumbprint.encode()) + field(salt)
    for value in kdf:
        out += field(struct.pack(">i", value))
    return out


def golden(t1):
    challenge, salt, pk = bytes(range(32)), bytes(range(16)), raw_pub(t1)
    login = transcript("etvg-login-v2", 1, "sig", "api.example.test", "alice", challenge, pk, "", salt, (1, 3, 65536, 4))
    reauth = transcript("etvg-reauth-v2", 1, "sig", "api.example.test", "alice", challenge, pk, "A" * 43, salt, (1, 3, 65536, 4))
    print("LOGIN transcript", login.hex())
    print("REAUTH transcript", reauth.hex())
    print("login signature by the test 1 key", t1.sign(login).hex())


# Ed25519 curve arithmetic with plain integers, only to build hostile points.
P = 2 ** 255 - 19
D = (-121665 * pow(121666, -1, P)) % P
L = 2 ** 252 + 27742317777372353535851937790883648493
SQRT_M1 = pow(2, (P - 1) // 4, P)


def add(a, b):
    x1, y1 = a
    x2, y2 = b
    t = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, P) % P)


def mul(k, point):
    result = (0, 1)
    while k:
        if k & 1:
            result = add(result, point)
        point = add(point, point)
        k >>= 1
    return result


def encode(point):
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def decode(raw):
    n = int.from_bytes(raw, "little")
    sign, y = n >> 255, n & ((1 << 255) - 1)
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P or (x == 0 and sign):
        return None
    return ((-x) % P if x & 1 != sign else x, y)


def hostile_keys_and_signature():
    base = decode(bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666"))
    assert mul(L, base) == (0, 1), "the base point has order L"
    torsion = decode(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))
    assert torsion and mul(8, torsion) == (0, 1) and mul(4, torsion) != (0, 1), "a point of order exactly 8"
    print("MIXED order (base + order 8)", encode(add(base, torsion)).hex())
    print("ORDER8", encode(torsion).hex())
    print("IDENTITY", encode((0, 1)).hex())
    print("ORDER2", encode((0, P - 1)).hex())
    print("ORDER4 (y = 0)", (0).to_bytes(32, "little").hex())
    print("NONCANONICAL (y = p)", P.to_bytes(32, "little").hex())
    y = 2
    while decode(y.to_bytes(32, "little")) is not None:
        y += 1
    print("OFF THE CURVE", y.to_bytes(32, "little").hex())
    signature = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    s_plus_l = int.from_bytes(signature[32:], "little") + L
    assert s_plus_l < 2 ** 256
    print("test 1 signature with S + L", (signature[:32] + s_plus_l.to_bytes(32, "little")).hex())


if __name__ == "__main__":
    key = rfc8032_vectors()
    golden(key)
    hostile_keys_and_signature()
