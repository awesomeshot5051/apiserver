#!/usr/bin/env python3
"""Independent derivation of the DPoP known answers used by DpopProofParserTest.

Uses only Python's hashlib, json and the `cryptography` package (OpenSSL), no code from this project. The key is the RFC 8032
section 7.1 test 1 key, so the public key is a published value. Ed25519 is deterministic, so the proof printed here must be
accepted by the server's parser byte for byte.

Run: python3 src/test/python/derive_dpop_vector.py
"""
import base64, hashlib, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

def b64(raw): return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
key = Ed25519PrivateKey.from_private_bytes(seed)
pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
x = b64(pub)
thumbprint = b64(hashlib.sha256(('{"crv":"Ed25519","kty":"OKP","x":"%s"}' % x).encode()).digest())
body = b'{"x":1}'
claims = {"jti": "6a1f0d52-6a02-4c1c-9f0e-3f1d9b8a0c11", "htm": "PUT", "htu": "https://etvg.test/v1/vault/slots",
          "iat": 1797200000, "nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          "ath": b64(hashlib.sha256(b"token").digest()), "cdg": b64(hashlib.sha256(body).digest())}
header = {"typ": "dpop+jwt", "alg": "EdDSA", "jwk": {"kty": "OKP", "crv": "Ed25519", "x": x}}
signing_input = b64(json.dumps(header, separators=(",", ":")).encode()) + "." + b64(json.dumps(claims, separators=(",", ":")).encode())
proof = signing_input + "." + b64(key.sign(signing_input.encode()))
print("x          =", x)
print("thumbprint =", thumbprint)
print("proof      =", proof)
