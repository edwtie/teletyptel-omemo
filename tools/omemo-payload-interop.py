#!/usr/bin/env python3
"""OMEMO 2 payload-crypto - onafhankelijke Python-referentie (XEP-0384 S4.4).

Dit is het interop-ijkpunt voor de C#/PHP payload-crypto van TeleTypTel. Omdat
de IV uit de sleutel wordt afgeleid, is de versleuteling deterministisch: voor
dezelfde sleutel + plaintext MOET elke correcte implementatie exact dezelfde
ciphertext en hetzelfde transport-geheim opleveren. Daarmee is dit een
known-answer-test tussen implementaties.

Vereist:  pip install cryptography

Transformatie (per bericht):
  - verse 32-byte content-sleutel K
  - HKDF-SHA-256(IKM=K, salt=32 nul-bytes, info="OMEMO Payload", L=80)
      -> 32-byte AES-256-sleutel || 32-byte HMAC-sleutel || 16-byte IV
  - AES-256-CBC (PKCS7) over de plaintext; IV afgeleid, niet verstuurd
  - HMAC-SHA-256 over de ciphertext, afgekapt tot 16 bytes (encrypt-then-MAC)
  - transport-geheim = K || HMAC  (48 bytes)

Gebruik:
  omemo-payload-interop.py selftest
  omemo-payload-interop.py encrypt <key_hex> <tekst>
  omemo-payload-interop.py decrypt <ciphertext_b64> <secret_b64>
"""
import base64
import hashlib
import hmac
import sys

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO = b"OMEMO Payload"
MAC_LEN = 16
FIXED_KEY = bytes(range(32))  # 00..1f, gelijk aan de C#-test


def _material(key: bytes):
    out = HKDF(algorithm=SHA256(), length=80, salt=bytes(32), info=INFO).derive(key)
    return out[0:32], out[32:64], out[64:80]  # enc, auth, iv


def encrypt(plaintext: bytes, key: bytes):
    enc, auth, iv = _material(key)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    cipher = Cipher(algorithms.AES(enc), modes.CBC(iv)).encryptor()
    ct = cipher.update(padded) + cipher.finalize()
    mac = hmac.new(auth, ct, hashlib.sha256).digest()[:MAC_LEN]
    return base64.b64encode(ct).decode(), base64.b64encode(key + mac).decode()


def decrypt(ct_b64: str, secret_b64: str) -> bytes:
    ct = base64.b64decode(ct_b64)
    secret = base64.b64decode(secret_b64)
    if len(secret) != 48:
        raise ValueError("transport-geheim moet 48 bytes zijn (sleutel + HMAC)")
    key, mac = secret[:32], secret[32:48]
    enc, auth, iv = _material(key)
    expected = hmac.new(auth, ct, hashlib.sha256).digest()[:MAC_LEN]
    if not hmac.compare_digest(expected, mac):
        raise ValueError("HMAC komt niet overeen")
    cipher = Cipher(algorithms.AES(enc), modes.CBC(iv)).decryptor()
    padded = cipher.update(ct) + cipher.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def selftest():
    msg = "geheim bericht".encode()
    ct, secret = encrypt(msg, FIXED_KEY)
    assert decrypt(ct, secret) == msg, "round-trip mislukt"
    print("payload_b64 =", ct)
    print("secret_b64  =", secret)
    print("selftest OK")


def main(argv):
    if len(argv) >= 2 and argv[1] == "selftest":
        selftest()
    elif len(argv) == 4 and argv[1] == "encrypt":
        ct, secret = encrypt(argv[3].encode(), bytes.fromhex(argv[2]))
        print(ct)
        print(secret)
    elif len(argv) == 4 and argv[1] == "decrypt":
        print(decrypt(argv[2], argv[3]).decode())
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
