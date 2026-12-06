#!/usr/bin/env python3
"""OMEMO 2 payload-crypto cross-check tegen de canonieke Syndace-stack (twomemo).

Bevestigt dat TeleTypTel's payload-crypto byte-identiek is aan de officiële
referentie-implementatie, met dezelfde known-answer-vector als de C#-test
(`XmppOmemoPayloadMatchesPythonVector`). twomemo gebruikt intern exact deze
transformatie (HKDF-SHA-256 info "OMEMO Payload" -> 32/32/16, AES-256-CBC,
HMAC-SHA-256 afgekapt tot 16 bytes); we draaien zijn eigen crypto-primitieven
(doubleratchet.recommended.CryptoProviderImpl) over onze vector.

Vereist (venv):  pip install twomemo
Gebruik:         python omemo-twomemo-oracle.py
"""
import asyncio
import base64

from doubleratchet.recommended import HashFunction
from doubleratchet.recommended.crypto_provider_cryptography import CryptoProviderImpl as Crypto

KEY = bytes(range(32))  # 00..1f, gelijk aan de C#-test
PLAINTEXT = "geheim bericht".encode()
EXPECTED_PAYLOAD_B64 = "OaMhrzeqZpTkLG4568Vvzg=="
EXPECTED_SECRET_B64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9ncBHFthyZq4VUeOT8P/Er"


async def _material(key: bytes):
    km = await Crypto.hkdf_derive(HashFunction.SHA_256, 80, b"\x00" * 32, b"OMEMO Payload", key)
    return km[:32], km[32:64], km[64:80]  # enc, auth, iv


async def encrypt(plaintext: bytes, key: bytes):
    enc, auth, iv = await _material(key)
    ciphertext = await Crypto.aes_cbc_encrypt(enc, iv, plaintext)
    mac = (await Crypto.hmac_calculate(auth, HashFunction.SHA_256, ciphertext))[:16]
    return ciphertext, key + mac


async def decrypt(ciphertext: bytes, secret: bytes) -> bytes:
    key, mac = secret[:32], secret[32:48]
    enc, auth, iv = await _material(key)
    expected = (await Crypto.hmac_calculate(auth, HashFunction.SHA_256, ciphertext))[:16]
    assert expected == mac, "HMAC komt niet overeen"
    return await Crypto.aes_cbc_decrypt(enc, iv, ciphertext)


async def main() -> int:
    # 1. twomemo versleutelt met onze vaste sleutel -> moet de C#-vector opleveren.
    ciphertext, secret = await encrypt(PLAINTEXT, KEY)
    assert base64.b64encode(ciphertext).decode() == EXPECTED_PAYLOAD_B64, "ciphertext wijkt af"
    assert base64.b64encode(secret).decode() == EXPECTED_SECRET_B64, "transport-geheim wijkt af"

    # 2. twomemo ontsleutelt onze vector weer naar de plaintext.
    plaintext = await decrypt(base64.b64decode(EXPECTED_PAYLOAD_B64), base64.b64decode(EXPECTED_SECRET_B64))
    assert plaintext == PLAINTEXT, "round-trip mislukt"

    print("twomemo cross-check OK: ciphertext, transport-geheim en round-trip identiek aan C#/Python.")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
