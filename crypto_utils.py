"""Crypto for the secure client: DH, key derivation, AES-256-CBC, HMAC-SHA256.

Wire format of each chat message:
    IV (16 bytes) || ciphertext (multiple of 16 bytes) || HMAC tag (32 bytes)
"""

import hashlib
import hmac
import os
import secrets

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

IV_LEN = 16
TAG_LEN = 32


class IntegrityError(Exception):
    """Raised when a message's HMAC tag does not verify."""


# ---------- Diffie-Hellman ----------

def int_to_bytes(n: int, p: int) -> bytes:
    """Encode n as a fixed-length big-endian byte string (same length as p)."""
    return n.to_bytes((p.bit_length() + 7) // 8, "big")


def dh_generate(p: int, g: int):
    """Pick a private value a and return (a, A = g^a mod p)."""
    a = secrets.randbelow(p - 3) + 2  # 2 <= a <= p-2
    return a, pow(g, a, p)


def dh_shared_secret(peer_public: int, private: int, p: int) -> bytes:
    """Compute peer_public^private mod p after checking the peer's value."""
    if not (2 <= peer_public <= p - 2):
        raise ValueError("invalid DH public value from peer")
    return int_to_bytes(pow(peer_public, private, p), p)


# ---------- Key derivation ----------

def derive_keys(shared_secret: bytes):
    """Hash the shared secret twice with different labels to get two keys."""
    enc_key = hashlib.sha256(shared_secret + b"enc").digest()  # AES-256 key
    mac_key = hashlib.sha256(shared_secret + b"mac").digest()  # HMAC key
    return enc_key, mac_key


def fingerprint(enc_key: bytes, mac_key: bytes) -> str:
    """Short value both users can compare to confirm they got the same keys."""
    return hashlib.sha256(enc_key + mac_key).hexdigest()[:16]


# ---------- AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC) ----------

def encrypt(enc_key: bytes, mac_key: bytes, plaintext: bytes, iv: bytes = None) -> bytes:
    if iv is None:
        iv = os.urandom(IV_LEN)  # fresh random IV for every message

    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()

    encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()

    tag = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    return iv + ct + tag


def decrypt(enc_key: bytes, mac_key: bytes, data: bytes) -> bytes:
    if len(data) < IV_LEN + 16 + TAG_LEN:
        raise IntegrityError("message too short")

    iv, ct, tag = data[:IV_LEN], data[IV_LEN:-TAG_LEN], data[-TAG_LEN:]

    # Check the tag BEFORE decrypting, with a constant-time compare.
    expected = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise IntegrityError("HMAC check failed, message rejected")

    decryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()
