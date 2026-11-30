"""Offline misuse demos (no network needed).

1. IV reuse: the same message encrypted twice with a fixed IV gives the same
   ciphertext, so an eavesdropper can tell when a message repeats.
2. Bit flipping without HMAC: flipping one bit in the IV changes the first
   block of the decrypted message in a controlled way. With HMAC, the
   receiver catches the change and drops the message.
"""

import os

import crypto_utils as cu

MSG = b"Meet me at 8 PM."


def section(title):
    print("\n" + "=" * 60)
    print(title)
    print("=" * 60)


def demo_iv_reuse(enc_key, mac_key):
    section("Demo 1: IV reuse")

    fixed_iv = b"\x00" * 16
    c1 = cu.encrypt(enc_key, mac_key, MSG, iv=fixed_iv)
    c2 = cu.encrypt(enc_key, mac_key, MSG, iv=fixed_iv)
    print("WRONG: same IV both times")
    print("  ct1:", c1[16:-32].hex())
    print("  ct2:", c2[16:-32].hex())
    print("  identical?", c1[16:-32] == c2[16:-32], "<- attacker learns the message repeated")

    c3 = cu.encrypt(enc_key, mac_key, MSG)
    c4 = cu.encrypt(enc_key, mac_key, MSG)
    print("\nRIGHT: fresh random IV each time")
    print("  ct1:", c3[16:-32].hex())
    print("  ct2:", c4[16:-32].hex())
    print("  identical?", c3[16:-32] == c4[16:-32])


def decrypt_without_hmac(enc_key, data):
    """What the receiver would do if we skipped the HMAC check."""
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    iv, ct = data[:16], data[16:-32]
    d = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    padded = d.update(ct) + d.finalize()
    u = padding.PKCS7(128).unpadder()
    return u.update(padded) + u.finalize()


def demo_bit_flip(enc_key, mac_key):
    section("Demo 2: tampering with the IV")

    data = bytearray(cu.encrypt(enc_key, mac_key, MSG))
    pos = MSG.index(b"8")
    # XOR the IV byte so the decrypted '8' turns into '9'
    data[pos] ^= ord("8") ^ ord("9")
    tampered = bytes(data)

    print("original message:", MSG.decode())
    print("\nWithout HMAC check, receiver decrypts:")
    print("  ", decrypt_without_hmac(enc_key, tampered).decode(), "<- changed, and no error")

    print("\nWith HMAC check (our design):")
    try:
        cu.decrypt(enc_key, mac_key, tampered)
        print("   accepted (this should not happen)")
    except cu.IntegrityError as e:
        print("  ", e)


def main():
    enc_key, mac_key = os.urandom(32), os.urandom(32)
    demo_iv_reuse(enc_key, mac_key)
    demo_bit_flip(enc_key, mac_key)


if __name__ == "__main__":
    main()
