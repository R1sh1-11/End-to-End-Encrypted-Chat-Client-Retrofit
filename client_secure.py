"""Secure chat client.

1. Runs a Diffie-Hellman exchange with the other client through the relay.
2. Hashes the shared secret into an AES key and an HMAC key.
3. Encrypts every message with AES-256-CBC and tags it with HMAC-SHA256.

The relay only ever sees the DH public values and IV || ciphertext || tag.
"""

import argparse
import socket
import sys
import threading

import crypto_utils as cu
from dh_params import get_params
from framing import recv_frame, send_frame


def handshake(sock):
    name, p, g = get_params()
    print(f"[DH] using {name} ({p.bit_length()}-bit prime), g = {g}")

    a, A = cu.dh_generate(p, g)          # a never leaves this machine
    send_frame(sock, cu.int_to_bytes(A, p))
    print("[DH] sent our public value, waiting for peer...")

    peer = recv_frame(sock)
    if peer is None:
        raise ConnectionError("peer disconnected during handshake")
    B = int.from_bytes(peer, "big")

    shared = cu.dh_shared_secret(B, a, p)
    enc_key, mac_key = cu.derive_keys(shared)
    print(f"[DH] shared secret established. key fingerprint: {cu.fingerprint(enc_key, mac_key)}")
    print("[DH] (both clients should show the same fingerprint)")
    return enc_key, mac_key


def receive_loop(sock, enc_key, mac_key):
    while True:
        data = recv_frame(sock)
        if data is None:
            print("\n[connection closed]")
            break
        try:
            msg = cu.decrypt(enc_key, mac_key, data).decode("utf-8", errors="replace")
            print(f"\rpeer: {msg}\nyou: ", end="", flush=True)
        except cu.IntegrityError as e:
            print(f"\r[!] {e}\nyou: ", end="", flush=True)


def main():
    ap = argparse.ArgumentParser(description="DH + AES-CBC + HMAC chat client")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5000)
    args = ap.parse_args()

    sock = socket.create_connection((args.host, args.port))
    print("[connected]")
    enc_key, mac_key = handshake(sock)
    print("[secure channel ready, type a message and press Enter]")

    threading.Thread(target=receive_loop, args=(sock, enc_key, mac_key), daemon=True).start()

    try:
        for line in sys.stdin if not sys.stdin.isatty() else iter(lambda: input("you: "), None):
            line = line.rstrip("\n")
            if line:
                send_frame(sock, cu.encrypt(enc_key, mac_key, line.encode("utf-8")))
    except (EOFError, KeyboardInterrupt, OSError):
        pass
    finally:
        sock.close()


if __name__ == "__main__":
    main()
