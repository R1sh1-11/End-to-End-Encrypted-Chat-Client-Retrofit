"""Original (vulnerable) chat client. Sends messages as plaintext."""

import argparse
import socket
import sys
import threading

from framing import recv_frame, send_frame


def receive_loop(sock):
    while True:
        data = recv_frame(sock)
        if data is None:
            print("\n[connection closed]")
            break
        print(f"\rpeer: {data.decode('utf-8', errors='replace')}\nyou: ", end="", flush=True)


def main():
    ap = argparse.ArgumentParser(description="Plaintext chat client")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5000)
    args = ap.parse_args()

    sock = socket.create_connection((args.host, args.port))
    print("[connected, messages are sent in PLAINTEXT]")
    threading.Thread(target=receive_loop, args=(sock,), daemon=True).start()

    try:
        for line in sys.stdin if not sys.stdin.isatty() else iter(lambda: input("you: "), None):
            line = line.rstrip("\n")
            if line:
                send_frame(sock, line.encode("utf-8"))
    except (EOFError, KeyboardInterrupt, OSError):
        pass
    finally:
        sock.close()


if __name__ == "__main__":
    main()
