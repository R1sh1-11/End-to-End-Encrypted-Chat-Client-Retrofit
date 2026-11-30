"""Relay server.

Accepts two clients and forwards every frame from one to the other. It never
decrypts anything. It also logs every frame it forwards, which makes it our
"honest-but-curious" server and the socket logger for the failure-case demo.

The same relay is used for the plaintext and secure versions.
"""

import argparse
import socket
import threading
from datetime import datetime

from framing import recv_frame, send_frame

log_lock = threading.Lock()


def printable(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def log_frame(logfile, src, dst, data):
    stamp = datetime.now().strftime("%H:%M:%S")
    hex_str = data.hex()
    short_hex = hex_str if len(hex_str) <= 96 else hex_str[:96] + "..."
    short_txt = printable(data)
    if len(short_txt) > 64:
        short_txt = short_txt[:64] + "..."
    with log_lock:
        print(f"[{stamp}] {src} -> {dst}  {len(data)} bytes")
        print(f"    as text: {short_txt}")
        print(f"    as hex : {short_hex}")
        with open(logfile, "a") as f:
            f.write(f"[{stamp}] {src} -> {dst}  {len(data)} bytes\n")
            f.write(f"    as text: {printable(data)}\n")
            f.write(f"    as hex : {hex_str}\n")


def forward(src_sock, dst_sock, src, dst, logfile):
    try:
        while True:
            data = recv_frame(src_sock)
            if data is None:
                break
            log_frame(logfile, src, dst, data)
            send_frame(dst_sock, data)
    except OSError:
        pass
    finally:
        print(f"[relay] {src} disconnected, shutting down")
        for s in (src_sock, dst_sock):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()


def main():
    ap = argparse.ArgumentParser(description="Two-client chat relay")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--log", default="relay_log.txt")
    args = ap.parse_args()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(2)
    print(f"[relay] listening on {args.host}:{args.port}, logging to {args.log}")

    conn_a, addr_a = srv.accept()
    print(f"[relay] client A connected from {addr_a}")
    conn_b, addr_b = srv.accept()
    print(f"[relay] client B connected from {addr_b}")
    srv.close()

    t1 = threading.Thread(target=forward, args=(conn_a, conn_b, "A", "B", args.log))
    t2 = threading.Thread(target=forward, args=(conn_b, conn_a, "B", "A", args.log))
    t1.start()
    t2.start()
    t1.join()
    t2.join()


if __name__ == "__main__":
    main()
