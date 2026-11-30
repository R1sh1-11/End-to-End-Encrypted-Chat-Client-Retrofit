"""Length-prefixed framing over TCP.

TCP is a byte stream, so each frame is sent as a 4-byte big-endian length
followed by the payload. Both the plaintext and secure versions use this.
"""

import struct

MAX_FRAME = 1 << 20  # 1 MiB, just a sanity limit


def send_frame(sock, data: bytes) -> None:
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(sock, n: int):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def recv_frame(sock):
    """Return the next frame's bytes, or None if the connection closed."""
    header = _recv_exact(sock, 4)
    if header is None:
        return None
    (length,) = struct.unpack(">I", header)
    if length > MAX_FRAME:
        raise ValueError("frame too large")
    return _recv_exact(sock, length)
