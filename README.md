# End-to-End Encrypted Chat Retrofit

A two-person Python chat app where a relay server forwards messages between two clients. The original version sends everything in plaintext. The secure version adds a Diffie-Hellman key exchange between the two clients, then encrypts every message with AES-256-CBC and protects it with HMAC-SHA256. The relay server is the same in both versions and never sees a key or a readable message.

## Files

| File | What it does |
|---|---|
| `relay.py` | Relay server. Forwards frames between two clients and logs everything it sees to the console and `relay_log.txt`. Acts as our honest-but-curious server and socket logger. |
| `client_plain.py` | Original vulnerable client. Sends plaintext. |
| `client_secure.py` | Secure client. DH handshake, then encrypted and authenticated messages. |
| `crypto_utils.py` | DH math, key derivation, AES-256-CBC encryption, HMAC-SHA256 tagging and checking. |
| `dh_params.py` | The five DH parameter options and `GROUP_NUMBER`. |
| `framing.py` | Length-prefixed message framing over TCP, shared by both clients. |
| `demo_misuse.py` | Offline demos of IV reuse and tampering without HMAC. |

## Setup

Requires Python 3.9 or newer.

```bash
git clone https://github.com/<your-username>/secure-chat.git
cd secure-chat
pip install -r requirements.txt
```

Open `dh_params.py` and set `GROUP_NUMBER` to your group number. The parameter set used is `GROUP_NUMBER mod 5`.

Every command below uses three terminals, all in the project folder.

## Failure case: the original plaintext app

Terminal 1:
```bash
python relay.py
```

Terminal 2 and Terminal 3:
```bash
python client_plain.py
```

Type `Meet me at 8 PM.` in Terminal 2. It shows up in Terminal 3, and the relay prints it in readable form:

```
[23:56:06] A -> B  16 bytes
    as text: Meet me at 8 PM.
    as hex : 4d656574206d65206174203820504d2e
```

Anyone watching the traffic, including the relay, can read every message.

## Success case: the secure app

Stop everything with Ctrl+C, then:

Terminal 1:
```bash
python relay.py
```

Terminal 2 and Terminal 3:
```bash
python client_secure.py
```

Both clients run the DH exchange and print a key fingerprint. The two fingerprints should match. Send `Meet me at 8 PM.` again. It shows up correctly in Terminal 3, but the relay only sees random-looking bytes:

```
[23:55:52] A -> B  256 bytes        <- DH public value
[23:55:52] B -> A  256 bytes        <- DH public value
[23:55:54] A -> B  64 bytes         <- IV || ciphertext || HMAC tag
    as text: ..:Q.1.6...@z........G.7.@..Tu..}.@.?.......<.#...m..e/R8%..A"n.
```

## Optional: capturing with Wireshark

1. Start Wireshark and capture on the loopback interface (`Loopback: lo` on Linux, `Loopback` on macOS, the Npcap loopback adapter on Windows).
2. Use the display filter `tcp.port == 5000`.
3. Run either version, then right-click a packet and choose Follow > TCP Stream.

With `client_plain.py` the message is readable in the stream. With `client_secure.py` it is not.

## Misuse demos

```bash
python demo_misuse.py
```

This runs two offline demos:

1. **IV reuse.** Encrypting the same message twice with a fixed IV gives identical ciphertext, so an eavesdropper can tell when a message repeats. A fresh random IV fixes this.
2. **Tampering without HMAC.** Flipping one bit in the IV turns `Meet me at 8 PM.` into `Meet me at 9 PM.` and the receiver decrypts it with no error. With our HMAC check, the same tampered message gets rejected.

## How it works

**Diffie-Hellman (`client_secure.py`, `crypto_utils.py`).** Each client picks a private value `a` with `secrets.randbelow`, computes `A = g^a mod p` with Python's `pow`, and sends `A` through the relay. When it gets the peer's value `B`, it checks that `2 <= B <= p-2` and computes `B^a mod p`. Both clients get the same shared secret. The relay sees `A` and `B` but can't compute the secret without solving the discrete log problem.

**DH parameters (`dh_params.py`).** The five options are the standard RFC 7919 groups (ffdhe2048, 3072, 4096, 6144, 8192), all with `g = 2`. Larger groups take a couple of seconds longer to handshake.

**Key derivation.** The shared secret is hashed twice with SHA-256 using different labels:
```
enc_key = SHA256(shared_secret || "enc")
mac_key = SHA256(shared_secret || "mac")
```

**AES-256-CBC.** Each message gets a new 16-byte IV from `os.urandom`, is padded with PKCS7, and is encrypted with `enc_key` using the `cryptography` library.

**HMAC-SHA256.** The sender computes a tag over `IV || ciphertext` with `mac_key` (encrypt-then-MAC). The receiver recomputes it, compares with `hmac.compare_digest`, and only decrypts if it matches.

**Wire format.** Each frame is a 4-byte length followed by the payload. A chat message payload is:
```
IV (16 bytes) || ciphertext (multiple of 16 bytes) || HMAC tag (32 bytes)
```

## Limitations

The DH exchange is not authenticated, so an active man-in-the-middle could run a separate exchange with each client. This is out of scope for our passive attacker model. Comparing the printed key fingerprints out of band (for example, reading them to each other in person) would catch it.
