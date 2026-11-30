# Encrypted Chat App

This is a simple two-person chat app written in Python. Two people connect to a server in the middle, and the server passes their messages back and forth.

The original version has a big problem: every message is sent as plain text. That means the server, or anyone watching the network, can read the whole conversation. We fixed that so that only the two people chatting can read the messages. The server still passes everything along, but all it sees is scrambled data.

## How we fixed it

**1. The two users agree on a secret key without ever sending it.**
When the chat starts, the two clients use a method called Diffie-Hellman. Each side picks a secret number it keeps to itself and sends the other side a value made from it. Each client then combines what it received with its own secret, and both end up with the same key. Someone watching sees the values being swapped, but they can't work out the key from them.

**2. Every message is locked before it leaves your computer.**
Messages are encrypted with AES using that shared key, so they only make sense to someone who has the key. Each message is also mixed with a fresh random value, so sending the same message twice never looks the same.

**3. Every message gets a seal to show it hasn't been changed.**
Each message carries a tag made with HMAC. When a message arrives, the receiver checks the tag first. If anything about the message was changed on the way, the check fails and the message is thrown out.

## What's in this repo

| File | What it is |
|---|---|
| `relay.py` | The server in the middle. It passes messages along and prints everything it sees, so you can watch what an eavesdropper would see. |
| `client_plain.py` | The original chat client. No protection. |
| `client_secure.py` | Our fixed chat client. |
| `crypto_utils.py` | The code for the key exchange, encryption and message tags. |
| `dh_params.py` | The settings for the key exchange, chosen from our group number. |
| `framing.py` | A small helper that sends and receives messages. |
| `demo_misuse.py` | A short demo of what goes wrong if the encryption is used badly. |

## Setup

You need Python 3.9 or newer. On Mac or Linux, use `python3` and `pip3` if `python` doesn't work.

```bash
git clone https://github.com/R1sh1-11/End-to-End-Encrypted-Chat-Client-Retrofit
cd End-to-End-Encrypted-Chat-Client-Retrofit
pip install -r requirements.txt
```

You'll need **three terminal windows**, all opened in the `End-to-End-Encrypted-Chat-Client-Retrofit` folder. One runs the server and the other two are the two people chatting.

The server only takes two people per run. To switch from one demo to the other, press Ctrl+C in all three windows and start the server again first.

## Demo 1: the original app (anyone can read it)

Terminal 1:
```bash
python relay.py
```

Terminal 2:
```bash
python client_plain.py
```

Terminal 3:
```bash
python client_plain.py
```

Type `Meet me at 8 PM.` in Terminal 2. It shows up in Terminal 3, and the server window prints the message plain as day:

```
A -> B  16 bytes
    as text: Meet me at 8 PM.
```

Anyone who can see the traffic can read the message, and they don't need access to either computer to do it.

## Demo 2: our fixed app (only the two users can read it)

Terminal 1:
```bash
python relay.py
```

Terminal 2:
```bash
python client_secure.py
```

Terminal 3:
```bash
python client_secure.py
```

When both clients connect, they set up their shared key automatically. Each one prints a **key fingerprint**, and the two should match. That's how you know both sides ended up with the same key.

Now send `Meet me at 8 PM.` again. It still shows up normally in Terminal 3, but the server window only shows scrambled data:

```
A -> B  64 bytes
    as text: ..I..!...B...'8.....K...%.~...U..S...En...0i...&......$W...k.n-.
```

The first two messages the server sees are the key exchange values. Everything after that is an encrypted chat message.

## Demo 3: what happens if the encryption is used wrong

```bash
python demo_misuse.py
```

This runs on its own and doesn't need the server. It shows two mistakes:

- **Reusing the random value.** If the same message is encrypted twice without a fresh random value, it comes out exactly the same both times. An eavesdropper can't read it, but they can tell you sent the same thing again.
- **Skipping the tag check.** We change one tiny piece of an encrypted message so that "Meet me at 8 PM." turns into "Meet me at 9 PM." Without the tag check, the receiver accepts the fake message and doesn't notice. With our tag check, the message gets caught and rejected.

## Watching with Wireshark (optional)

If you'd rather see the traffic in a real packet sniffer:

1. Open Wireshark and capture on the loopback interface.
2. Type `tcp.port == 5000` in the filter bar.
3. Run either demo, then right-click a packet and pick **Follow > TCP Stream**.

With the original app, you can read the messages. With our app, you can't.

## What this doesn't protect against

Our fix is built to stop someone who is **watching** the traffic. It doesn't stop someone who can **change** the traffic as it passes through. That kind of attacker could pretend to be each user to the other one during the key exchange. That's called a man-in-the-middle attack, and it's outside the scope of this project. One simple way to catch it would be for the two users to compare their key fingerprints in person or over the phone.

The server can also still see when messages are sent and roughly how long they are, just not what they say.
