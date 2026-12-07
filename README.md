# Braid

**Encryption that doesn't bet on a single kind of maths.**

Most encryption today rests on one hard maths problem. If someone breaks it, with a quantum computer, a new algorithm or AI-assisted cryptanalysis, every message protected by it is exposed. Braid protects each message with several independent kinds of maths at once and braids their keys together. To read a message, an attacker has to break **all** of them.

> [!WARNING]
> **Braid is a research prototype and has not been independently audited.** Don't use it to protect real secrets yet. [SECURITY_AUDIT.md](SECURITY_AUDIT.md) and [PENTEST_REPORT.md](PENTEST_REPORT.md) list what was tested and what wasn't.

## What you can do with it

- **Encrypt text, JSON or any file** for yourself, for people in your contacts, or for anyone who knows a password, all in one encrypted item.
- **Sign what you send**, so recipients can check it came from you and wasn't changed.
- **Paste encrypted messages anywhere:** email, chat, a ticket. Braid finds the message even inside surrounding text.
- **Lock files on your own computer** with a password, optionally tied to this device.
- **Build it into your own apps** through the Python SDK, or from any language through the local REST API.

## How it works, in one picture

```
   classical (P-384) ──┐
   lattice (ML-KEM)  ──┤
   code-based (HQC)  ──┼──► braided key ──► unlocks your data key ──► AES-256 encrypts your data
   split across relays ┘
        strands              all of them are needed
```

Each **strand** is an independent way of agreeing on a secret:

| Strand | Based on | Status |
|---|---|---|
| Classical | Elliptic curves (ECDH P-384) | Used everywhere today; vulnerable to quantum computers |
| Lattice | ML-KEM-1024 (FIPS 203) | New post-quantum standard |
| Code-based | HQC-256 | Post-quantum, built on completely different maths from lattices |
| Relays | A secret split across independent servers (Shamir k-of-n) | No hard maths at all; safe unless k relays collude |

Braid combines the strands' secrets with a key-derivation function. Each strand on its own is useless to an attacker, and so is any incomplete set.

**Protection levels:**
- **standard:** classical + lattice. Small and fast, good for APIs.
- **high:** adds code-based. This is the default for new identities.
- **maximum:** adds the relay strand and a second cipher (ChaCha20 around AES).

The recipient decides their minimum level, and Braid never encrypts to them below it.

A signed **policy** can mark any algorithm as weakened or broken. Braid then stops using it and automatically moves up a level, and existing files can be re-protected without re-encrypting the data.

## Quick start

You need **Python 3.10 or newer**.

```powershell
git clone https://github.com/vertosolutions/braid.git
```

```powershell
cd braid
```

```powershell
python -m venv .venv; .\.venv\Scripts\pip install -e .
```

On macOS or Linux, run `source .venv/bin/activate && pip install -e .` instead. The commands below then work as plain `braid ...`.

### Open the app

```powershell
.\.venv\Scripts\braid gui
```

Braid opens in your browser at `http://127.0.0.1:8787`. It runs only on your computer, and nothing is sent anywhere.

1. **Create your identity:** pick a name and a passphrase. Your keys are saved in `~/.braid`, locked with that passphrase.
2. **Share your key:** open **My key**, download your public key and send it to a friend. Then tell them your fingerprint by phone or in person.
3. **Add contacts:** add their public key along with the fingerprint *they* read to you. Braid refuses the key if the fingerprint doesn't match, which stops anyone from swapping in a fake key.
4. **Encrypt:** type a message, paste JSON or drop files, choose who can open it, and press Encrypt.
5. **Decrypt:** paste a message or drop a `.brd` file. Braid tells you who sent it and whether the signature checks out.

The app locks itself after 15 minutes without use.

**If the page says it needs a link from your terminal:** each start of `braid gui` creates a new private link. Older links and bookmarks stop working. Run `braid gui` again; if Braid is already running, the command just reopens it. You can also paste the newest link from your terminal into the box on that page.

## Fast mode and normal mode

Every signed message uses one of two **signature modes**. Encryption is equally strong in both; only the signature that proves who sent it changes.

| | **Fast** | **Normal** (default) |
|---|---|---|
| Signed short message | about 9 KB | about 50 KB |
| Time to sign | a few milliseconds | about a second |
| Signature algorithms | ECDSA + ML-DSA | ECDSA + ML-DSA + SLH-DSA |
| Stays unforgeable if… | elliptic curves *or* lattices break | elliptic curves *and* lattices break |

Use **fast** for chat, API calls and anything frequent. Use **normal** for contracts, releases and long-term records. In normal mode the extra SLH-DSA signature relies only on hash functions, the most conservative assumption in cryptography.

How to choose:
- **In the app:** pick *Fast* or *Normal* under *Signature*.
- **In code:** pass `mode="fast"` or `mode="normal"`.
- **As a default:** run `braid gui --mode fast`.

Recipients who want the strongest guarantee can refuse fast-signed messages with `require_normal=True`. If a policy marks ECDSA or ML-DSA as broken, fast mode switches off and Braid signs in normal mode automatically.

## Python SDK

```python
from braid.sdk import Braid

b = Braid.open()                         # uses ~/.braid (or the BRAID_HOME folder)
b.create_identity("alice", "a long passphrase")   # first time only; later: b.unlock("...")

# add a friend: their public key file + the fingerprint they told you
b.add_contact("bob", open("bob.bundle", "rb").read(), fingerprint="a1b2 c3d4 ...")

msg = b.encrypt_text("Meet at 6", to=["bob"], mode="fast")   # pasteable text
b.encrypt_json({"api_key": "..."}, to=["bob"])                # normal mode by default
b.encrypt_file("report.pdf", to=["bob"], passphrase="share-pass")  # Bob OR the password

d = b.decrypt(msg)
print(d.text, d.sender, d.verified, d.mode)     # Meet at 6  alice  True  fast
b.decrypt_file("report.pdf.brd", "inbox/")      # restores the original file name safely
```

Running a service with its own key storage? Use `Braid.from_identity(identity, default_mode="fast")`.

## REST API (any language)

```powershell
.\.venv\Scripts\braid serve --port 8787
```

The server listens only on this computer, and every request needs the token it writes to `~/.braid/server.json`. To choose the token yourself, set `BRAID_API_TOKEN`.

```powershell
curl -s -H "Authorization: Bearer $env:BRAID_API_TOKEN" -H "Content-Type: application/json" -d '{"kind":"text","text":"hi","to":["bob"],"mode":"fast"}' http://127.0.0.1:8787/v1/encrypt
```

| Endpoint | What it does |
|---|---|
| `GET /v1/status` | Locked or unlocked, identity, default mode |
| `POST /v1/identity`, `/v1/unlock`, `/v1/lock`, `/v1/passphrase` | Manage your identity |
| `GET/POST/DELETE /v1/contacts` | Manage contacts |
| `POST /v1/encrypt`, `/v1/decrypt` | Text, JSON or bytes |
| `POST /v1/encrypt/file`, `/v1/decrypt/file` | Raw file bodies |

There is a ready-made Python client:

```python
from braid.client import BraidClient
c = BraidClient.local()
print(c.decrypt(c.encrypt_text("hi", mode="fast"))["text"])
```

> [!IMPORTANT]
> The API is built for one computer. Before exposing it to a network, put it behind TLS and proper access control.

## Command line

```powershell
.\.venv\Scripts\braid lock secret.pdf secret.pdf.brd
```

```powershell
.\.venv\Scripts\braid unlock secret.pdf.brd secret.pdf
```

```powershell
.\.venv\Scripts\braid identity new alice --out alice.id
```

```powershell
.\.venv\Scripts\braid seal --to bob.bundle --pin <bob's fingerprint> --sign-as alice.id --mode fast report.xlsx report.brd
```

```powershell
.\.venv\Scripts\braid open --as bob.id --from alice.bundle report.brd report.xlsx
```

Run `braid --help` for every command. `lock --device` ties a file to this computer; it works on Windows only for now.

## What has been tested

There are 109 automated tests: functional checks, an adversarial suite that attacks Braid the way a real attacker would, and a regression test for every issue found in the security audit. Every attack is stopped. Where it makes sense, each test also hands the attacker the missing piece to show the attack *would* work then, which proves the defence is doing the job.

Examples:
- An attacker who completely breaks any one or two kinds of maths still can't read high-tier messages.
- At maximum tier, breaking all three public-key strands *plus* corrupting two of five relays still isn't enough.
- Bit flips, truncation, reordering, splicing, downgrade attempts, forged keys, stripped or relabelled signatures, and hostile file names are all rejected.

Full results and known limits are in [PENTEST_REPORT.md](PENTEST_REPORT.md) and [SECURITY_AUDIT.md](SECURITY_AUDIT.md). Run the tests yourself:

```powershell
.\.venv\Scripts\pip install -e .[test]; .\.venv\Scripts\python -m pytest tests -q
```

## Known limits

- **Not independently audited.** The cryptographic building blocks are standard, but the way Braid combines them has no formal proof yet.
- **Big messages.** Post-quantum keys and signatures are large. A high-tier encrypted item adds about 16 KB, and a public key is about 62 KB.
- **Metadata is visible.** Braid hides what you say, not who you're talking to or how much.
- **HQC isn't a final standard yet**, so the file format may change.
- **Pure-Python prototype.** It isn't constant-time and can't wipe secrets from memory. A production version should move the core to Rust.

## Security

Found a vulnerability? Please report it privately. [SECURITY.md](SECURITY.md) explains how, and what's in scope.

Version 0.2.0 fixes all 19 issues from the [security audit](SECURITY_AUDIT.md). The most important fix stops a malicious sender from showing different recipients different content under one signature. If you used 0.1.0:
- **Your keystore** upgrades itself the next time you unlock it.
- **Locked local files** still open.
- **Anything you sent to other people** must be encrypted again.
- **Exported public keys:** export yours again and have your contacts re-add it.

## Roadmap

- [ ] A browser demo that runs entirely client-side
- [ ] A written format specification and formal protocol model
- [ ] A Rust core with hardware-backed keys (TPM, Secure Enclave, HSM)
- [ ] An independent cryptographic audit

## Project layout

| Path | Contents |
|---|---|
| `braid/container.py` | File format, key braiding, chunked encryption, re-protection |
| `braid/strands.py`, `braid/relay.py`, `braid/shamir.py` | The strands |
| `braid/signatures.py` | Hybrid signatures, fast and normal modes |
| `braid/identity.py`, `braid/policy.py` | Identities, public keys, the assumption-health policy |
| `braid/session.py` | Forward-secret message sessions |
| `braid/sdk.py`, `braid/server.py`, `braid/client.py` | SDK, REST API, API client |
| `braid/gui/` | The browser app |
| `braid/cli.py` | Command line |
| `braid/fsutil.py` | Owner-only, atomic file writes for keys and plaintext |
| `tests/` | Functional, adversarial, SDK/API, signature-mode and audit regression tests |

## License

[Apache License 2.0](LICENSE). Copyright 2026 Verto Solutions Group.
