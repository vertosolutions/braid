# Braid security audit

**Date:** 6 December 2026
**Target:** `braid` 0.1.0 → fixed in 0.2.0. All code in this repository: core cryptography, container format, relays, policy, sessions, SDK, REST API, browser GUI, CLI.
**Result:** 19 findings: 5 medium, 12 low, 2 informational. **All 19 fixed.** 108 tests pass and 1 is skipped on Windows. They include 27 new regression tests that replay each attack (the skipped one checks Unix file permissions).

> This is an internal review, done by reading the code, writing exploits and fuzzing. It is **not** a substitute for an independent cryptographic audit, and Braid is still an unaudited research prototype. The [pentest report](PENTEST_REPORT.md) covers the earlier adversarial testing.

## Summary

The cryptographic core held up well. No finding lets an attacker read encrypted data or forge a signature from someone else:
- strand combining
- transcript binding
- key commitment for key sections
- STREAM chunking
- downgrade protection
- signature modes

The most serious issue was a design gap. A **malicious sender** could make one signed object show different content to different recipients, because the data key itself wasn't committed (F-01).

The remaining findings were mostly in the layers built on top:
- **Relays:** a stranger could drain a recipient's key shares (F-02).
- **Policy store:** a revocation was lost on restart (F-03).
- **Local API:** non-ASCII file names hung the file endpoints (F-04); passphrase guessing could bypass the slowdown (F-05).
- **File handling:** on shared Unix machines the keystore and API token were readable by other local users (F-06).

## Scope and method

| Activity | Coverage |
|---|---|
| Manual review | All 18 Python modules (~3,700 lines) and the browser GUI (~830 lines), line by line, against a written threat model: network attacker, malicious sender, malicious co-recipient, compromised relay, other local users, hostile websites in the user's browser |
| Exploit probes | A proof-of-concept for every suspected issue, run against 0.1.0 before any fix. 17 confirmed; 2 more came from fuzzing and design review |
| Parser fuzzing | 2,800+ mutated inputs across object decryption, header inspection, SDK decryption, armor, public-key bundles, policies, sessions and local mode. No crashes outside Braid's own error types |
| API fuzzing | 600 random and malformed requests against every endpoint. Before the fix, 25 caused internal errors (F-19); after it, none |
| Live check | The GUI in a browser: unlock, encrypt and decrypt with a Cyrillic file name, signature verified |
| Regression | `tests/test_audit.py`: one test per finding that runs the original attack |

## Findings

| ID | Severity | Finding | Status |
|---|---|---|---|
| F-01 | Medium | Data key not committed: a signer can equivocate | Fixed |
| F-02 | Medium | Anyone can drain relay mailboxes and lock the recipient out | Fixed |
| F-03 | Medium | Policy store cannot reload after a revocation | Fixed |
| F-04 | Medium | Non-ASCII file names hang the file API | Fixed |
| F-06 | Medium | Keystore and API token readable by other local users (Unix) | Fixed |
| F-05 | Low | Passphrase guessing bypasses the slowdown | Fixed |
| F-07 | Low | Several passphrase entries multiply Argon2id cost per guess | Fixed |
| F-08 | Low | Hostile Argon2id salt crashes with a non-Braid error | Fixed |
| F-09 | Low | Received file names and types not sanitised | Fixed |
| F-10 | Low | No socket timeout and unlimited threads (slow-connection DoS) | Fixed |
| F-11 | Low | Hostile JSON (huge numbers, deep nesting) costs CPU or crashes | Fixed |
| F-12 | Low | Weak API tokens accepted | Fixed |
| F-13 | Low | Discovery file can point the browser or client at any URL | Fixed |
| F-14 | Low | CLI can overwrite or destroy a private key file | Fixed |
| F-16 | Low | Predictable temporary file names, non-exclusive create | Fixed |
| F-17 | Low | Device-key creation race can lose the key | Fixed |
| F-19 | Low | Wrongly typed API fields cause internal errors | Fixed |
| F-15 | Info | ECDSA signatures are malleable | Fixed |
| F-18 | Info | CLI shows signed objects without saying the signature wasn't checked | Fixed |

### F-01 Data key not committed: a signer can equivocate (Medium)

**Problem.** Each key section was protected by a key-commitment check, but the data key (DK) it carried was not committed to the object. AES-GCM-SIV and ChaCha20-Poly1305 are not key-committing. Published techniques ("invisible salamanders"; Schmieg 2023 for AES-GCM-SIV) build one ciphertext that decrypts validly, to different content, under two keys.

The signature covers the header and records but not the key section, so a malicious sender could:
- in a multi-recipient object, wrap DK₁ for Alice and DK₂ for Bob, so each sees a different, validly signed document;
- or later give a judge a key section with a different DK than the recipient got.

Either way, non-repudiation is broken.

**Fix.** Object format version 2 stores `commit = HMAC-SHA-256(DK, "braid-v1 dk-commit" ‖ object_id)` in the signed core, which is also bound into every key-section transcript. Every recovered DK is checked against it before any record is decrypted. In multi-recipient objects, an entry with a different key counts as a miss, so a junk entry can't block a genuine one.

**Compatibility.** Version-1 objects are still readable only where equivocation is impossible: unsigned, single, local-mode objects (your own locked files). The keystore upgrades old files automatically on unlock. All other version-1 objects must be re-encrypted.

### F-02 Anyone can drain relay mailboxes (Medium)

**Problem.** Relays delete key shares when they're collected, but `fetch` didn't check who was asking. The transfer id is in the key section and the recipient's device id is in their public key, so anyone who saw an object could collect every share first. The shares stayed sealed (no confidentiality loss), but the real recipient was locked out of a maximum-tier object for good.

**Fix.** A fetch now carries `HMAC(device↔relay key, transfer id ‖ recipient ‖ relay id)`. The relay checks it before releasing or deleting anything. A real network deployment still needs TLS between devices and relays.

### F-03 Policy store cannot reload after a revocation (Medium)

**Problem.** The store saved only the latest policy, and on restart checked it against the built-in "everything healthy" policy. A policy signed after an algorithm was revoked legitimately lacks that algorithm's signature, so it failed to load. An application that fell back to the default policy would silently roll back to trusting the revoked algorithm.

**Fix.** The whole chain of accepted policies is saved and replayed on load, so each link is checked against the policy before it, as when it was first accepted. Old single-policy files still load.

### F-04 Non-ASCII file names hang the file API (Medium)

**Problem.** File names went raw into the `Content-Disposition` header. HTTP headers are Latin-1, so a name like `отчёт.pdf` raised an error halfway through the response. The client received a broken reply and hung until it timed out. Encrypting or decrypting any file with a Cyrillic, Chinese, accented or emoji name failed.

**Fix.** Headers use RFC 6266/5987 encoding (`filename*=UTF-8''…` plus an ASCII fallback).

### F-06 Keystore and API token readable by other local users on Unix (Medium)

**Problem.** Files were created with the default permissions. On a shared Linux or macOS machine, other users could:
- copy `identity.id` and guess the passphrase offline;
- read `server.json`, take the API token, and use the running local API, which listens on 127.0.0.1 and so accepts any local user, to decrypt and sign as you while it's unlocked.

Windows profile folders are per-user, so Windows wasn't affected.

**Fix.** The new `braid/fsutil.py` makes keystore folders 0700 and key, token, policy and decrypted files 0600. Writes are atomic.

### Low and informational findings

- **F-05 Passphrase guessing bypassed the slowdown.** `/v1/passphrase` checked the passphrase with no slowdown, and parallel `/v1/unlock` calls each slept separately. All passphrase checks now go through one serialized, shared slowdown.
- **F-07 Argon2id amplification.** A multi-recipient object could carry up to 32 passphrase entries, each running a full Argon2id (up to 1 GiB) per guess. Objects now allow at most one, on both write and read.
- **F-08 Hostile Argon2id salt.** A salt shorter than 8 bytes escaped as `ValueError`, not a Braid error. Salt length (16–64) and Argon2id failures are now format errors.
- **F-09 Received metadata not sanitised.** Names and MIME types came straight from the sender: a non-string name crashed `decrypt_file`, and a right-to-left override (U+202E) made `invoice[RLO]fdp.exe` display as "invoiceexe.pdf". Received names are now sanitised again: path, control and bidirectional characters stripped; Windows device names (including `COM¹` and `CON .txt`) neutralised. Bad MIME types are dropped.
- **F-10 Slow-connection exhaustion.** The local server had no socket timeout and started a thread for every connection. Sockets now time out after 60 s, and concurrent requests are capped (16).
- **F-11 Hostile JSON.** Python before 3.11 parses huge integers in quadratic time: a 400,000-digit number in a decrypted JSON message took about 1 s, and the cost grows quadratically (around 25 s at 2 million digits). Deep nesting raised `RecursionError`. All untrusted JSON now goes through `safe_json_loads`, which limits number length (640 digits) and nesting depth (64) and rejects NaN and Infinity.
- **F-12 Weak API tokens.** `BRAID_API_TOKEN=1234` was accepted. Tokens must be at least 32 characters.
- **F-13 Discovery URL.** `braid gui` and `BraidClient.local()` trusted any URL in `server.json`, so they could open a look-alike passphrase page elsewhere. Only `http://127.0.0.1`, `localhost` and `[::1]` are accepted now.
- **F-14 CLI key overwrite.** `braid identity new --out alice.bundle` wrote the private key, then overwrote it with the public key; rerunning the command replaced an existing identity. Both are refused now.
- **F-15 ECDSA malleability.** Anyone could turn an ECDSA signature (r, s) into (r, n−s) and it still verified. That's not a forgery, but it changes object bytes, and a future wallet would care about transaction identity. Signers now produce only low-s canonical DER, and verifiers reject anything else.
- **F-16 Temporary files.** Output went to a predictable `name.part` opened without exclusive create, so a planted file or symlink could capture plaintext. Temporary files are now random, exclusive and owner-only.
- **F-17 Device key race.** Two processes creating the device key at once could each keep a different key, and files locked with the loser's key became unrecoverable. Creation is now exclusive.
- **F-18 CLI and unchecked signatures.** `braid open` without `--from` printed `"signed": true` with no hint that the signature wasn't checked. It now warns.
- **F-19 API type errors.** Values like `"passphrase": 5` caused internal errors (found by API fuzzing). Every request field is now type-checked and gets a clear 400.

## Accepted risks and open items

These are design limits or need work beyond a code fix:

- **No independent audit or formal proof.** The strand combiner follows the standard "concatenate into HKDF with a transcript" pattern, but has no machine-checked proof.
- **Signatures don't name the recipients.** A recipient can forward a signed object to someone else and it still verifies ("surreptitious forwarding"). That's what makes re-protection possible.
- **Metadata is visible:** recipient and sender fingerprints, relay names, sizes.
- **Pure-Python prototype:** Shamir arithmetic isn't constant-time, secrets can't be wiped from memory, and device binding uses DPAPI rather than a TPM.
- **Dependencies:**
  - HQC isn't a final standard yet, and its implementation in `pqcrypto` has had timing issues in the past.
  - `pqcrypto` is a small third-party binding that needs a supply-chain review.
  - No vulnerability database scan was run in this audit (it was done offline). Enable Dependabot or run `pip-audit`.
- **Runtime:** the development machine uses Python 3.10.3, which has known security fixes missing. Use Python 3.12 or newer. (F-11 is fixed in Braid regardless.)
- **Local API trust:** any process running as your user can read the token and use the API. That's inherent to a local API and documented.
- **Relays are an in-process model.** A networked relay service needs TLS, authentication and storage hardening.

## Changes users will notice

- **Object format version 2.** Unsigned local files from 0.1.0 still open, and keystores upgrade themselves on unlock. Other 0.1.0 objects must be re-encrypted.
- **Public keys exported by 0.1.0** may fail to verify because of the low-s rule (F-15). Export your key again and have contacts re-add it.
- **API requests with wrongly typed fields** now get a 400 instead of being loosely converted.

## Recommendations before real use

1. Commission an independent cryptographic audit and a formal model of the protocol (e.g. Tamarin or ProVerif).
2. Port the core to Rust with constant-time arithmetic and memory wiping, and use a TPM, Secure Enclave or HSM for device and custody keys.
3. Turn on dependency scanning (Dependabot, `pip-audit`) and pin dependency upper bounds for releases.
4. Run on Python 3.12 or newer.
5. Keep `tests/test_audit.py` and the fuzzers in CI.
