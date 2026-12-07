# Security policy

Braid is a **research prototype**. It has had an internal security audit ([SECURITY_AUDIT.md](SECURITY_AUDIT.md)) and adversarial testing ([PENTEST_REPORT.md](PENTEST_REPORT.md)), but no independent cryptographic audit. Don't use it to protect real secrets yet.

We still want to hear about every weakness you find.

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | Yes |
| 0.1.x | No: it has the issues fixed in the audit. Upgrade, and re-encrypt anything that isn't a local file |

## Reporting a vulnerability

**Please don't open a public issue for a security problem.**

Report it privately through GitHub instead:
1. Go to the [Security tab](https://github.com/vertosolutions/braid/security) of this repository.
2. Click **Report a vulnerability** ([direct link](https://github.com/vertosolutions/braid/security/advisories/new)).

Only the maintainers can see the report.

A useful report includes:
- what an attacker can do, and what they need first (a network position, a recipient's key, local access, and so on);
- the affected version or commit;
- steps or a script that reproduce it. A failing test in the style of `tests/test_audit.py` is ideal.

### What happens next

- We aim to acknowledge reports within 7 days and give an initial assessment within 30 days.
- We'll keep you updated while we work on a fix and agree a disclosure date with you. We plan for 90 days or less.
- With your permission, we'll credit you in the advisory and the release notes.

## Scope

**In scope:** everything in this repository:
- the cryptographic design and how it combines primitives
- the object format
- signatures and the assumption-health policy
- sessions and relays
- the SDK, REST API, browser app and command line

Examples:
- reading or altering protected data without the keys
- forging or stripping signatures
- downgrade attacks
- making different recipients see different content
- crashes or hangs triggered by untrusted input
- attacks on the local API from a website or another user on the same machine

**Out of scope:** known limits already listed in the [audit](SECURITY_AUDIT.md#accepted-risks-and-open-items). You're welcome to report a practical attack that goes beyond what the audit describes. The known limits are:
- visible metadata
- processes running as the same user using the local API
- recipients forwarding signed objects
- the in-process relay model
- the Python prototype not being constant-time

**Report elsewhere:** vulnerabilities in dependencies themselves (`cryptography`, `pqcrypto`) belong with those projects. Do tell us if Braid uses one in a way that makes it exploitable.

## Good-faith research

We won't take legal action against research that:
- follows this policy;
- uses only your own keys, data and machines;
- avoids harming other people;
- gives us reasonable time to fix the issue before you disclose it.
