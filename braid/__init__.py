"""Braid: hybrid, policy-governed encryption built only from standard primitives.

Prototype. Not audited. Do not protect real secrets with it yet.
"""
from .container import (AsLocal, AsRecipient, OpenResult, ToLocal, ToRecipient, inspect, lock,
                        open_, open_stream, rewrap, seal, seal_stream, unlock)
from .errors import (AuthenticationError, BraidError, FormatError, PolicyError, RelayError,
                     SignatureError)
from .identity import Identity, PublicBundle
from .policy import Policy, PolicyAuthority, PolicyStore
from .relay import Relay, RelayNetwork
from .session import Session

__version__ = "0.2.0"
__all__ = [
    "AsLocal", "AsRecipient", "OpenResult", "ToLocal", "ToRecipient", "inspect", "lock", "open_",
    "open_stream", "rewrap", "seal", "seal_stream", "unlock", "AuthenticationError", "BraidError",
    "FormatError", "PolicyError", "RelayError", "SignatureError", "Identity", "PublicBundle",
    "Policy", "PolicyAuthority", "PolicyStore", "Relay", "RelayNetwork", "Session",
]
