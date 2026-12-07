"""Exception hierarchy. Every failure Braid raises is a BraidError."""


class BraidError(Exception):
    """Base class for all Braid errors."""


class FormatError(BraidError):
    """Input is malformed: bad magic, bad lengths, unknown identifiers."""


class AuthenticationError(BraidError):
    """Integrity or key check failed. Deliberately uninformative."""

    def __init__(self, msg: str = "authentication failed"):
        super().__init__(msg)


class PolicyError(BraidError):
    """The operation violates the active assumption-health policy or tier rules."""


class SignatureError(BraidError):
    """A hybrid signature is missing, malformed, or invalid."""


class RelayError(BraidError):
    """The secret-shared strand could not gather enough shares."""
