"""Exception hierarchy for CLM automation."""


class ClmError(Exception):
    """Base class for all CLM errors."""


class ConfigError(ClmError):
    """Raised when configuration is missing or invalid."""


class AcmeError(ClmError):
    """Raised when the ACME server returns an error or the protocol fails."""

    def __init__(self, message, *, problem=None, status=None):
        super().__init__(message)
        # ``problem`` is the RFC 7807 problem document returned by the CA.
        self.problem = problem or {}
        self.status = status


class ChallengeError(ClmError):
    """Raised when a challenge cannot be provisioned or is not validated."""


class InstallError(ClmError):
    """Raised when a certificate cannot be installed to a target store."""


class DeployHookError(ClmError):
    """Raised when a post-install deploy hook fails."""
