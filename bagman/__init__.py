"""Bagman — unified secret management, input validation, and output sanitization for AI agents."""

from bagman.secret_manager import get_secret, set_secret, delete_secret, list_secrets
from bagman.sanitizer import OutputSanitizer
from bagman.validator import InputValidator, ThreatLevel, ValidationResult
from bagman.key_validator import KeyValidator
from bagman.web_sanitizer import (
    WebContentSanitizer, SanitizationResult, SanitizationPolicy,
    Finding, FindingCategory, FindingAction,
)

# Signing modules require eth_account — import lazily to avoid breaking
# environments where eth_account is not installed.
try:
    from bagman.signing_client import SigningClient, SigningClientError
    from bagman.signing_proxy import SigningProxy
except ImportError:
    SigningClient = None
    SigningClientError = None
    SigningProxy = None

__all__ = [
    "get_secret",
    "set_secret",
    "delete_secret",
    "list_secrets",
    "OutputSanitizer",
    "InputValidator",
    "ThreatLevel",
    "ValidationResult",
    "KeyValidator",
    "WebContentSanitizer",
    "SanitizationResult",
    "SanitizationPolicy",
    "Finding",
    "FindingCategory",
    "FindingAction",
    "SigningClient",
    "SigningClientError",
    "SigningProxy",
]
