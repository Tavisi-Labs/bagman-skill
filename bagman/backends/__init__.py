"""
Multi-backend secret manager for AI agents.

Supports:
- macOS Keychain (default on macOS, no setup required)
- 1Password CLI (op)
- Local encrypted file (age encryption)
- Environment variables (fallback)
"""

from .base import SecretBackend, SecretNotFoundError, BackendNotAvailableError
from .auto import get_backend, list_available_backends

__all__ = [
    'SecretBackend',
    'SecretNotFoundError',
    'BackendNotAvailableError',
    'get_backend',
    'list_available_backends',
]
