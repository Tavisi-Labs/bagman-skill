"""
Unified Secret Manager for AI Agents

Auto-detects and uses the best available backend:
1. macOS Keychain (native, no setup on macOS)
2. 1Password CLI (rich metadata, best UX)
3. Local encrypted file (age encryption)
4. Environment variables (fallback)

Usage:
    from bagman import get_secret, get_session_key

    # Simple secret retrieval
    api_key = get_secret("openai-key")

    # Session credential with metadata
    creds = get_session_key("trading-bot")
    if creds.is_expired():
        raise ValueError("Session expired")
"""

from typing import Optional
from bagman.backends import get_backend, list_available_backends, SecretNotFoundError
from bagman.backends.base import SessionCredential


# Global backend instance (lazy init)
_backend = None


def _get_backend():
    global _backend
    if _backend is None:
        _backend = get_backend()
    return _backend


def get_secret(key: str, backend: Optional[str] = None) -> str:
    """
    Retrieve a secret by key.

    Args:
        key: Secret name (e.g., "trading-bot-key", "openai-api")
        backend: Force specific backend, or None for auto-detect

    Returns:
        Secret value

    Raises:
        SecretNotFoundError if not found
    """
    if backend:
        return get_backend(backend).get(key)
    return _get_backend().get(key)


def get_session_key(key: str, backend: Optional[str] = None) -> SessionCredential:
    """
    Retrieve a session credential with metadata.

    Returns a SessionCredential object with:
    - key: The actual secret value
    - expires: Optional expiration datetime
    - spending_cap: Optional spending limit string
    - allowed_contracts: Optional list of allowed contract addresses
    - backend: Which backend provided this credential
    """
    if backend:
        return get_backend(backend).get_session_credential(key)
    return _get_backend().get_session_credential(key)


def set_secret(key: str, value: str, backend: Optional[str] = None, **metadata) -> None:
    """
    Store a secret.

    Args:
        key: Secret name
        value: Secret value
        backend: Force specific backend, or None for auto-detect
        **metadata: Additional metadata (expires, spending_cap, allowed_contracts)
    """
    if backend:
        get_backend(backend).set(key, value, metadata if metadata else None)
    else:
        _get_backend().set(key, value, metadata if metadata else None)


def delete_secret(key: str, backend: Optional[str] = None) -> None:
    """Delete a secret."""
    if backend:
        get_backend(backend).delete(key)
    else:
        _get_backend().delete(key)


def list_secrets(backend: Optional[str] = None) -> list:
    """List all secret keys (not values)."""
    if backend:
        return get_backend(backend).list()
    return _get_backend().list()
