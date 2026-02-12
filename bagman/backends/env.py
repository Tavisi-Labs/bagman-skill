"""
Environment variable backend.

Fallback backend that reads from environment variables.
Useful for CI/CD and containerized environments.

Secrets should be prefixed with BAGMAN_ (e.g., BAGMAN_MY_SECRET).
Also supports legacy env var names for gradual migration.
"""

import os
from typing import Optional, List

from .base import SecretBackend, SecretNotFoundError


class EnvBackend(SecretBackend):
    """
    Environment variable backend.

    Reads secrets from environment variables with BAGMAN_ prefix.
    Falls back to legacy env var names for common keys.
    Example: BAGMAN_TRADING_BOT_KEY -> get("trading-bot-key")
    """

    name = "env"
    prefix = "BAGMAN_"

    # Legacy env var mapping for gradual migration from raw env vars.
    # bagman key name -> existing env var name (without BAGMAN_ prefix).
    LEGACY_KEY_MAP = {
        "polyclaw-private-key": "POLYCLAW_PRIVATE_KEY",
        "bot-private-key": "BOT_PRIVATE_KEY",
        "chainstack-node": "CHAINSTACK_NODE",
        "venice-api-key": "VENICE_API_KEY",
        "brave-api-key": "BRAVE_API_KEY",
        "simmer-api-key": "SIMMER_API_KEY",
        "vercel-token": "VERCEL_TOKEN",
        "kalshi-api-key": "KALSHI_API_KEY_ID",
        "kalshi-private-key": "KALSHI_PRIVATE_KEY",
    }

    @classmethod
    def is_available(cls) -> bool:
        """Always available."""
        return True

    def _env_key(self, key: str) -> str:
        """Convert key to environment variable name."""
        env_name = key.upper().replace("-", "_").replace(" ", "_")
        return f"{self.prefix}{env_name}"

    def get(self, key: str) -> str:
        """Retrieve secret from environment. Tries BAGMAN_ prefix, then legacy mapping."""
        # Try BAGMAN_ prefixed var first
        env_key = self._env_key(key)
        value = os.environ.get(env_key)
        if value is not None:
            return value

        # Try legacy env var mapping
        legacy_var = self.LEGACY_KEY_MAP.get(key)
        if legacy_var:
            value = os.environ.get(legacy_var)
            if value is not None:
                return value

        raise SecretNotFoundError(
            f"Secret '{key}' not found in environment. "
            f"Set {env_key} or {legacy_var or 'N/A'} to use this secret."
        )

    def set(self, key: str, value: str, metadata: Optional[dict] = None) -> None:
        """
        'Store' secret in environment.

        Note: This only sets it for the current process.
        For persistence, export in shell or use another backend.
        """
        env_key = self._env_key(key)
        os.environ[env_key] = value

    def delete(self, key: str) -> None:
        """Remove secret from environment."""
        env_key = self._env_key(key)
        if env_key in os.environ:
            del os.environ[env_key]
        else:
            raise SecretNotFoundError(f"Secret '{key}' not found in environment")

    def list(self) -> List[str]:
        """List all BAGMAN_ prefixed environment variables."""
        keys = []
        for env_key in os.environ:
            if env_key.startswith(self.prefix):
                key = env_key[len(self.prefix):].lower().replace("_", "-")
                keys.append(key)
        return keys
