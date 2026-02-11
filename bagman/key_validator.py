"""
ETH Key Validator — format, checksum, and curve order validation.

Pure stdlib except for optional eth_account for address derivation.
"""

import re
from typing import Tuple


# secp256k1 curve order
SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


class KeyValidator:
    """Validate and normalize Ethereum private keys."""

    @classmethod
    def validate_eth_key(cls, key: str) -> Tuple[bool, str]:
        """
        Validate ETH private key format.

        Returns:
            (valid, reason) — True/"OK" if valid, False/reason if not.

        Checks:
            1. Must be a hex string
            2. Must be exactly 32 bytes (64 hex chars, optionally with 0x prefix)
            3. Must be non-zero
            4. Must be less than secp256k1 curve order
        """
        if not key or not isinstance(key, str):
            return False, "Key is empty or not a string"

        # Strip whitespace
        key = key.strip()

        # Remove 0x prefix for validation
        hex_part = key[2:] if key.startswith("0x") or key.startswith("0X") else key

        # Must be hex
        if not re.match(r'^[a-fA-F0-9]+$', hex_part):
            return False, "Key contains non-hex characters"

        # Must be exactly 64 hex chars (32 bytes)
        if len(hex_part) != 64:
            return False, f"Key is {len(hex_part)} hex chars, expected 64 (32 bytes)"

        # Convert to int for range checks
        key_int = int(hex_part, 16)

        # Must not be zero
        if key_int == 0:
            return False, "Key is zero"

        # Must be less than secp256k1 curve order
        if key_int >= SECP256K1_ORDER:
            return False, "Key exceeds secp256k1 curve order"

        return True, "OK"

    @classmethod
    def normalize_key(cls, key: str) -> str:
        """
        Normalize key: ensure 0x prefix, lowercase hex.

        Args:
            key: Raw key string (with or without 0x prefix)

        Returns:
            Normalized key string with 0x prefix, lowercase hex.

        Raises:
            ValueError if key is not valid hex.
        """
        key = key.strip()
        hex_part = key[2:] if key.startswith("0x") or key.startswith("0X") else key

        if not re.match(r'^[a-fA-F0-9]{64}$', hex_part):
            raise ValueError(f"Cannot normalize: not a valid 64-char hex string")

        return "0x" + hex_part.lower()

    @classmethod
    def derive_address(cls, key: str) -> str:
        """
        Derive ETH address from private key.

        Requires eth_account package. Returns checksummed address.

        Raises:
            ImportError if eth_account is not installed.
            ValueError if key is invalid.
        """
        valid, reason = cls.validate_eth_key(key)
        if not valid:
            raise ValueError(f"Invalid key: {reason}")

        key = cls.normalize_key(key)

        from eth_account import Account
        account = Account.from_key(key)
        return account.address
