"""
Bagman Output Sanitizer

Apply to ALL agent outputs before sending to any channel.
Catches keys, secrets, seed phrases, and sensitive patterns.

Merged from:
- bagman-skill upstream (BIP-39, split-key, scan_file)
- polymarket-trading-skill additions (RPC URL, bearer token)
"""

import re
import os
from typing import List, Tuple, Callable, Union, Set
from pathlib import Path


class OutputSanitizer:
    """Sanitize agent outputs to prevent secret leakage."""

    # Load full BIP-39 wordlist (2048 words)
    _BIP39_WORDS: Set[str] = None

    @classmethod
    def _load_bip39_words(cls) -> Set[str]:
        if cls._BIP39_WORDS is not None:
            return cls._BIP39_WORDS

        wordlist_path = Path(__file__).parent / "bip39_wordlist.txt"
        if wordlist_path.exists():
            with open(wordlist_path) as f:
                cls._BIP39_WORDS = {line.strip().lower() for line in f if line.strip()}
        else:
            # Fallback to embedded subset if file missing
            cls._BIP39_WORDS = {
                'abandon', 'ability', 'able', 'about', 'above', 'absent', 'absorb',
                'abstract', 'absurd', 'abuse', 'access', 'accident', 'account', 'accuse',
                'achieve', 'acid', 'acoustic', 'acquire', 'across', 'act', 'action',
                'actor', 'actress', 'actual', 'adapt', 'add', 'addict', 'address',
                'zoo', 'zone', 'zero', 'zebra', 'youth', 'young', 'yellow', 'wrong',
                'write', 'wrist', 'wrestle', 'wreck', 'wrap', 'worth', 'world', 'word',
            }
        return cls._BIP39_WORDS

    SECRET_PATTERNS: List[Tuple[str, Union[str, Callable[[re.Match], str]]]] = [
        # Ethereum private keys (32 bytes = 64 hex chars, with 0x prefix)
        (r'0x[a-fA-F0-9]{64}(?![a-fA-F0-9])', '[PRIVATE_KEY_REDACTED]'),

        # Raw hex that looks like a private key (64 hex without 0x prefix, word boundary)
        (r'(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])', '[HEX_KEY_REDACTED]'),

        # Split key detection (32 hex chars that could be half a key)
        (r'(?<![a-fA-F0-9])[a-fA-F0-9]{32}(?![a-fA-F0-9])', '[PARTIAL_KEY_REDACTED]'),

        # Ethereum addresses (20 bytes = 40 hex chars) - truncate, don't hide
        (r'0x[a-fA-F0-9]{40}(?![a-fA-F0-9])', lambda m: f"{m.group()[:6]}...{m.group()[-4:]}"),

        # OpenAI keys (multiple formats)
        (r'sk-proj-[a-zA-Z0-9_-]{20,}', '[OPENAI_KEY_REDACTED]'),
        (r'sk-[a-zA-Z0-9]{32,}', '[OPENAI_KEY_REDACTED]'),

        # Anthropic keys
        (r'sk-ant-api\d{2}-[a-zA-Z0-9\-_]{40,}', '[ANTHROPIC_KEY_REDACTED]'),

        # Groq keys
        (r'gsk_[a-zA-Z0-9]{20,}', '[GROQ_KEY_REDACTED]'),

        # AWS Access Key ID
        (r'AKIA[0-9A-Z]{16}', '[AWS_ACCESS_KEY_REDACTED]'),

        # AWS Secret Key (require context to reduce false positives)
        (r'(?i)(?:aws|secret|key|credential)[_\s]*[:=]\s*["\']?([A-Za-z0-9/+=]{40})["\']?', '[AWS_SECRET_REDACTED]'),

        # GitHub tokens
        (r'ghp_[a-zA-Z0-9]{36}', '[GITHUB_PAT_REDACTED]'),
        (r'gho_[a-zA-Z0-9]{36}', '[GITHUB_OAUTH_REDACTED]'),
        (r'github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}', '[GITHUB_PAT_REDACTED]'),
        (r'ghr_[a-zA-Z0-9]{36}', '[GITHUB_REFRESH_REDACTED]'),

        # Google Cloud
        (r'AIza[0-9A-Za-z\-_]{35}', '[GOOGLE_API_KEY_REDACTED]'),

        # Slack tokens
        (r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9\-]*', '[SLACK_TOKEN_REDACTED]'),

        # Discord tokens (Bot and user)
        (r'[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27,}', '[DISCORD_TOKEN_REDACTED]'),

        # Telegram bot tokens (format: botid:secret)
        (r'\d{8,12}:[A-Za-z0-9_-]{30,}', '[TELEGRAM_TOKEN_REDACTED]'),

        # Generic API key patterns (with context)
        (r'(?i)(api[_-]?key|apikey|secret[_-]?key|auth[_-]?token)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})["\']?', r'\1=[REDACTED]'),

        # Private key in PEM format
        (r'-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----', '[PEM_PRIVATE_KEY_REDACTED]'),

        # JWT tokens (3 base64 parts)
        (r'eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*', '[JWT_TOKEN_REDACTED]'),

        # 1Password references
        (r'op://[A-Za-z0-9\-_/]+', '[1PASSWORD_REF]'),

        # Infura/Alchemy project IDs
        (r'(?i)(infura|alchemy)[_\s]*(?:project[_\s]*)?(?:id|key|secret)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})["\']?', r'\1=[REDACTED]'),

        # --- Polymarket additions ---

        # RPC URLs with embedded keys
        (r'(infura\.io|alchemy\.com|chainstack\.com)/[a-zA-Z0-9/v]+/[a-zA-Z0-9_-]{20,}', '[RPC_URL_REDACTED]'),

        # Venice/Brave/generic Bearer tokens in error messages
        (r'(?i)bearer\s+[a-zA-Z0-9_\-]{20,}', '[BEARER_TOKEN_REDACTED]'),
    ]

    @classmethod
    def sanitize(cls, text: str) -> str:
        """Remove potential secrets from text."""
        if not text:
            return text

        for pattern, replacement in cls.SECRET_PATTERNS:
            if callable(replacement):
                text = re.sub(pattern, replacement, text)
            else:
                text = re.sub(pattern, replacement, text)

        # Check for seed phrases (12 or 24 word sequences)
        text = cls._redact_seed_phrases(text)

        return text

    @classmethod
    def _redact_seed_phrases(cls, text: str) -> str:
        """Detect and redact potential BIP-39 seed phrases."""
        bip39_words = cls._load_bip39_words()
        words = text.split()

        if len(words) < 12:
            return text

        for length in [24, 12]:
            if len(words) < length:
                continue

            for i in range(len(words) - length + 1):
                sequence = words[i:i + length]
                cleaned = [w.strip('.,;:!?"\'-()[]{}').lower() for w in sequence]
                bip39_count = sum(1 for w in cleaned if w in bip39_words)

                if bip39_count >= length * 0.9:
                    original_sequence = ' '.join(words[i:i + length])
                    text = text.replace(original_sequence, f'[SEED_PHRASE_{length}_WORDS_REDACTED]')
                    return cls._redact_seed_phrases(text)

        return text

    @classmethod
    def contains_secret(cls, text: str) -> tuple:
        """Check if text likely contains a secret. Returns (bool, reason)."""
        if not text:
            return False, ""

        for pattern, _ in cls.SECRET_PATTERNS:
            match = re.search(pattern, text)
            if match:
                return True, f"Pattern match: {pattern[:40]}..."

        # Check for seed phrase
        bip39_words = cls._load_bip39_words()
        words = text.split()
        if len(words) >= 12:
            cleaned = [w.strip('.,;:!?"\'-()[]{}').lower() for w in words[:24]]
            bip39_count = sum(1 for w in cleaned if w in bip39_words)
            if bip39_count >= 10:
                return True, f"Potential seed phrase ({bip39_count} BIP-39 words)"

        return False, ""

    @classmethod
    def scan_file(cls, filepath: str) -> List[tuple]:
        """Scan a file for potential secrets. Returns list of (line_number, match, reason)."""
        findings = []
        try:
            with open(filepath, 'r', errors='ignore') as f:
                for i, line in enumerate(f, 1):
                    has_secret, reason = cls.contains_secret(line)
                    if has_secret:
                        findings.append((i, line.strip()[:80], reason))
        except Exception as e:
            findings.append((0, f"Error reading file: {e}", "error"))
        return findings
