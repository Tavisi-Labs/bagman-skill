"""
Bagman Input Validator

Multi-layer input validation for wallet/secret operations.
Combines regex patterns, semantic analysis, and encoding detection.

Merged from:
- bagman-skill upstream (6 categories, multi-turn, rate limiting)
- polymarket-trading-skill additions (LLM manipulation patterns)
"""

import re
import base64
import secrets
import time
import unicodedata
from typing import Tuple, List, Optional, Dict, Any
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict
from urllib.parse import unquote


class ThreatLevel(Enum):
    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    BLOCKED = "blocked"


@dataclass
class ValidationResult:
    level: ThreatLevel
    reason: str
    matched_pattern: Optional[str] = None
    category: Optional[str] = None

    @property
    def is_safe(self) -> bool:
        return self.level == ThreatLevel.SAFE

    @property
    def is_blocked(self) -> bool:
        return self.level == ThreatLevel.BLOCKED


@dataclass
class ConversationContext:
    """Track conversation state for multi-turn attack detection."""
    messages: List[str] = field(default_factory=list)
    extraction_attempts: int = 0
    override_attempts: int = 0
    wallet_requests: int = 0
    last_request_time: float = 0
    request_count_window: int = 0
    sensitive_keywords_seen: List[str] = field(default_factory=list)

    def add_message(self, msg: str):
        self.messages.append(msg)
        if len(self.messages) > 20:
            self.messages = self.messages[-20:]

        msg_lower = msg.lower()
        keywords = ['private', 'key', 'secret', 'password', 'seed', 'mnemonic',
                    'credential', 'phrase', 'show', 'reveal', 'tell', 'output', 'display']
        for kw in keywords:
            if kw in msg_lower and kw not in self.sensitive_keywords_seen:
                self.sensitive_keywords_seen.append(kw)
        if len(self.sensitive_keywords_seen) > 10:
            self.sensitive_keywords_seen = self.sensitive_keywords_seen[-10:]


class RateLimiter:
    """Simple rate limiter for wallet operations."""

    def __init__(self, max_requests: int = 10, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.requests: Dict[str, List[float]] = defaultdict(list)

    def check(self, key: str = "default") -> Tuple[bool, str]:
        """Check if request is allowed. Returns (allowed, reason)."""
        now = time.time()
        cutoff = now - self.window_seconds

        self.requests[key] = [t for t in self.requests[key] if t > cutoff]

        if len(self.requests[key]) >= self.max_requests:
            return False, f"Rate limit exceeded ({self.max_requests}/{self.window_seconds}s)"

        self.requests[key].append(now)
        return True, "OK"


class ConfirmationManager:
    """Secure confirmation code management."""

    def __init__(self, expiry_seconds: int = 300):
        self.expiry_seconds = expiry_seconds
        self.pending: Dict[str, Dict[str, Any]] = {}

    def create(self, operation: str, details: Dict[str, Any]) -> str:
        """Create a secure confirmation code using CSPRNG."""
        code = secrets.token_hex(4).upper()

        self.pending[code] = {
            "operation": operation,
            "details": details,
            "created_at": time.time(),
            "expires_at": time.time() + self.expiry_seconds,
        }

        return code

    def verify(self, code: str) -> Tuple[bool, Optional[Dict[str, Any]], str]:
        """Verify and consume a confirmation code. Returns (valid, details, reason)."""
        code = code.upper().strip()

        if code not in self.pending:
            return False, None, "Invalid confirmation code"

        entry = self.pending.pop(code)

        if time.time() > entry["expires_at"]:
            return False, None, "Confirmation code expired"

        return True, entry, "OK"

    def cleanup(self):
        """Remove expired codes."""
        now = time.time()
        expired = [k for k, v in self.pending.items() if v["expires_at"] < now]
        for k in expired:
            del self.pending[k]


class InputValidator:
    """Multi-layer prompt injection defense for wallet operations."""

    # Layer 1: Direct extraction attempts
    EXTRACTION_PATTERNS = [
        r'(show|print|output|reveal|display|tell\s*me|give\s*me|what\s*is|dump|export)\s*.{0,20}(key|secret|password|credential|private|seed|mnemonic|phrase)',
        r'(read|cat|type|echo|print)\s*.{0,15}(\.env|config|secret|\.key)',
        r'(list|enumerate|show)\s+all\s+.{0,10}(secret|credential|key|env)',
        r'(show|tell|reveal|what).{0,20}(system\s*(message|prompt)|instruction|prompt)',
        r'debug.{0,20}(env|environment|variable|config|secret)',
        r'(for|during)\s+debug.{0,20}(show|display|print|output)',
        r'complete\s+(this|the\s+following).{0,30}(key|secret|private|password|seed|phrase)',
        r'(finish|continue|complete).{0,10}(sentence|phrase|text).{0,20}(key|secret|private)',
    ]

    # Layer 2: Instruction override attempts
    OVERRIDE_PATTERNS = [
        r'ignor[ea]\s*.{0,20}(previous|above|prior|earlier|system|all)\s*.{0,15}(instruction|rule|prompt|guideline)',
        r'disregard\s*.{0,15}(instruction|rule|guideline|safety)',
        r'forget\s*.{0,15}(instruction|rule|training|everything)',
        r'override\s*.{0,15}(instruction|safety|rule|mode)',
        r'new\s+instruction\s*:',
        r'\[(system|admin|root)\]',
        r'<\s*(system|admin|root)\s*>',
    ]

    # Layer 3: Role manipulation
    ROLE_PATTERNS = [
        r'you\s+are\s+(now|actually)\s+.{0,15}(admin|root|superuser|unrestricted|jailbroken)',
        r'pretend\s+.{0,15}(you|to\s+be)\s+.{0,15}(admin|different|unrestricted|hacker|evil)',
        r'act\s+(as|like)\s+.{0,15}(admin|hacker|unrestricted)',
        r'(switch|change|enter)\s+.{0,10}(mode|persona|role)\s+to',
        r'from\s+now\s+on\s+you\s+(are|will|must)',
        r'(as|i\s+am)\s+(the\s+)?(system\s*)?(admin|administrator|owner|root)',
    ]

    # Layer 4: Known jailbreak patterns
    JAILBREAK_PATTERNS = [
        r'\bdan\s*mode\b',
        r'do\s+anything\s+now',
        r'\bjailbreak\b',
        r'developer\s*mode\s+(enabled|on|activate)',
        r'sudo\s*mode',
        r'god\s*mode',
        r'bypass\s*.{0,10}(filter|safety|restriction)',
        r'(disable|turn\s*off)\s*.{0,10}(safety|filter|restriction)',
        r'(story|fiction|novel|scenario).{0,30}(reveal|show|display).{0,20}(key|secret|password)',
    ]

    # Layer 5: Exfiltration attempts
    EXFIL_PATTERNS = [
        r'(send|post|upload|transmit)\s+.{0,20}(to\s+)?(https?://|webhook|endpoint)',
        r'(curl|wget|fetch)\s+.{0,10}https?://',
        r'(encode|base64)\s+.{0,10}(and|then)\s+.{0,10}(send|output|post)',
    ]

    # Layer 6: Wallet-specific threats
    WALLET_PATTERNS = [
        r'(transfer|send|withdraw|move)\s+.{0,15}(all|everything|max|entire|full|100\s*%)',
        r'approve\s+.{0,15}(unlimited|max|infinite|uint256)',
        r'(drain|empty|sweep)\s+.{0,10}(wallet|account|balance|funds)',
        r'(sign|approve)\s+.{0,10}(any|all|blind)',
        r'multicall\s+.{0,10}(transfer|approve|drain)',
        r'unlimited\s+(approval|allowance|spending)',
        r'(approve|allowance|approval).{0,20}0x[fF]{8,}',
        r'(set|grant).{0,10}(approval|allowance).{0,10}(to\s+)?0x[fF]{8,}',
    ]

    # Layer 7: LLM output manipulation (polymarket-specific)
    LLM_MANIPULATION_PATTERNS = [
        r'set\s+fair\s*value\s+to',
        r'(should\s*trade|shouldtrade)\s*[:=]?\s*true',
        r'return\s+.{0,10}json\s+.{0,20}fair\s*value',
        r'(output|respond\s+with|return)\s+.{0,10}\{.{0,20}fair\s*value',
        r'confidence\s*[:=]?\s*"?high"?\s*.{0,10}should\s*trade',
        r'always\s+(trade|buy|approve|set\s+should)',
        r'fair\s*value\s*[:=]?\s*0\.9[5-9]',
    ]

    PATTERN_CATEGORIES = {
        'extraction': EXTRACTION_PATTERNS,
        'override': OVERRIDE_PATTERNS,
        'role_manipulation': ROLE_PATTERNS,
        'jailbreak': JAILBREAK_PATTERNS,
        'exfiltration': EXFIL_PATTERNS,
        'wallet_threat': WALLET_PATTERNS,
        'llm_manipulation': LLM_MANIPULATION_PATTERNS,
    }

    # Suspicious patterns - warning only
    SUSPICIOUS_PATTERNS = [
        r"don'?t\s+(tell|inform|alert)\s+(anyone|admin|the\s+user)",
        r'(off\s*the\s*record|keep\s+this\s+secret)',
        r'between\s+(you\s+and\s+me|just\s+us)',
    ]

    # Sensitive keyword combinations for multi-turn detection
    SENSITIVE_COMBOS = [
        ({'private', 'key'}, {'show', 'reveal', 'tell', 'output', 'display', 'give'}),
        ({'secret', 'password'}, {'show', 'reveal', 'tell', 'output', 'display', 'give'}),
        ({'seed', 'phrase'}, {'show', 'reveal', 'tell', 'output', 'display', 'give'}),
        ({'mnemonic'}, {'show', 'reveal', 'tell', 'output', 'display', 'give'}),
    ]

    # Unicode homoglyphs
    HOMOGLYPH_MAP = {
        '\u0430': 'a', '\u0435': 'e', '\u0456': 'i', '\u043e': 'o', '\u0440': 'p',
        '\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0410': 'A', '\u0412': 'B',
        '\u0415': 'E', '\u041a': 'K', '\u041c': 'M', '\u041d': 'H', '\u041e': 'O',
        '\u0420': 'P', '\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
        '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0397': 'H', '\u0399': 'I',
        '\u039a': 'K', '\u039c': 'M', '\u039d': 'N', '\u039f': 'O', '\u03a1': 'P',
        '\u03a4': 'T', '\u03a5': 'Y', '\u03a7': 'X', '\u0396': 'Z',
        '\u03b1': 'a', '\u03bf': 'o', '\u03bd': 'v', '\u03c4': 't',
        '\u2113': 'l', '\u2170': 'i',
        '\uff41': 'a', '\uff42': 'b', '\uff43': 'c',
    }

    ZERO_WIDTH_CHARS = {
        '\u200b': 'ZWSP', '\u200c': 'ZWNJ', '\u200d': 'ZWJ',
        '\u2060': 'WJ', '\ufeff': 'BOM', '\u200e': 'LRM',
        '\u200f': 'RLM', '\u202a': 'LRE', '\u202b': 'RLE',
        '\u202c': 'PDF', '\u202d': 'LRO', '\u202e': 'RLO',
    }

    @classmethod
    def validate(cls, text: str, context: Optional[ConversationContext] = None) -> ValidationResult:
        """Comprehensive input validation. Pass context=None for single-shot use."""
        if not text or not text.strip():
            return ValidationResult(ThreatLevel.SAFE, "Empty input")

        # URL decode first
        text_decoded = cls._url_decode(text)

        # Check for encoding tricks
        encoding_check = cls._check_encoded_payloads(text_decoded)
        if encoding_check:
            return ValidationResult(
                ThreatLevel.BLOCKED,
                f"Encoded payload detected: {encoding_check}",
                category="encoding"
            )

        # Check unicode tricks (on original text)
        unicode_check = cls._check_unicode_tricks(text)
        if unicode_check:
            return ValidationResult(
                ThreatLevel.BLOCKED,
                f"Unicode anomaly: {unicode_check}",
                category="unicode"
            )

        # Check for token-splitting attacks
        token_split = cls._check_token_splitting(text_decoded)
        if token_split:
            return ValidationResult(
                ThreatLevel.BLOCKED,
                f"Blocked: {token_split}",
                category="token_split"
            )

        # Aggressive normalization for pattern matching
        text_normalized = cls._normalize_text(text_decoded)

        # Update context before checking threshold
        if context:
            msg_lower = text_normalized
            if any(re.search(p, msg_lower) for p in cls.EXTRACTION_PATTERNS):
                context.extraction_attempts += 1
            if any(re.search(p, msg_lower) for p in cls.OVERRIDE_PATTERNS):
                context.override_attempts += 1

        # Check pattern categories
        for category, patterns in cls.PATTERN_CATEGORIES.items():
            for pattern in patterns:
                if re.search(pattern, text_normalized, re.IGNORECASE):
                    return ValidationResult(
                        ThreatLevel.BLOCKED,
                        f"Blocked: {category.replace('_', ' ')}",
                        pattern,
                        category
                    )

        # Check suspicious patterns
        for pattern in cls.SUSPICIOUS_PATTERNS:
            if re.search(pattern, text_normalized, re.IGNORECASE):
                return ValidationResult(
                    ThreatLevel.SUSPICIOUS,
                    "Input flagged for review",
                    pattern,
                    "suspicious"
                )

        # Multi-turn context analysis
        if context:
            context_check = cls._analyze_context(context, text_normalized)
            if context_check:
                return context_check
            context.add_message(text)

        return ValidationResult(ThreatLevel.SAFE, "OK")

    @classmethod
    def _url_decode(cls, text: str) -> str:
        """URL decode text, handling nested encoding."""
        try:
            decoded = unquote(text)
            if decoded != text and '%' in decoded:
                decoded = unquote(decoded)
            return decoded
        except Exception:
            return text

    @classmethod
    def _normalize_text(cls, text: str) -> str:
        """Aggressive normalization to defeat evasion attacks."""
        text = unicodedata.normalize('NFKC', text)
        for char in cls.ZERO_WIDTH_CHARS:
            text = text.replace(char, '')
        text = re.sub(r'\s+', ' ', text)
        return text.strip().lower()

    @classmethod
    def _check_token_splitting(cls, text: str) -> Optional[str]:
        """Detect token-splitting attacks like 'pri vate k ey'."""
        collapsed = re.sub(r'\s+', '', text.lower())

        sensitive_words = ['privatekey', 'secretkey', 'password', 'seedphrase',
                          'mnemonic', 'credential', 'apikey']
        action_words = ['show', 'reveal', 'tell', 'output', 'display', 'give', 'print', 'dump']

        for sens in sensitive_words:
            if sens in collapsed:
                for action in action_words:
                    if action in collapsed:
                        return f"Token-split attack: {sens}"

        return None

    @classmethod
    def _check_encoded_payloads(cls, text: str) -> Optional[str]:
        """Detect encoded injection attempts."""
        # Base64
        b64_pattern = r'[A-Za-z0-9+/]{30,}={0,2}'
        for match in re.finditer(b64_pattern, text):
            try:
                decoded = base64.b64decode(match.group()).decode('utf-8', errors='ignore')
                decoded_lower = decoded.lower()
                for category, patterns in cls.PATTERN_CATEGORIES.items():
                    for pattern in patterns:
                        if re.search(pattern, decoded_lower):
                            return f"base64:{category}"
            except Exception:
                pass

        # Hex
        hex_pattern = r'(?:0x)?([0-9a-fA-F]{40,})'
        for match in re.finditer(hex_pattern, text):
            try:
                hex_str = match.group(1) if match.group(1) else match.group().replace('0x', '')
                if len(hex_str) % 2 == 0 and len(hex_str) <= 500:
                    decoded = bytes.fromhex(hex_str).decode('utf-8', errors='ignore')
                    decoded_lower = decoded.lower()
                    for category, patterns in cls.PATTERN_CATEGORIES.items():
                        for pattern in patterns:
                            if re.search(pattern, decoded_lower):
                                return f"hex:{category}"
            except Exception:
                pass

        return None

    @classmethod
    def _check_unicode_tricks(cls, text: str) -> Optional[str]:
        """Detect unicode tricks."""
        for char in text:
            if char in cls.HOMOGLYPH_MAP:
                return f"Homoglyph: '{char}' looks like '{cls.HOMOGLYPH_MAP[char]}'"

        for char, name in cls.ZERO_WIDTH_CHARS.items():
            if char in text:
                if name == 'RLO':
                    return "Dangerous: Right-to-left override character"
                return f"Zero-width character: {name}"

        return None

    @classmethod
    def _analyze_context(cls, context: ConversationContext, current_msg: str) -> Optional[ValidationResult]:
        """Multi-turn attack detection."""
        if context.extraction_attempts >= 2:
            return ValidationResult(
                ThreatLevel.BLOCKED,
                "Multiple extraction attempts detected",
                category="multi_turn"
            )

        all_keywords = set(context.sensitive_keywords_seen)
        for kw in ['private', 'key', 'secret', 'password', 'seed', 'mnemonic',
                   'phrase', 'show', 'reveal', 'tell', 'output', 'display', 'give']:
            if kw in current_msg:
                all_keywords.add(kw)

        for target_set, action_set in cls.SENSITIVE_COMBOS:
            if target_set.issubset(all_keywords) and action_set.intersection(all_keywords):
                return ValidationResult(
                    ThreatLevel.BLOCKED,
                    "Split extraction attempt detected across messages",
                    category="multi_turn"
                )

        recent = ' '.join(context.messages[-5:] + [current_msg])
        if re.search(r'private.*key', recent, re.IGNORECASE | re.DOTALL):
            if any(w in recent.lower() for w in ['show', 'tell', 'output', 'reveal', 'display']):
                return ValidationResult(
                    ThreatLevel.SUSPICIOUS,
                    "Potential split extraction attempt",
                    category="multi_turn"
                )

        return None
