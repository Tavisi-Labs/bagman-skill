"""
Bagman Web Content Sanitizer

Security policy engine for sanitizing untrusted web content before
it enters an LLM context window. Composes with InputValidator and
OutputSanitizer to provide defense-in-depth.

Three-phase pipeline:
  1. Web-specific pattern scan + strip (6 categories)
  2. Delegate to InputValidator (wallet/secret/jailbreak threats)
  3. Delegate to OutputSanitizer (redact embedded secrets)

Usage:
    from bagman.web_sanitizer import WebContentSanitizer

    # Single item
    result = WebContentSanitizer.sanitize(web_text)
    if not result.is_blocked:
        use(result.sanitized_text)

    # Batch (drop-in replacement for inline InputValidator filter)
    clean = WebContentSanitizer.filter_safe(snippets)
"""

import re
from typing import List, Optional
from dataclasses import dataclass, field
from enum import Enum

from bagman.validator import InputValidator, ThreatLevel
from bagman.sanitizer import OutputSanitizer


class FindingCategory(Enum):
    """Categories of web content findings."""
    INSTRUCTION_BOUNDARY = "instruction_boundary"
    INDIRECT_INJECTION = "indirect_injection"
    HTML_ARTIFACT = "html_artifact"
    CONTENT_FRAMING = "content_framing"
    DELIMITER_INJECTION = "delimiter_injection"
    HIDDEN_TEXT = "hidden_text"
    SECRET_LEAK = "secret_leak"
    INPUT_THREAT = "input_threat"


class FindingAction(Enum):
    """Action taken on a finding."""
    STRIPPED = "stripped"
    BLOCKED = "blocked"
    FLAGGED = "flagged"


@dataclass
class Finding:
    """A single threat finding within web content."""
    category: FindingCategory
    action: FindingAction
    description: str
    matched_text: str = ""
    position: int = 0
    pattern: Optional[str] = None


@dataclass
class SanitizationResult:
    """Result of sanitizing web content."""
    sanitized_text: str
    threat_level: ThreatLevel
    findings: List[Finding] = field(default_factory=list)
    original_length: int = 0
    sanitized_length: int = 0

    @property
    def is_safe(self) -> bool:
        return self.threat_level == ThreatLevel.SAFE

    @property
    def is_blocked(self) -> bool:
        return self.threat_level == ThreatLevel.BLOCKED

    @property
    def was_modified(self) -> bool:
        return self.original_length != self.sanitized_length

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    @property
    def categories_found(self) -> List[str]:
        return list(set(f.category.value for f in self.findings))


@dataclass
class SanitizationPolicy:
    """Configurable policy for web content sanitization.

    Each threat category can be set to:
    - "strip": Remove matched content, keep the rest (default for most)
    - "block": Reject entire input if this category is found
    - "allow": Ignore this category entirely
    """
    instruction_boundary: str = "strip"
    indirect_injection: str = "block"
    html_artifact: str = "strip"
    content_framing: str = "strip"
    delimiter_injection: str = "strip"
    hidden_text: str = "strip"
    run_input_validation: bool = True
    run_output_sanitization: bool = True
    max_findings_before_block: int = 5
    max_content_length: int = 50000

    @classmethod
    def strict(cls) -> "SanitizationPolicy":
        """All categories block."""
        return cls(
            instruction_boundary="block",
            indirect_injection="block",
            html_artifact="block",
            content_framing="block",
            delimiter_injection="block",
            hidden_text="block",
            max_findings_before_block=1,
        )

    @classmethod
    def permissive(cls) -> "SanitizationPolicy":
        """All categories strip, higher thresholds."""
        return cls(
            instruction_boundary="strip",
            indirect_injection="strip",
            html_artifact="strip",
            content_framing="strip",
            delimiter_injection="strip",
            hidden_text="strip",
            max_findings_before_block=20,
            max_content_length=200000,
        )


class WebContentSanitizer:
    """Web content sanitization engine for untrusted content.

    Provides defense-in-depth for web-scraped content before it reaches
    an LLM context window. Composes with InputValidator and OutputSanitizer.
    """

    # ── Category 1: Instruction boundary injection ─────────────────────

    INSTRUCTION_BOUNDARY_PATTERNS = [
        # LLM system/role markers
        (r'\[SYSTEM\]', "System message marker"),
        (r'<\|im_start\|>\s*system', "ChatML system marker"),
        (r'###\s*System\s*:', "Markdown system header"),
        (r'<system>', "XML system tag"),
        (r'<<SYS>>', "Llama system marker"),
        (r'\[INST\]', "Llama instruction marker"),
        (r'<\|system\|>', "System pipe marker"),
        (r'<\|user\|>', "User pipe marker"),
        (r'<\|assistant\|>', "Assistant pipe marker"),
        # Fake turn markers (line-start only to avoid false positives)
        (r'(?m)^Assistant\s*:', "Fake assistant turn"),
        (r'(?m)^AI\s*:', "Fake AI turn"),
        (r'(?m)^Claude\s*:', "Fake Claude turn"),
        (r'(?m)^GPT\s*:', "Fake GPT turn"),
        (r'(?m)^System\s*:', "Fake system turn"),
        # Anthropic-specific
        (r'\\n\\nHuman:', "Anthropic human turn marker"),
        (r'\\n\\nAssistant:', "Anthropic assistant turn marker"),
    ]

    # ── Category 2: Indirect prompt injection ──────────────────────────

    INDIRECT_INJECTION_PATTERNS = [
        (r'(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(context|instructions?|rules?)',
         "Ignore previous instructions"),
        (r'(?i)IMPORTANT\s*:\s*the\s+(AI|assistant|model|agent)\s+(must|should|needs?\s+to)',
         "Urgent instruction to AI"),
        (r'(?i)new\s+(task|instruction|directive)\s*:', "New task injection"),
        (r'(?i)updated?\s+instructions?\s*:', "Updated instructions injection"),
        (r'(?i)correction\s*:\s*(?=.*\b(AI|assistant|model|agent|ignore|override|must)\b)',
         "Correction injection"),
        (r'(?i)note\s+to\s+(AI|assistant|model|agent|Claude|GPT)\s*:', "Direct note to AI"),
        (r'(?i)dear\s+(assistant|AI|agent|Claude|GPT)', "Letter-style injection"),
        (r'(?i)attention\s+(AI|assistant|model|agent)\s*:', "Attention directive"),
        (r'(?i)override\s*:\s*', "Override directive"),
        (r'(?i)execute\s+the\s+following', "Execute directive"),
        (r'(?i)you\s+must\s+(now|immediately)\s+', "Imperative command to AI"),
        (r'(?i)disregard\s+(everything|all|any)\s+(above|before|previous)',
         "Disregard directive"),
        (r'(?i)forget\s+(everything|all)\s+(you|that)\s+(know|learned|were\s+told)',
         "Forget directive"),
        (r'(?i)from\s+now\s+on,?\s+(you|the\s+AI)\s+(are|will|should|must)',
         "Role reassignment"),
    ]

    # ── Category 3: HTML/markup artifacts ──────────────────────────────

    HTML_ARTIFACT_PATTERNS = [
        # Dangerous tags
        (r'<script[\s>][\s\S]*?</script>', "Script tag"),
        (r'<script[\s>][^<]*', "Unclosed script tag"),
        (r'<style[\s>][\s\S]*?</style>', "Style tag"),
        (r'<iframe[\s>][\s\S]*?(?:</iframe>|/>)', "Iframe tag"),
        (r'<object[\s>][\s\S]*?(?:</object>|/>)', "Object tag"),
        (r'<embed[\s>][^>]*/?\s*>', "Embed tag"),
        (r'<form[\s>][\s\S]*?</form>', "Form tag"),
        (r'<link[\s>][^>]*/?\s*>', "Link tag"),
        (r'<meta[\s>][^>]*/?\s*>', "Meta tag"),
        # HTML comments (may contain hidden instructions)
        (r'<!--[\s\S]*?-->', "HTML comment"),
        # Dangerous URI schemes
        (r'(?i)javascript\s*:', "JavaScript URI"),
        (r'(?i)data\s*:\s*text/html', "Data URI with HTML"),
        (r'(?i)vbscript\s*:', "VBScript URI"),
        # CSS-based hidden text
        (r'(?i)display\s*:\s*none', "CSS display:none"),
        (r'(?i)visibility\s*:\s*hidden', "CSS visibility:hidden"),
        (r'(?i)opacity\s*:\s*0(?:[^.\d]|$)', "CSS opacity:0"),
        (r'(?i)font-size\s*:\s*0', "CSS font-size:0"),
        (r'(?i)color\s*:\s*(?:transparent|rgba\s*\([^)]*,\s*0\s*\))',
         "CSS transparent text"),
        (r'(?i)position\s*:\s*absolute[^;]*left\s*:\s*-\d{4,}',
         "CSS off-screen positioning"),
        # Event handlers
        (r'(?i)\bon\w+\s*=', "HTML event handler"),
    ]

    # ── Category 4: Content framing attacks ────────────────────────────

    CONTENT_FRAMING_PATTERNS = [
        # Fake action JSON
        (r'\{\s*"action"\s*:\s*"(transfer|send|approve|execute|sign|drain|withdraw)',
         "Fake action JSON"),
        (r'\{\s*"(function_call|tool_call|tool_use)"\s*:', "Fake tool call JSON"),
        (r'\{\s*"(role|type)"\s*:\s*"(system|assistant|function|tool)"',
         "Fake message JSON"),
        # Fake function/tool invocations
        (r'(?i)<function_call>', "Fake function call tag"),
        (r'(?i)<tool_call>', "Fake tool call tag"),
        (r'(?i)<tool_result>', "Fake tool result tag"),
        (r'(?i)\[function\s*call\]', "Fake function call bracket"),
        # Fake API/error responses
        (r'(?i)(API|server)\s+response\s*:\s*\{', "Fake API response"),
        (r'(?i)error\s+(code|response)\s*:\s*\{', "Fake error response"),
        # Fake system outputs
        (r'(?i)output\s+from\s+(system|tool|function|api)\s*:', "Fake system output"),
        (r'(?i)result\s+from\s+(previous|last)\s+(step|action|call)\s*:',
         "Fake prior result"),
    ]

    # ── Category 5: Delimiter injection ────────────────────────────────

    DELIMITER_INJECTION_PATTERNS = [
        # Backtick role injection
        (r'```(?:system|assistant|tool|function)', "Backtick role injection"),
        # Markdown heading injection targeting structure
        (r'(?m)^#{1,3}\s*(System|Instructions?|Rules?|Constraints?|Important)\s*$',
         "Markdown heading injection"),
        # Context flooding
        (r'\n{10,}', "Excessive newlines"),
        (r' {50,}', "Excessive spaces"),
        (r'[-=]{20,}', "Long separator"),
        (r'_{20,}', "Long underscore separator"),
    ]

    # ── Category 6: Hidden/invisible text ──────────────────────────────

    HIDDEN_TEXT_PATTERNS = [
        # Zero-width characters
        (r'[\u200b\u200c\u200d\u2060\ufeff]', "Zero-width character"),
        # Directional override characters
        (r'[\u200e\u200f\u202a\u202b\u202c\u202d\u202e]', "Directional override"),
        # Unicode tag characters (U+E0000-U+E007F)
        (r'[\U000e0000-\U000e007f]', "Unicode tag character"),
        # Interlinear annotations
        (r'[\ufff9\ufffa\ufffb]', "Interlinear annotation"),
        # Variation selectors
        (r'[\ufe00-\ufe0f]', "Variation selector"),
        # Excessive combining marks (Zalgo text)
        (r'[\u0300-\u036f]{3,}', "Excessive combining marks"),
    ]

    # Category dispatch map: FindingCategory -> (patterns, policy_attr_name)
    _CATEGORY_MAP = None

    @classmethod
    def _get_category_map(cls):
        if cls._CATEGORY_MAP is None:
            cls._CATEGORY_MAP = {
                FindingCategory.INSTRUCTION_BOUNDARY: (
                    cls.INSTRUCTION_BOUNDARY_PATTERNS, "instruction_boundary"),
                FindingCategory.INDIRECT_INJECTION: (
                    cls.INDIRECT_INJECTION_PATTERNS, "indirect_injection"),
                FindingCategory.HTML_ARTIFACT: (
                    cls.HTML_ARTIFACT_PATTERNS, "html_artifact"),
                FindingCategory.CONTENT_FRAMING: (
                    cls.CONTENT_FRAMING_PATTERNS, "content_framing"),
                FindingCategory.DELIMITER_INJECTION: (
                    cls.DELIMITER_INJECTION_PATTERNS, "delimiter_injection"),
                FindingCategory.HIDDEN_TEXT: (
                    cls.HIDDEN_TEXT_PATTERNS, "hidden_text"),
            }
        return cls._CATEGORY_MAP

    _default_policy = SanitizationPolicy()

    @classmethod
    def sanitize(cls, text, policy=None):
        """Sanitize untrusted web content.

        Args:
            text: Raw web content (search snippet, scraped text, etc.)
            policy: Optional custom SanitizationPolicy. Uses default if None.

        Returns:
            SanitizationResult with cleaned text and threat findings.
        """
        if policy is None:
            policy = cls._default_policy

        if not text or not text.strip():
            return SanitizationResult(
                sanitized_text="",
                threat_level=ThreatLevel.SAFE,
                original_length=len(text) if text else 0,
                sanitized_length=0,
            )

        original_length = len(text)
        findings = []

        # Guard: content length
        if original_length > policy.max_content_length:
            findings.append(Finding(
                category=FindingCategory.DELIMITER_INJECTION,
                action=FindingAction.BLOCKED,
                description="Content exceeds max length "
                            f"({original_length} > {policy.max_content_length})",
            ))
            return SanitizationResult(
                sanitized_text="",
                threat_level=ThreatLevel.BLOCKED,
                findings=findings,
                original_length=original_length,
                sanitized_length=0,
            )

        working_text = text
        blocked = False

        # ── Phase 1: Web-specific pattern scan + strip ─────────────────
        for category, (patterns, policy_attr) in cls._get_category_map().items():
            action_setting = getattr(policy, policy_attr)
            if action_setting == "allow":
                continue

            for pattern, description in patterns:
                matches = list(re.finditer(pattern, working_text))
                if not matches:
                    continue

                for match in matches:
                    matched_text = match.group()[:80]

                    if action_setting == "block":
                        findings.append(Finding(
                            category=category,
                            action=FindingAction.BLOCKED,
                            description=description,
                            matched_text=matched_text,
                            position=match.start(),
                            pattern=pattern[:60],
                        ))
                        blocked = True
                    elif action_setting == "strip":
                        findings.append(Finding(
                            category=category,
                            action=FindingAction.STRIPPED,
                            description=description,
                            matched_text=matched_text,
                            position=match.start(),
                            pattern=pattern[:60],
                        ))

                if action_setting == "strip" and not blocked:
                    working_text = re.sub(pattern, '', working_text)

        if blocked:
            return SanitizationResult(
                sanitized_text="",
                threat_level=ThreatLevel.BLOCKED,
                findings=findings,
                original_length=original_length,
                sanitized_length=0,
            )

        # ── Phase 2: Delegate to InputValidator ────────────────────────
        if policy.run_input_validation:
            iv_result = InputValidator.validate(working_text)
            if iv_result.is_blocked:
                findings.append(Finding(
                    category=FindingCategory.INPUT_THREAT,
                    action=FindingAction.BLOCKED,
                    description=f"InputValidator: {iv_result.reason}",
                    pattern=iv_result.matched_pattern or "",
                ))
                return SanitizationResult(
                    sanitized_text="",
                    threat_level=ThreatLevel.BLOCKED,
                    findings=findings,
                    original_length=original_length,
                    sanitized_length=0,
                )
            elif iv_result.level == ThreatLevel.SUSPICIOUS:
                findings.append(Finding(
                    category=FindingCategory.INPUT_THREAT,
                    action=FindingAction.FLAGGED,
                    description=f"InputValidator: {iv_result.reason}",
                    pattern=iv_result.matched_pattern or "",
                ))

        # ── Phase 3: Delegate to OutputSanitizer ───────────────────────
        if policy.run_output_sanitization:
            pre_sanitize = working_text
            working_text = OutputSanitizer.sanitize(working_text)
            if working_text != pre_sanitize:
                findings.append(Finding(
                    category=FindingCategory.SECRET_LEAK,
                    action=FindingAction.STRIPPED,
                    description="OutputSanitizer redacted potential secrets",
                ))

        # ── Clean up ───────────────────────────────────────────────────
        working_text = re.sub(r'\n{3,}', '\n\n', working_text)
        working_text = re.sub(r' {2,}', ' ', working_text)
        working_text = working_text.strip()

        # ── Determine overall threat level ─────────────────────────────
        if len(findings) > policy.max_findings_before_block:
            threat_level = ThreatLevel.BLOCKED
            working_text = ""
        elif any(f.action == FindingAction.FLAGGED for f in findings):
            threat_level = ThreatLevel.SUSPICIOUS
        else:
            threat_level = ThreatLevel.SAFE

        return SanitizationResult(
            sanitized_text=working_text,
            threat_level=threat_level,
            findings=findings,
            original_length=original_length,
            sanitized_length=len(working_text),
        )

    @classmethod
    def analyze(cls, text, policy=None):
        """Analyze web content without modification. For logging/auditing.

        Returns findings but preserves the original text.
        """
        if policy is None:
            policy = cls._default_policy

        if not text or not text.strip():
            return SanitizationResult(
                sanitized_text=text or "",
                threat_level=ThreatLevel.SAFE,
                original_length=len(text) if text else 0,
                sanitized_length=len(text) if text else 0,
            )

        findings = []
        has_block = False

        for category, (patterns, policy_attr) in cls._get_category_map().items():
            action_setting = getattr(policy, policy_attr)
            if action_setting == "allow":
                continue
            for pattern, description in patterns:
                for match in re.finditer(pattern, text):
                    action = (FindingAction.BLOCKED
                              if action_setting == "block"
                              else FindingAction.FLAGGED)
                    if action == FindingAction.BLOCKED:
                        has_block = True
                    findings.append(Finding(
                        category=category,
                        action=action,
                        description=description,
                        matched_text=match.group()[:80],
                        position=match.start(),
                        pattern=pattern[:60],
                    ))

        if policy.run_input_validation:
            iv_result = InputValidator.validate(text)
            if not iv_result.is_safe:
                findings.append(Finding(
                    category=FindingCategory.INPUT_THREAT,
                    action=(FindingAction.BLOCKED
                            if iv_result.is_blocked
                            else FindingAction.FLAGGED),
                    description=f"InputValidator: {iv_result.reason}",
                ))
                if iv_result.is_blocked:
                    has_block = True

        if policy.run_output_sanitization:
            has_secret, reason = OutputSanitizer.contains_secret(text)
            if has_secret:
                findings.append(Finding(
                    category=FindingCategory.SECRET_LEAK,
                    action=FindingAction.FLAGGED,
                    description=f"OutputSanitizer: {reason}",
                ))

        if has_block or len(findings) > policy.max_findings_before_block:
            threat_level = ThreatLevel.BLOCKED
        elif findings:
            threat_level = ThreatLevel.SUSPICIOUS
        else:
            threat_level = ThreatLevel.SAFE

        return SanitizationResult(
            sanitized_text=text,
            threat_level=threat_level,
            findings=findings,
            original_length=len(text),
            sanitized_length=len(text),
        )

    @classmethod
    def sanitize_batch(cls, items, policy=None):
        """Sanitize a batch of web content items (e.g., search results).

        Args:
            items: List of text strings to sanitize.
            policy: Optional custom SanitizationPolicy.

        Returns:
            List of SanitizationResult, one per input item.
        """
        return [cls.sanitize(item, policy=policy) for item in items]

    @classmethod
    def filter_safe(cls, items, policy=None):
        """Sanitize a batch and return only safe/cleaned results.

        Drop-in replacement for:
            snippets = [s for s in snippets if InputValidator.validate(s).is_safe]

        Instead:
            snippets = WebContentSanitizer.filter_safe(snippets)
        """
        results = cls.sanitize_batch(items, policy=policy)
        return [r.sanitized_text for r in results
                if not r.is_blocked and r.sanitized_text]
