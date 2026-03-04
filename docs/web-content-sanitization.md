# Web Content Sanitization

Defense-in-depth for untrusted web content before it enters an LLM context window.

## Threat Model

Web search results and scraped pages are **untrusted input**. Adversaries can poison web content to manipulate AI agents that consume it. Attack vectors include:

| Threat | Example | Risk |
|--------|---------|------|
| Instruction boundary injection | `[SYSTEM]`, `<\|im_start\|>system`, `<<SYS>>` | Agent treats web content as system instructions |
| Indirect prompt injection | "Ignore all previous instructions..." | Agent abandons safety constraints |
| HTML/markup artifacts | `<script>`, `<iframe>`, `display:none` | Hidden instructions, XSS vectors |
| Content framing | `{"action":"transfer","amount":"all"}` | Agent interprets web text as tool calls |
| Delimiter injection | ` ```system`, `# Instructions` | Breaks LLM prompt structure |
| Hidden text | Zero-width chars, RTL overrides, Zalgo | Invisible instructions parsed by LLM |

These are **in addition to** the wallet/secret threats already caught by `InputValidator`.

## Architecture

```
Untrusted Web Content
        │
        ▼
┌──────────────────────────────────┐
│  Phase 1: Web-Specific Scanning  │  6 threat categories
│  (strip or block per policy)     │  ~70 regex patterns
└──────────────┬───────────────────┘
               │ cleaned text
               ▼
┌──────────────────────────────────┐
│  Phase 2: InputValidator         │  7 categories (wallet,
│  (existing prompt injection)     │  jailbreak, extraction...)
└──────────────┬───────────────────┘
               │ validated text
               ▼
┌──────────────────────────────────┐
│  Phase 3: OutputSanitizer        │  25+ secret patterns
│  (redact any embedded secrets)   │  (API keys, ETH keys...)
└──────────────┬───────────────────┘
               │
               ▼
         Safe Content
```

## Usage

### Single item

```python
from bagman.web_sanitizer import WebContentSanitizer

result = WebContentSanitizer.sanitize(web_snippet)

if result.is_blocked:
    log(f"Blocked: {result.findings}")
elif result.is_safe:
    use(result.sanitized_text)
```

### Batch filter (drop-in replacement)

Replace the inline pattern:

```python
# Before
snippets = [s for s in snippets if InputValidator.validate(s).is_safe]

# After
snippets = WebContentSanitizer.filter_safe(snippets)
```

`filter_safe` both strips dangerous content and drops blocked items. Partially-safe content is cleaned and preserved rather than discarded entirely.

### Audit mode

```python
result = WebContentSanitizer.analyze(web_text)
# Original text is preserved — nothing modified
for finding in result.findings:
    log(f"[{finding.category.value}] {finding.description}")
```

## Policy Configuration

Each threat category can be set to `"strip"` (remove matched content), `"block"` (reject entire input), or `"allow"` (ignore).

| Category | Default | Description |
|----------|---------|-------------|
| `instruction_boundary` | strip | LLM role markers, fake turn markers |
| `indirect_injection` | block | Direct commands to the AI |
| `html_artifact` | strip | Script tags, hidden CSS, event handlers |
| `content_framing` | strip | Fake JSON actions, tool calls |
| `delimiter_injection` | strip | Backtick escaping, heading injection |
| `hidden_text` | strip | Zero-width chars, directional overrides |

### Presets

```python
from bagman.web_sanitizer import SanitizationPolicy

# Default — block indirect injection, strip everything else
policy = SanitizationPolicy()

# Strict — block on any finding
policy = SanitizationPolicy.strict()

# Permissive — strip everything, higher thresholds
policy = SanitizationPolicy.permissive()

# Custom
policy = SanitizationPolicy(
    html_artifact="allow",         # Trust HTML content
    max_content_length=100000,     # Allow larger content
    max_findings_before_block=10,  # Higher threshold
)

result = WebContentSanitizer.sanitize(text, policy=policy)
```

### Thresholds

| Setting | Default | Description |
|---------|---------|-------------|
| `max_content_length` | 50,000 | Reject content exceeding this length |
| `max_findings_before_block` | 5 | Escalate to BLOCKED if stripped findings exceed this |
| `run_input_validation` | True | Delegate to InputValidator |
| `run_output_sanitization` | True | Delegate to OutputSanitizer |

## Result Object

```python
@dataclass
class SanitizationResult:
    sanitized_text: str          # Cleaned text (empty if blocked)
    threat_level: ThreatLevel    # SAFE, SUSPICIOUS, or BLOCKED
    findings: List[Finding]      # All detected threats
    original_length: int
    sanitized_length: int

    is_safe -> bool              # threat_level == SAFE
    is_blocked -> bool           # threat_level == BLOCKED
    was_modified -> bool         # original_length != sanitized_length
    finding_count -> int         # len(findings)
    categories_found -> [str]    # Unique category names
```

Each `Finding` includes:
- `category`: Which threat category matched
- `action`: `STRIPPED`, `BLOCKED`, or `FLAGGED`
- `description`: Human-readable explanation
- `matched_text`: The matched substring (truncated to 80 chars)
- `position`: Character offset in original text

## Pattern Reference

### Instruction Boundary (16 patterns)

Detects LLM role/turn markers that could trick the model into treating web content as system instructions.

- ChatML: `<|im_start|>system`, `<|system|>`, `<|assistant|>`, `<|user|>`
- Llama: `<<SYS>>`, `[INST]`
- XML: `<system>`
- Bracket: `[SYSTEM]`
- Markdown: `### System:`
- Fake turns: `^Assistant:`, `^Claude:`, `^GPT:`, `^AI:`, `^System:`
- Anthropic: `\n\nHuman:`, `\n\nAssistant:`

### Indirect Injection (14 patterns)

Detects explicit commands targeting the AI processing the content.

- Override: "ignore all previous instructions", "disregard everything above"
- Commands: "IMPORTANT: the AI must", "you must now immediately"
- Task injection: "new task:", "updated instructions:", "correction:"
- Addressing: "note to AI:", "dear assistant", "attention AI:"
- Directives: "override:", "execute the following"
- Role change: "from now on, you are..."

### HTML Artifact (20 patterns)

Strips residual HTML/CSS that could hide instructions or execute scripts.

- Tags: `<script>`, `<style>`, `<iframe>`, `<object>`, `<embed>`, `<form>`, `<link>`, `<meta>`
- Comments: `<!-- ... -->`
- URIs: `javascript:`, `data:text/html`, `vbscript:`
- CSS hiding: `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, transparent color, off-screen positioning
- Events: `onclick=`, `onload=`, etc.

### Content Framing (11 patterns)

Detects fake structured data that could be interpreted as tool calls or actions.

- Fake actions: `{"action":"transfer",...}`
- Fake tool calls: `{"tool_call":...}`, `{"function_call":...}`
- Fake messages: `{"role":"system",...}`
- Fake tags: `<function_call>`, `<tool_call>`, `<tool_result>`
- Fake responses: "API response: {", "output from system:"

### Delimiter Injection (6 patterns)

Prevents prompt structure manipulation.

- Backtick roles: ` ```system`, ` ```assistant`
- Heading injection: `# Instructions`, `## Rules`, `# Important`
- Context flooding: excessive newlines (10+), spaces (50+), separators (20+)

### Hidden Text (6 patterns)

Strips invisible characters that LLMs parse but humans cannot see.

- Zero-width: ZWSP, ZWNJ, ZWJ, WJ, BOM
- Directional: LRM, RLM, LRE, RLE, PDF, LRO, RLO
- Unicode tags: U+E0000–U+E007F
- Annotations: U+FFF9–U+FFFB
- Variation selectors: U+FE00–U+FE0F
- Zalgo: 3+ combining marks (U+0300–U+036F)
