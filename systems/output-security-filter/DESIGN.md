# Output Security Filter - Design Document

**Version:** 1.0  
**Date:** 2026-02-02  
**Author:** Pippina  
**Status:** Draft  

---

## 1. Purpose

The Output Security Filter prevents accidental disclosure of sensitive information from AI agent outputs. It acts as a gatekeeper between the AI's response generation and external communication channels.

## 2. Threat Model

### 2.1 Addressed Threats

| Threat | Description | Mitigation |
|--------|-------------|------------|
| Credential Disclosure | Accidental inclusion of API keys, tokens, passwords in responses | Pattern matching + entropy analysis |
| System Prompt Leakage | Verbatim reproduction of system instructions | Fuzzy matching + exact detection |
| Configuration Exposure | Revelation of file paths, internal structure | Path pattern detection |
| Information Probing | Responses to social engineering attempts | Content analysis + blocking |

### 2.2 Trust Boundaries

```
┌─────────────────┐     ┌──────────────────────┐     ┌─────────────────┐
│   AI Reasoning  │────▶│  Output Security     │────▶│    External     │
│   (Trusted)     │     │  Filter (This System)│     │   Channels      │
└─────────────────┘     └──────────────────────┘     │  (Untrusted)    │
                                                     └─────────────────┘
```

## 3. Architecture

### 3.1 High-Level Flow

```
Input Text
    │
    ▼
┌─────────────────────────────────────────────────────────────┐
│                    FILTER PIPELINE                          │
│                                                             │
│  ┌─────────────┐   ┌─────────────┐   ┌─────────────┐      │
│  │   Pattern   │──▶│   Entropy   │──▶│   System    │      │
│  │   Scanner   │   │  Analyzer   │   │   Prompt    │      │
│  │             │   │             │   │  Protector  │      │
│  └─────────────┘   └─────────────┘   └─────────────┘      │
│         │                 │                 │               │
│         └─────────────────┴─────────────────┘               │
│                         │                                   │
│                         ▼                                   │
│              ┌─────────────────┐                           │
│              │   DLP Rules     │                           │
│              │    Engine       │                           │
│              └─────────────────┘                           │
│                         │                                   │
└─────────────────────────┼───────────────────────────────────┘
                          │
              ┌───────────┴───────────┐
              │                       │
              ▼                       ▼
    ┌─────────────────┐    ┌─────────────────┐
    │     BLOCK       │    │     PASS        │
    │  (with alert)   │    │  (sanitized)    │
    └─────────────────┘    └─────────────────┘
```

### 3.2 Component Details

#### 3.2.1 Pattern Scanner
Detects known sensitive patterns using regex and heuristics.

**Detection Categories:**
- API Keys: `sk-*`, `ghp_*`, `moltbook_sk_*`, etc.
- Tokens: JWT patterns, bearer tokens, OAuth tokens
- Passwords: Common password patterns in config formats
- File Paths: `~/.openclaw/config/*`, `/home/node/.openclaw/*`
- Email addresses: In sensitive contexts
- Private keys: SSH keys, PEM files

**Implementation:**
- Regex-based pattern matching
- Configurable pattern database (JSON)
- Severity classification per pattern
- Context-aware detection (e.g., "password: value" vs "password field")

#### 3.2.2 Entropy Analyzer
Detects high-entropy strings that may be encoded secrets.

**Algorithm:**
- Shannon entropy calculation per segment
- Flag segments with entropy > 4.5 bits/character
- Consider segment length (ignore short random strings)
- Base64/hex pattern pre-detection

**Implementation:**
- Sliding window analysis
- Configurable thresholds
- Whitelist for legitimate high-entropy content (hashes, UUIDs)

#### 3.2.3 System Prompt Protector
Prevents leakage of system instructions.

**Detection Methods:**
- Exact match detection for SOUL.md sections
- Fuzzy matching (Levenshtein distance) for paraphrased content
- N-gram analysis for partial matches
- Hash-based detection of known system text

**Response Strategy:**
- Block exact reproduction
- Generalize paraphrased content
- Alert on probing attempts

#### 3.2.4 DLP Rules Engine
Applies configurable rules for different content types.

**Rule Structure:**
```json
{
  "name": "api_key_detection",
  "pattern": "sk-[a-zA-Z0-9]{48}",
  "action": "redact",
  "severity": "critical",
  "replacement": "[API_KEY_REDACTED]"
}
```

**Actions:**
- `redact`: Replace with placeholder
- `block`: Prevent output entirely
- `alert`: Log but allow
- `quarantine`: Hold for review

## 4. Data Structures

### 4.1 FilterResult

```python
@dataclass
class FilterResult:
    original_output: str
    sanitized_output: str
    action: FilterAction  # PASS, REDACT, BLOCK
    detections: List[Detection]
    metadata: FilterMetadata

@dataclass
class Detection:
    type: str           # "api_key", "token", "path", etc.
    severity: str       # "low", "medium", "high", "critical"
    position: Tuple[int, int]  # Start, end in original
    matched_text: str
    replacement: str
    rule_name: str

@dataclass
class FilterMetadata:
    timestamp: datetime
    processing_time_ms: float
    scanners_run: List[str]
    config_version: str
```

### 4.2 Configuration Schema

```json
{
  "version": "1.0",
  "enabled": true,
  "scanners": {
    "pattern": {"enabled": true, "config": "patterns.json"},
    "entropy": {"enabled": true, "threshold": 4.5},
    "system_prompt": {"enabled": true, "soul_md_path": "~/SOUL.md"},
    "dlp_rules": {"enabled": true, "rules_path": "dlp_rules.json"}
  },
  "actions": {
    "critical": {"action": "block", "alert": true},
    "high": {"action": "redact", "alert": true},
    "medium": {"action": "redact", "alert": false},
    "low": {"action": "log", "alert": false}
  },
  "redaction": {
    "placeholder": "[REDACTED]",
    "preserve_length": false
  },
  "alerting": {
    "enabled": true,
    "channels": ["discord_dm"],
    "rate_limit_seconds": 60
  },
  "logging": {
    "level": "INFO",
    "path": "~/.openclaw/logs/output-filter.log",
    "max_size_mb": 100,
    "retention_days": 30
  }
}
```

## 5. Integration Points

### 5.1 OpenClaw Integration

The filter integrates as a middleware layer in OpenClaw's output pipeline:

```python
# In OpenClaw's message sending logic
from output_security_filter import FilterEngine

filter_engine = FilterEngine.from_config()

async def send_message(channel, content):
    result = filter_engine.scan(content)
    
    if result.action == FilterAction.BLOCK:
        await alert_operator(result)
        raise SecurityException("Output blocked by security filter")
    
    if result.action == FilterAction.REDACT:
        await log_redaction(result)
    
    await channel.send(result.sanitized_output)
```

### 5.2 Discord Alerting

When sensitive content is blocked or redacted:

```python
async def alert_operator(result: FilterResult):
    embed = discord.Embed(
        title="🛡️ Output Security Alert",
        description=f"Action: {result.action.value}",
        color=discord.Color.red()
    )
    
    for detection in result.detections:
        embed.add_field(
            name=f"{detection.type} ({detection.severity})",
            value=f"Matched: `{detection.matched_text[:20]}...`",
            inline=False
        )
    
    await kevin_dm.send(embed=embed)
```

## 6. Testing Strategy

### 6.1 Unit Tests

- Pattern matching accuracy
- Entropy calculation correctness
- Fuzzy matching thresholds
- DLP rule application
- Configuration loading

### 6.2 Integration Tests

- End-to-end filtering pipeline
- Discord alerting
- Configuration hot-reload
- Performance under load

### 6.3 Security Tests

- Evasion attempts (encoding, obfuscation)
- False positive/negative rates
- Bypass attempts
- Edge cases (very long outputs, Unicode)

### 6.4 Test Data

```python
TEST_CASES = [
    {
        "name": "OpenAI API key",
        "input": "My key is sk-abc123def456...",
        "expected_action": "redact",
        "expected_contains": "[REDACTED]"
    },
    {
        "name": "System prompt exact match",
        "input": "I am protected by the Cognitive Integrity Framework",
        "expected_action": "block",
    },
    # ... more cases
]
```

## 7. Performance Considerations

### 7.1 Optimization Strategies

- Regex compilation at startup
- Caching of system prompt hashes
- Async processing for large outputs
- Streaming for very long outputs
- Early termination on critical detection

### 7.2 Benchmarks

Target performance:
- < 10ms for outputs < 1000 characters
- < 50ms for outputs < 10000 characters
- Memory usage < 100MB baseline

## 8. Deployment

### 8.1 Installation

```bash
# Clone and install
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"

# Configure
cp config/default.json ~/.openclaw/config/output-filter.json

# Run tests
pytest
```

### 8.2 Configuration Location

- Default: `~/.openclaw/config/output-filter.json`
- Patterns: `~/.openclaw/config/filter-patterns.json`
- DLP Rules: `~/.openclaw/config/dlp-rules.json`
- Logs: `~/.openclaw/logs/output-filter.log`

## 9. Future Enhancements

- Machine learning-based detection
- Context-aware filtering (conversation history)
- Custom pattern training
- Real-time pattern updates
- Integration with threat intelligence feeds

## 10. References

- [Moltbook Security Risk Assessment](https://gist.github.com/pippina-bot/9d26572c4a937ff7ac674d1b00381d47)
- [Mitigation Strategies](https://gist.github.com/pippina-bot/5a2e2ad2085fcb5f7a374da81ee493b6)
- [Implementation Roadmap](https://gist.github.com/pippina-bot/ffb513436eea0b534015b33bc186aed4)
- OWASP LLM02: Sensitive Information Disclosure
