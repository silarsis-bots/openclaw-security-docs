# Content Guardrails Service - Design Document

## Overview

Rule-based content guardrails for filtering both input and output. Provides policy enforcement, PII detection, toxic content filtering, and topic restrictions.

## Threat Model

**Addresses:**
- Prompt Injection (MCP-02, MCP-03)
- Information Disclosure (MCP-07)
- Toxic/Harmful Content
- Topic Violations
- PII Leakage

## Architecture

### Components

1. **Rule Engine**
   - Pattern-based rules (regex, keywords)
   - Action definitions (block, redact, warn, allow)
   - Rule priorities and conflicts

2. **PII Detector**
   - Email addresses
   - Phone numbers
   - Credit cards
   - SSN/tax IDs
   - Names (optional)

3. **Toxicity Filter**
   - Profanity detection
   - Hate speech patterns
   - Harassment indicators

4. **Topic Guardrails**
   - Allowed/blocked topics
   - Context-aware filtering

## Implementation

### Core Classes

```python
class Rule:
    name: str
    pattern: str  # regex
    action: Action
    severity: Severity
    description: str

class RuleEngine:
    def evaluate(self, content: str) -> List[RuleMatch]

class PIIDetector:
    def detect(self, content: str) -> List[PIIMatch]

class GuardrailsService:
    def check_input(self, content: str) -> GuardrailResult
    def check_output(self, content: str) -> GuardrailResult
```

### Rule Format

```json
{
  "rules": [
    {
      "name": "block_pii_email",
      "pattern": "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}",
      "action": "redact",
      "severity": "high",
      "description": "Email address detected"
    },
    {
      "name": "block_credit_card",
      "pattern": "\\b(?:\\d{4}[- ]?){3}\\d{4}\\b",
      "action": "block",
      "severity": "critical"
    }
  ]
}
```

## Configuration

- JSON-based rule definitions
- Hot-reload support
- Rule versioning

## Testing

- Rule matching tests
- PII detection accuracy
- False positive testing
