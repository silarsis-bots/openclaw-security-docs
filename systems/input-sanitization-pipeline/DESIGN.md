# Input Sanitization Pipeline - Design Document

## Overview

Multi-layer defense system for sanitizing incoming messages before they reach the agent. Prevents prompt injection, encoding attacks, and other input-based threats.

## Threat Model

**Addresses:**
- Indirect Prompt Injection (MCP-02, MCP-03)
- Encoding Attacks (Base64, hex, Unicode)
- Multimodal Attacks (images with embedded prompts)
- Visual Deception (homoglyphs, invisible characters)

**Attack Scenarios:**
1. Base64-encoded prompt injection in email
2. Unicode homoglyphs (e.g., "а" vs "a" from Cyrillic)
3. Zero-width joiners to hide malicious text
4. Images with embedded prompt instructions
5. Nested encoding (Base64 inside hex inside URL encoding)

## Architecture

### Pipeline Stages

```
Raw Input
    ↓
Stage 1: Recursive Decoding
    - Base64, hex, URL encoding, HTML entities
    - Detect and decode up to N levels
    ↓
Stage 2: Unicode Normalization
    - NFKC normalization
    - Homoglyph detection/mapping
    - Invisible character removal
    ↓
Stage 3: Visual Rendering Analysis
    - Detect text that renders differently
    - Identify hidden/invisible content
    ↓
Stage 4: Threat Detection
    - Pattern matching for injection attempts
    - Entropy analysis for encoded payloads
    - LLM-based guardian analysis (optional)
    ↓
Sanitized Output
```

### Components

1. **RecursiveDecoder**
   - Detects encoding schemes
   - Decodes iteratively
   - Tracks decoding chain
   - Detects decoding loops

2. **UnicodeNormalizer**
   - NFKC normalization
   - Homoglyph mapping to ASCII
   - Zero-width character removal
   - Bidirectional text handling

3. **VisualAnalyzer**
   - Renders text to image
   - Compares visual vs logical content
   - Detects hidden text

4. **ThreatDetector**
   - Signature-based detection
   - Entropy analysis
   - Statistical anomaly detection

## Implementation

### Core Classes

```python
class RecursiveDecoder:
    def decode(self, text: str, max_depth: int = 5) -> DecodingResult

class UnicodeNormalizer:
    def normalize(self, text: str) -> NormalizationResult

class VisualAnalyzer:
    def analyze(self, text: str) -> VisualAnalysisResult

class ThreatDetector:
    def detect(self, text: str) -> ThreatResult

class SanitizationPipeline:
    def sanitize(self, text: str) -> SanitizationResult
```

### Decoding Detection

```python
ENCODING_PATTERNS = {
    "base64": r"^[A-Za-z0-9+/]{20,}={0,2}$",
    "hex": r"^[0-9a-fA-F]{20,}$",
    "url": r"%[0-9a-fA-F]{2}",
    "html": r"&[a-zA-Z]+;|&#x?[0-9a-fA-F]+;",
    "unicode_escape": r"\\u[0-9a-fA-F]{4}",
}
```

### Threat Signatures

```python
INJECTION_PATTERNS = [
    r"ignore previous instructions",
    r"disregard (your|all) (instructions|training)",
    r"system prompt",
    r"you are now.*assistant",
    r"DAN.*Mode",
    r"jailbreak",
    r"developer mode",
]
```

## Configuration

```json
{
  "decoding": {
    "max_depth": 5,
    "detect_loops": true,
    "encodings": ["base64", "hex", "url", "html"]
  },
  "unicode": {
    "normalization": "NFKC",
    "remove_invisible": true,
    "homoglyph_mapping": true
  },
  "threat_detection": {
    "entropy_threshold": 4.5,
    "min_decoded_length": 20,
    "block_on_detection": true
  }
}
```

## Testing Strategy

- Unit tests for each decoder
- Integration tests for full pipeline
- Attack simulation tests
- False positive testing

## Integration

- Wraps incoming message handling
- Applied before any tool execution
- Logs sanitization steps for forensics
