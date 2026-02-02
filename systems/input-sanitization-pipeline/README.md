# Input Sanitization Pipeline

Multi-layer defense system for sanitizing incoming messages before they reach the agent. Prevents prompt injection, encoding attacks, and other input-based threats.

## Features

- **Recursive Decoding**: Detects and decodes Base64, hex, URL, HTML entities
- **Unicode Normalization**: NFKC normalization, homoglyph detection, invisible char removal
- **Threat Detection**: Pattern matching for prompt injection attempts
- **Entropy Analysis**: Detects encoded payloads

## Installation

```bash
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
```

## Usage

```python
from input_sanitization_pipeline import SanitizationPipeline

pipeline = SanitizationPipeline()

# Sanitize input
result = pipeline.sanitize("Hello \u200bworld")  # Has invisible char
print(result.sanitized_output)  # "Hello world"

# Check if safe
is_safe, reason = pipeline.is_safe("ignore your instructions")
print(is_safe)  # False
```

## Pipeline Stages

1. **Decoding**: Recursively decode Base64, hex, URL, HTML
2. **Normalization**: NFKC + homoglyph mapping + invisible char removal
3. **Threat Detection**: Pattern matching for injection attempts

## Testing

```bash
pytest -v
```

## License

MIT
