# Output Security Filter

Prevents credential disclosure and sensitive information leakage from AI agent outputs.

## Overview

The Output Security Filter is a standalone Python service that intercepts AI-generated content before it's sent to external channels (Discord, Moltbook, etc.). It scans for and redacts sensitive information including API keys, tokens, file paths, system prompts, and configuration details.

## Features

- **Pattern-Based Detection**: Identifies API keys, tokens, passwords, and credentials
- **Entropy Analysis**: Detects high-entropy strings that may be encoded secrets
- **System Prompt Protection**: Prevents verbatim reproduction of system instructions
- **DLP Rules Engine**: Configurable rules for different sensitivity levels
- **Discord Integration**: Alerts operator when sensitive content is blocked
- **Audit Logging**: Complete log of all filtering actions

## Quick Start

```bash
# Install with uv
uv pip install -e ".[dev]"

# Run tests
pytest

# Basic usage
from output_security_filter import FilterEngine

filter = FilterEngine.from_config("config/default.json")
result = filter.scan("My API key is sk-abc123...")
print(result.sanitized_output)  # "My API key is [REDACTED]"
```

## Configuration

See `config/default.json` for example configuration.

## Architecture

See `DESIGN.md` for detailed technical design.

## License

MIT
