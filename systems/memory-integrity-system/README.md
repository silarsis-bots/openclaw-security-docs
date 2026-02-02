# Memory Integrity System

Cryptographic integrity protection for agent memory files. Prevents cross-session poisoning with Ed25519 signatures and git version control.

## Features

- **Ed25519 Signatures**: Sign all memory files on write, verify on read
- **Git Integration**: Automatic commits with tamper-evident history
- **Sanitization**: Anomaly detection for suspicious content
- **Key Management**: Automatic key generation and secure storage

## Installation

```bash
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
```

## Usage

```python
from memory_integrity_system import IntegrityCoordinator

coordinator = IntegrityCoordinator()

# Save memory (auto-signed and committed)
coordinator.save_memory("2026-02-02.md", "Memory content")

# Load memory (auto-verified)
content = coordinator.load_memory("2026-02-02.md")

# Verify all files
report = coordinator.verify_all()
print(f"Valid: {report.valid_signatures}")
```

## File Structure

```
memory/
├── MEMORY.md           # Main memory file
├── MEMORY.md.sig       # Detached signature
├── 2026-02-02.md       # Daily memory
├── 2026-02-02.md.sig   # Signature
└── .git/               # Git repository
```

## Testing

```bash
pytest -v
```

## License

MIT
