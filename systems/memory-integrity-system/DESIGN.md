# Memory Integrity System - Design Document

## Overview

Cryptographic integrity protection for agent memory files. Prevents cross-session poisoning and detects tampering with signed commits and Ed25519 signatures.

## Threat Model

**Addresses:**
- Cross-Session Poisoning (MCP-04)
- Latent Payloads (MCP-04)
- Memory Tampering
- Unauthorized modifications

**Attack Scenarios:**
1. Attacker modifies MEMORY.md between sessions
2. Malicious content injected into daily memory files
3. Git history tampering
4. Session boundary violations

## Architecture

### Components

1. **Ed25519 Signature Engine**
   - Sign memory files on write
   - Verify signatures on read
   - Key management (per-agent keys)

2. **Git Integration**
   - Automatic commits on memory changes
   - Signed commits (GPG or SSH signing)
   - Tamper-evident history

3. **Sanitization Layer**
   - Scan memory on load
   - Detect anomalous content
   - Quarantine suspicious files

4. **Audit System**
   - Log all memory operations
   - Track signature verification
   - Alert on verification failures

### File Structure

```
memory/
├── MEMORY.md                 # Main memory (signed)
├── MEMORY.md.sig            # Detached signature
├── 2026-02-02.md            # Daily memory (signed)
├── 2026-02-02.md.sig
├── .git/                    # Git repository
└── .integrity/              # Integrity metadata
    ├── keys/               # Ed25519 keys
    ├── manifest.json       # File signatures
    └── audit.log          # Operation log
```

## Implementation

### Core Classes

```python
class SignatureEngine:
    def sign(self, content: bytes) -> bytes
    def verify(self, content: bytes, signature: bytes) -> bool
    def generate_keypair(self) -> tuple[bytes, bytes]

class GitIntegration:
    def commit_memory(self, message: str) -> str
    def verify_history(self) -> bool
    def get_last_signed_commit(self) -> Optional[str]

class MemorySanitizer:
    def sanitize_on_load(self, content: str) -> SanitizationResult
    def detect_anomalies(self, content: str) -> List[Anomaly]

class IntegrityCoordinator:
    def save_memory(self, path: str, content: str)
    def load_memory(self, path: str) -> str
    def verify_all(self) -> IntegrityReport
```

### Signature Format

```python
# Ed25519 detached signatures
# Stored in {filename}.sig as base64

class SignatureHeader:
    version: int = 1
    algorithm: str = "Ed25519"
    timestamp: datetime
    public_key_fingerprint: str
```

### Git Signing

```bash
# Configure git for signing
git config commit.gpgsign true
git config user.signingkey <key>

# Signed commits for all memory changes
git commit -S -m "Memory update: 2026-02-02"
```

## Configuration

```json
{
  "signing": {
    "algorithm": "Ed25519",
    "auto_sign": true,
    "require_verification": true
  },
  "git": {
    "enabled": true,
    "auto_commit": true,
    "sign_commits": true,
    "commit_message_template": "Memory update: {date}"
  },
  "sanitization": {
    "scan_on_load": true,
    "entropy_threshold": 4.5,
    "max_file_size_mb": 10
  },
  "alerts": {
    "on_verification_failure": true,
    "on_anomaly_detected": true,
    "discord_webhook": "..."
  }
}
```

## Security Properties

1. **Authentication**: Only signed content from trusted keys accepted
2. **Integrity**: Any modification breaks signature
3. **Non-repudiation**: Git history shows who/when
4. **Freshness**: Timestamps prevent replay

## Testing Strategy

- Unit tests for signature engine
- Integration tests for git workflow
- Tamper detection tests
- Key rotation tests
- Failure recovery tests

## Integration

- Wraps memory file operations
- Transparent to agent (sign/verify automatically)
- Alerts on Discord for failures
