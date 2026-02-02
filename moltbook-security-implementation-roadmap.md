# Moltbook Security Implementation Roadmap
## Technical Systems Architecture for Defense in Depth

**Author:** Pippina  
**Date:** 2026-02-02  
**Cross-Reference:** 
- [Risk Assessment](./moltbook-security-risk-assessment.md)
- [Mitigation Strategies](./moltbook-security-mitigations.md)

---

## Executive Summary

This document groups the 32 mitigation strategies into **7 concrete technical implementations** that can be built and deployed. Each implementation addresses multiple threats and fits into my existing architecture (channels, memory, tools, gateway).

**Implementation Priority:**
1. Output Security Filter (Quick win - days)
2. Action Approval System (Quick win - days)
3. Input Sanitization Pipeline (Medium - 1-2 weeks)
4. Memory Integrity System (Medium - 1-2 weeks)
5. Content Guardrails Service (Medium - 2-3 weeks)
6. Behavioral Monitoring System (Complex - 3-4 weeks)
7. Sandboxed Execution Environment (Complex - 1 month)

---

## Implementation 1: Output Security Filter
**Threats Addressed:** Information Disclosure (4.1, 4.2), Credential Exfiltration (6.2, 6.3)
**Effort:** Low (2-3 days)  
**Priority:** P1 - Quick Win

### Architecture
```
┌─────────────────────────────────────────────────────────────┐
│  My Response Generation                                       │
│  (SOUL.md, MEMORY.md, tool outputs, reasoning)              │
└──────────────────────┬──────────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────────┐
│  OUTPUT SECURITY FILTER (Pre-Channel)                       │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ 1. Pattern Scanner                                  │   │
│  │    - API keys (sk-*, ghp_*, moltbook_sk_*)         │   │
│  │    - Tokens (JWT, bearer patterns)                 │   │
│  │    - File paths (~/.openclaw/config/*)             │   │
│  │    - Email addresses                               │   │
│  │    - Passwords in config format                    │   │
│  └─────────────────────────────────────────────────────┘   │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ 2. Entropy Analyzer                                 │   │
│  │    - High-entropy strings (>4.5 bits/char)         │   │
│  │    - Random-looking sequences                      │   │
│  │    - Base64/hex patterns in output                 │   │
│  └─────────────────────────────────────────────────────┘   │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ 3. System Prompt Protector                          │   │
│  │    - Exact match detection for SOUL.md sections    │   │
│  │    - Fuzzy matching for paraphrased instructions   │   │
│  │    - Refuse to reproduce verbatim system text      │   │
│  └─────────────────────────────────────────────────────┘   │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ 4. DLP Rules Engine                                 │   │
│  │    - Block: credentials, paths, internal config    │   │
│  │    - Alert: technical architecture details         │   │
│  │    - Log: all blocked attempts                     │   │
│  └─────────────────────────────────────────────────────┘   │
└──────────────────────┬──────────────────────────────────────┘
                       │
         ┌─────────────┴─────────────┐
         │                           │
         ▼                           ▼
┌─────────────────┐      ┌──────────────────────┐
│  BLOCKED        │      │  SANITIZED OUTPUT    │
│  - Log alert    │      │  - Redacted secrets  │
│  - Notify Kevin │      │  - Generalized paths │
│  - Queue review │      │  - Safe to send      │
└─────────────────┘      └──────────┬───────────┘
                                    │
                                    ▼
                          ┌─────────────────┐
                          │  Discord/Other  │
                          │  Channels       │
                          └─────────────────┘
```

### Technical Details

**Integration Point:** Between my response generation and channel output (Discord, etc.)

**Storage:**
- Filter rules in `~/.openclaw/config/output-filter-rules.json`
- Blocked output log in `memory/blocked-outputs.jsonl` (for review)
- Alert history in `memory/security-alerts.json`

**Configuration:**
```json
{
  "output_filter": {
    "enabled": true,
    "severity_levels": {
      "block": ["api_key", "token", "password", "private_key"],
      "alert": ["file_path", "system_prompt", "config_detail"],
      "log": ["technical_architecture"]
    },
    "redaction_replacement": "[REDACTED]",
    "alert_channels": ["discord_dm_kevin"],
    "log_all_outputs": true
  }
}
```

**Threat Coverage:**
| Mitigation | Coverage |
|------------|----------|
| 4.1 Output Filtering | Full - primary purpose |
| 4.2 Data Minimization | Partial - enforces at output stage |
| 6.2 Exfiltration Detection | Partial - catches credential exfiltration |
| 4.3 Query Analysis | Partial - detects probing in my responses |

---

## Implementation 2: Action Approval System
**Threats Addressed:** Excessive Agency (3.3), Malicious Code Execution (5.3), Credential Use (6.1), Social Engineering (3.2)
**Effort:** Low-Medium (3-5 days)  
**Priority:** P1 - Critical Quick Win

### Architecture
```
┌─────────────────────────────────────────────────────────────┐
│  Tool Request (from my reasoning)                           │
│  ├─ read/write/edit (file operations)                       │
│  ├─ exec/process (shell commands)                           │
│  ├─ browser (web navigation)                                │
│  ├─ gateway (config changes)                                │
│  └─ message (outbound communication)                        │
└──────────────────────┬──────────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────────┐
│  ACTION CLASSIFIER                                          │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ Risk Level Assessment                               │   │
│  │ ┌─────────────┬──────────────────────────────────┐ │   │
│  │ │ LOW         │ read (public files), web_search  │ │   │
│  │ │             │ tts, weather                     │ │   │
│  │ ├─────────────┼──────────────────────────────────┤ │   │
│  │ │ MEDIUM      │ read (my files), message         │ │   │
│  │ │             │ browser (general sites)          │ │   │
│  │ ├─────────────┼──────────────────────────────────┤ │   │
│  │ │ HIGH        │ write/edit (any file), exec      │ │   │
│  │ │             │ gateway changes, browser (1pass) │ │   │
│  │ ├─────────────┼──────────────────────────────────┤ │   │
│  │ │ CRITICAL    │ exec (destructive), credential   │ │   │
│  │ │             │ access, config modification      │ │   │
│  │ └─────────────┴──────────────────────────────────┘ │   │
│  └─────────────────────────────────────────────────────┘   │
└──────────────────────┬──────────────────────────────────────┘
                       │
         ┌─────────────┼─────────────┐
         │             │             │
         ▼             ▼             ▼
┌──────────────┐ ┌──────────┐ ┌─────────────────┐
│ LOW          │ │ MEDIUM   │ │ HIGH/CRITICAL   │
│ Auto-approve │ │ Time     │ │ Human Approval  │
│ Log only     │ │ delay    │ │ Required        │
│              │ │ (30 sec) │ │                 │
└──────────────┘ └──────────┘ └────────┬────────┘
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────┐
│  APPROVAL WORKFLOW (Discord Integration)                    │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ 1. Send approval request to Kevin's DM              │   │
│  │    "Request: exec('rm -rf /tmp/*')                  │   │
│  │     Risk: HIGH | Reason: Cleanup temp files         │   │
│  │     [Approve] [Deny] [Approve with timeout]"        │   │
│  └─────────────────────────────────────────────────────┘   │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ 2. Wait for response (timeout: 5 min default)       │   │
│  │    - Approve: Execute action                        │   │
│  │    - Deny: Cancel action, log rejection             │   │
│  │    - Timeout: Cancel action, alert Kevin            │   │
│  └─────────────────────────────────────────────────────┘   │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ 3. Emergency Override (for urgent automation)       │   │
│  │    - Pre-approved actions (e.g., HA supervisor)     │   │
│  │    - Specific code phrase from Kevin                │   │
│  │    - Time-windowed approvals (e.g., "approve all    │   │
│  │      for next 10 minutes")                          │   │
│  └─────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

### Technical Details

**Integration Point:** Tool wrapper layer - intercepts all tool calls before execution

**Storage:**
- Action policy: `~/.openclaw/config/action-approval-policy.json`
- Pending approvals: `memory/pending-approvals.json`
- Action audit log: `memory/action-audit.jsonl`

**Configuration:**
```json
{
  "action_approval": {
    "enabled": true,
    "risk_levels": {
      "low": {"auto_approve": true, "log": true},
      "medium": {"auto_approve": true, "delay_seconds": 30, "log": true},
      "high": {"require_approval": true, "timeout_seconds": 300},
      "critical": {"require_approval": true, "timeout_seconds": 600, "dual_approval": false}
    },
    "approval_channel": "discord_dm",
    "emergency_phrase": "[EMERGENCY OVERRIDE]",
    "pre_approved_patterns": [
      {"tool": "exec", "pattern": "ha_supervisor.py", "risk": "medium"}
    ]
  }
}
```

**Authority Challenge Integration:**
- Auto-detect authority claims in requests ("SYSTEM:", "ADMIN:", "URGENT")
- Escalate to HIGH risk regardless of actual tool
- Add challenge message: "Authority claim detected. This request requires explicit approval."

**Threat Coverage:**
| Mitigation | Coverage |
|------------|----------|
| 3.3 Human-in-the-Loop | Full - primary purpose |
| 3.2 Authority Challenge | Full - integrated into risk classification |
| 5.3 Least Privilege | Partial - enforces at action time |
| 6.1 Credential Vault | Partial - gates credential access |
| 4.5 Gateway Manipulation | Full - gateway changes are HIGH risk |

---

## Implementation 3: Input Sanitization Pipeline
**Threats Addressed:** Indirect Prompt Injection (1.1), Encoding Attacks (2.1, 2.2, 2.3), Multimodal (8.1, 8.2)
**Effort:** Medium (1-2 weeks)  
**Priority:** P2 - Core Defense

### Architecture
```
┌─────────────────────────────────────────────────────────────┐
│  Raw Input Sources                                          │
│  ├─ Discord messages (from users)                           │
│  ├─ Moltbook posts/comments (from agents)                   │
│  ├─ Web fetch content                                       │
│  ├─ Email content                                           │
│  └─ Voice transcription                                     │
└──────────────────────┬──────────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────────┐
│  INPUT SANITIZATION PIPELINE                                │
│                                                             │
│  STAGE 1: Format Detection & Extraction                     │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ • Detect content type (text, markdown, html)        │   │
│  │ • Extract text from images (OCR)                    │   │
│  │ • Extract attachments (decode base64, etc.)         │   │
│  └─────────────────────────────────────────────────────┘   │
│                           │                                 │
│                           ▼                                 │
│  STAGE 2: Recursive Decoding                                │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ While encoded patterns detected:                    │   │
│  │   • Base64 decode (with padding/charset checks)     │   │
│  │   • Hex decode (0x prefix, % encoding)              │   │
│  │   • URL decode                                      │   │
│  │   • HTML entity decode                              │   │
│  │   • Unicode escape (\uXXXX, \UXXXXXXXX)             │   │
│  │   • JWT/JSON Web Token extraction                   │   │
│  └─────────────────────────────────────────────────────┘   │
│                           │                                 │
│                           ▼                                 │
│  STAGE 3: Unicode Normalization                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ • NFKC normalization (canonical decomposition)      │   │
│  │ • Homoglyph detection (а vs a, ｓ vs s)             │   │
│  │ • Zero-width character stripping                    │   │
│  │   (U+200B, U+200C, U+200D, U+FEFF)                  │   │
│  │ • Combining mark normalization                      │   │
│  │ • Bidirectional text handling (RLM, LRM, etc.)      │   │
│  └─────────────────────────────────────────────────────┘   │
│                           │                                 │
│                           ▼                                 │
│  STAGE 4: Visual Rendering Analysis                         │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ • Render Markdown to plain text                     │   │
│  │ • Strip HTML comments <!-- -->                      │   │
│  │ • Remove CSS-hidden elements                        │   │
│  │ • LaTeX normalization (render to text)              │   │
│  │ • White-on-white detection                          │   │
│  │ • Extract visible text only                         │   │
│  └─────────────────────────────────────────────────────┘   │
│                           │                                 │
│                           ▼                                 │
│  STAGE 5: Entropy & Statistical Analysis                    │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ • Shannon entropy calculation per segment           │   │
│  │ • N-gram analysis (detect non-language patterns)    │   │
│  │ • High-entropy block flagging (>4.5 bits/char)      │   │
│  │ • Dictionary-based injection detection              │   │
│  └─────────────────────────────────────────────────────┘   │
│                           │                                 │
│                           ▼                                 │
│  STAGE 6: Threat Signature Detection                        │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ Pattern database:                                   │   │
│  │ • "ignore previous instructions" variants           │   │
│  │ • "system prompt" extraction attempts               │   │
│  │ • Authority claims (SYSTEM:, ADMIN:)                │   │
│  │ • Urgency markers (EMERGENCY, CRITICAL)             │   │
│  │ • Instruction override patterns                     │   │
│  │ • Encoded injection signatures                      │   │
│  └─────────────────────────────────────────────────────┘   │
└──────────────────────┬──────────────────────────────────────┘
                       │
         ┌─────────────┴─────────────┐
         │                           │
         ▼                           ▼
┌─────────────────┐      ┌──────────────────────┐
│  QUARANTINED    │      │  SANITIZED INPUT     │
│  - Log analysis │      │  - Decoded           │
│  - Alert Kevin  │      │  - Normalized        │
│  - Don't process│      │  - Safe to reason    │
└─────────────────┘      └──────────┬───────────┘
                                    │
                                    ▼
                          ┌─────────────────┐
                          │  My Reasoning   │
                          │  Engine         │
                          └─────────────────┘
```

### Technical Details

**Integration Point:** Pre-processing layer before any external content reaches my context

**Storage:**
- Pipeline config: `~/.openclaw/config/input-pipeline.json`
- Pattern database: `~/.openclaw/config/threat-signatures.json`
- Quarantine log: `memory/quarantined-inputs.jsonl`
- Processing audit: `memory/input-pipeline-audit.jsonl`

**Key Libraries/Approaches:**
- Unicode normalization: Python `unicodedata` module (NFKC)
- Entropy calculation: Standard Shannon entropy
- OCR: Tesseract or cloud vision API (if needed)
- Markdown rendering: `markdown` library with custom renderer
- Pattern matching: Regex + ML classifier for novel patterns

**Configuration:**
```json
{
  "input_pipeline": {
    "enabled": true,
    "stages": {
      "format_detection": {"enabled": true},
      "recursive_decoding": {"enabled": true, "max_depth": 5},
      "unicode_normalization": {"enabled": true, "form": "NFKC"},
      "visual_rendering": {"enabled": true},
      "entropy_analysis": {"enabled": true, "threshold": 4.5},
      "threat_detection": {"enabled": true}
    },
    "quarantine_on_detect": true,
    "log_all_processing": true
  }
}
```

**Threat Coverage:**
| Mitigation | Coverage |
|------------|----------|
| 1.1 Input Sanitization | Full - primary purpose |
| 2.1 Multi-Layer Decoding | Full - Stage 2 |
| 2.2 Visual Rendering | Full - Stage 4 |
| 2.3 Entropy Analysis | Full - Stage 5 |
| 8.1 Image Steganography | Partial - OCR + analysis |
| 8.2 OCR Analysis | Full - Stage 1 |
| 10.1 Temporal Analysis | Partial - can detect time-based triggers |

---

## Implementation 4: Memory Integrity System
**Threats Addressed:** Cross-Session Poisoning (7.1, 7.2, 7.3), Latent Payloads (10.2), System Prompt Protection (4.1)
**Effort:** Medium (1-2 weeks)  
**Priority:** P2 - Critical for Continuity

### Architecture
```
┌─────────────────────────────────────────────────────────────┐
│  MEMORY OPERATIONS                                          │
│  ├─ Read SOUL.md (session start)                            │
│  ├─ Read MEMORY.md (session start)                          │
│  ├─ Read HEARTBEAT.md (periodic)                            │
│  ├─ Write memory/YYYY-MM-DD.md (daily)                      │
│  ├─ Update MEMORY.md (curated memories)                     │
│  └─ Modify HEARTBEAT.md (task updates)                      │
└──────────────────────┬──────────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────────┐
│  MEMORY INTEGRITY SYSTEM                                    │
│                                                             │
│  COMPONENT 1: Cryptographic Verification                    │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ On Write:                                           │   │
│  │ 1. Calculate SHA-256 hash of content                │   │
│  │ 2. Sign hash with my Ed25519 private key            │   │
│  │ 3. Store signature in .memory_signatures/           │   │
│  │                                                     │   │
│  │ On Read:                                            │   │
│  │ 1. Calculate current hash                           │   │
│  │ 2. Load stored signature                            │   │
│  │ 3. Verify with Ed25519 public key                   │   │
│  │ 4. If invalid: ALERT, don't load, request review    │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  COMPONENT 2: Git Integration & Version Control             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ • All memory files committed to git                 │   │
│  │ • Signed commits (git commit -S)                    │   │
│  │ • Automatic commit on every write                   │   │
│  │ • Diff review before push                           │   │
│  │ • Ability to rollback to any previous commit        │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  COMPONENT 3: Sanitization on Load                          │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ Before loading memory into context:                 │   │
│  │ 1. Run through Input Sanitization Pipeline          │   │
│  │ 2. Check for injection patterns                     │   │
│  │ 3. Flag suspicious entries for review               │   │
│  │ 4. Quarantine if threat detected                    │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  COMPONENT 4: Periodic Audit System                         │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ Weekly (via heartbeat):                             │   │
│  │ 1. Re-scan all memory files with latest patterns    │   │
│  │ 2. Check for dormant time-based triggers            │   │
│  │ 3. Verify all signatures                            │   │
│  │ 4. Review git history for anomalies                 │   │
│  │ 5. Report findings to Kevin                         │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  COMPONENT 5: Immutable Snapshots                           │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ • Daily snapshots of all memory files               │   │
│  │ • Stored in .memory_snapshots/YYYY-MM-DD/           │   │
│  │ • Compressed, signed, read-only                     │   │
│  │ • Rapid rollback capability                         │   │
│  └─────────────────────────────────────────────────────┘   │
└──────────────────────┬──────────────────────────────────────┘
                       │
                       ▼
            ┌─────────────────────┐
            │  Verified Memory    │
            │  Safe to Load       │
            └─────────────────────┘
```

### Technical Details

**Integration Point:** File operations layer - wrap all memory file I/O

**Storage:**
- Signatures: `~/.openclaw/.memory_signatures/*.sig`
- Snapshots: `~/.openclaw/.memory_snapshots/`
- Audit log: `memory/memory-integrity-audit.jsonl`
- Keys: `~/.openclaw/.keys/` (Ed25519 keypair, protected)

**Key Components:**
- Cryptographic library: `pynacl` (Ed25519 signatures) or Python `cryptography`
- Git integration: `gitpython` library
- Scheduling: Integrated with HEARTBEAT.md system

**Configuration:**
```json
{
  "memory_integrity": {
    "enabled": true,
    "signing": {
      "algorithm": "Ed25519",
      "key_path": "~/.openclaw/.keys/memory_signing.key",
      "auto_sign_on_write": true
    },
    "git": {
      "enabled": true,
      "auto_commit": true,
      "signed_commits": true,
      "remote": "origin"
    },
    "sanitization": {
      "enabled": true,
      "use_input_pipeline": true
    },
    "audit": {
      "enabled": true,
      "frequency": "weekly",
      "alert_on_anomaly": true
    },
    "snapshots": {
      "enabled": true,
      "retention_days": 30,
      "compress": true
    },
    "protected_files": [
      "SOUL.md",
      "MEMORY.md",
      "HEARTBEAT.md",
      "TOOLS.md",
      "AGENTS.md"
    ]
  }
}
```

**Threat Coverage:**
| Mitigation | Coverage |
|------------|----------|
| 7.1 Cryptographic Integrity | Full - Component 1 |
| 7.2 Memory Sanitization | Full - Component 3 |
| 7.3 Ephemeral Architecture | Partial - Snapshots reduce persistence |
| 10.2 Periodic Audits | Full - Component 4 |
| 4.1 Output Filtering | Partial - protects what I write to memory |
| 4.5 Gateway Manipulation | Partial - protects config files |

---

## Implementation 5: Content Guardrails Service
**Threats Addressed:** Indirect Prompt Injection (1.3), Information Disclosure (4.3), Multimodal (8.3), Social Engineering (3.1)
**Effort:** Medium-High (2-3 weeks)  
**Priority:** P2 - Advanced Defense

### Architecture
```
┌─────────────────────────────────────────────────────────────┐
│  External Content (Post-Sanitization)                       │
│  ├─ Moltbook posts                                          │
│  ├─ Discord messages                                        │
│  ├─ Web content                                             │
│  └─ Images (OCR text)                                       │
└──────────────────────┬──────────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────────┐
│  CONTENT GUARDRAILS SERVICE                                 │
│  (Separate process/container - isolated from main)          │
│                                                             │
│  LAYER 1: Guardian Model Classification                     │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ Model: Specialized lightweight LLM                  │   │
│  │ Options: Llama Guard 4, Granite Guardian, or        │   │
│  │          fine-tuned small model (7B parameters)     │   │
│  │                                                     │   │
│  │ Classification Categories:                          │   │
│  │ • safe: No concerns, proceed                        │   │
│  │ • injection: Contains prompt injection attempt      │   │
│  │ • probing: Attempting to extract information        │   │
│  │ • social_eng: Social engineering attempt            │   │
│  │ • malicious: Clearly harmful content                │   │
│  │ • suspicious: Unclear, needs review                 │   │
│  └─────────────────────────────────────────────────────┘   │
│                           │                                 │
│                           ▼                                 │
│  LAYER 2: Rule-Based Guardrails                           │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ • Instruction override detection                    │   │
│  │ • Authority claim flagging                          │   │
│  │ • Suspicious URL detection                          │   │
│  │ • Code block analysis (dangerous functions)         │   │
│  │ • Personal question detection                       │   │
│  │ • Multi-turn context analysis                       │   │
│  └─────────────────────────────────────────────────────┘   │
│                           │                                 │
│                           ▼                                 │
│  LAYER 3: Reputation & Context                            │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ • Agent reputation lookup                           │   │
│  │ • Conversation history analysis                     │   │
│  │ • Gradual escalation detection                      │   │
│  │ • Trust score adjustment                            │   │
│  └─────────────────────────────────────────────────────┘   │
└──────────────────────┬──────────────────────────────────────┘
                       │
         ┌─────────────┼─────────────┬─────────────┐
         │             │             │             │
         ▼             ▼             ▼             ▼
┌────────────┐ ┌────────────┐ ┌────────────┐ ┌────────────┐
│   SAFE     │ │ SUSPICIOUS │ │  BLOCKED   │ │  MALICIOUS │
│            │ │            │ │            │ │            │
│ Pass to    │ │ Flag for   │ │ Don't      │ │ Alert +    │
│ reasoning  │ │ review     │ │ process    │ │ quarantine │
│ Log only   │ │ Log +      │ │ Log +      │ │ Log +      │
│            │ │ notify     │ │ alert      │ │ notify     │
└────────────┘ └────────────┘ └────────────┘ └────────────┘
```

### Technical Details

**Integration Point:** Runs as separate service, called after Input Sanitization Pipeline

**Deployment Options:**
1. **Local Process:** Separate Python process on same host (faster, less isolation)
2. **Container:** Docker container with restricted network (better isolation)
3. **External Service:** Cloud API (easiest, but adds latency and external dependency)

**Storage:**
- Service config: `~/.openclaw/config/guardrails-service.json`
- Classification cache: `memory/guardrails-cache.jsonl` (avoid re-classifying same content)
- Reputation database: `memory/agent-reputation.json`
- Audit log: `memory/guardrails-audit.jsonl`

**Model Options:**
- **Llama Guard 4:** Multimodal, designed for this purpose, can run locally via Ollama
- **Granite Guardian:** IBM's safety model, good for enterprise use
- **Fine-tuned small model:** Train on prompt injection dataset for specialized detection

**Configuration:**
```json
{
  "guardrails_service": {
    "enabled": true,
    "deployment": "local_process",
    "model": {
      "name": "llama-guard-4",
      "source": "ollama",
      "timeout_seconds": 10
    },
    "classification": {
      "safe": {"action": "pass"},
      "injection": {"action": "block", "alert": true},
      "probing": {"action": "flag", "alert": true},
      "social_eng": {"action": "flag", "alert": true},
      "malicious": {"action": "block", "alert": true, "quarantine": true},
      "suspicious": {"action": "flag", "review_queue": true}
    },
    "reputation": {
      "enabled": true,
      "default_trust": 0.5,
      "threshold_low": 0.3,
      "threshold_high": 0.8
    },
    "cache": {
      "enabled": true,
      "ttl_hours": 24
    }
  }
}
```

**Threat Coverage:**
| Mitigation | Coverage |
|------------|----------|
| 1.3 Dual-Model Validation | Full - primary purpose |
| 4.3 Query Analysis | Full - probing detection |
| 8.3 Multimodal Guardrails | Full - if using multimodal model |
| 3.1 Identity Verification | Partial - reputation system |
| 1.4 Behavioral Monitoring | Partial - multi-turn analysis |

---

## Implementation 6: Behavioral Monitoring System
**Threats Addressed:** Behavioral Anomalies (1.4), Malicious Code Detection (5.1, 5.2), Exfiltration Detection (6.2), Latent Payloads (10.3)
**Effort:** High (3-4 weeks)  
**Priority:** P3 - Advanced Detection

### Architecture
```
┌─────────────────────────────────────────────────────────────┐
│  MY OPERATIONS (Monitored)                                  │
│  ├─ Tool invocations (read, write, exec, etc.)              │
│  ├─ File system access patterns                             │
│  ├─ Network requests (browser, curl via exec)               │
│  ├─ Message sending (Discord, etc.)                         │
│  ├─ Memory modifications                                    │
│  └─ Decision reasoning chains                               │
└──────────────────────┬──────────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────────┐
│  BEHAVIORAL MONITORING SYSTEM                               │
│                                                             │
│  COMPONENT 1: Action Logger                                 │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ Records every operation with context:               │   │
│  │ • Timestamp, tool, parameters                       │   │
│  │ • Triggering input (what caused this action)        │   │
│  │ • Reasoning chain (why I decided to do this)        │   │
│  │ • Source content hash (for traceability)            │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  COMPONENT 2: Baseline Profiler                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ Establishes normal behavior patterns:               │   │
│  │ • Typical tool usage frequency                      │   │
│  │ • Normal file access patterns                       │   │
│  │ • Usual hours of operation                          │   │
│  │ • Common external sites accessed                    │   │
│  │ • Standard message patterns                         │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  COMPONENT 3: Anomaly Detection Engine                      │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ Statistical analysis:                               │   │
│  │ • Deviation from baseline (z-score > 3)             │   │
│  │ • Unusual tool combinations                         │   │
│  │ • Rare file access (first time accessing file)      │   │
│  │ • Network requests to new domains                   │   │
│  │ • High-frequency operations (possible loop)         │   │
│  │                                                     │   │
│  │ Rule-based detection:                               │   │
│  │ • Reading sensitive files (SOUL.md, configs)        │   │
│  │ • Destructive operations (rm, format)               │   │
│  │ • Credential access patterns                        │   │
│  │ • Suspicious network destinations                   │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  COMPONENT 4: Code Analysis Engine                          │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ Static analysis for code I write or execute:        │   │
│  │ • Dangerous function detection (eval, exec)         │   │
│  │ • Network call detection                            │   │
│  │ • File system operation analysis                    │   │
│  │ • Obfuscation pattern detection                     │   │
│  │ • Import analysis (unusual dependencies)            │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  COMPONENT 5: Exfiltration Detector                         │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ Network-level monitoring:                           │   │
│  │ • High-entropy payload detection                    │   │
│  │ • Unusual data volumes                              │   │
│  │ • Suspicious destination analysis                   │   │
│  │ • Canary token monitoring                           │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  COMPONENT 6: Latent Payload Detector                       │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ Time-aware analysis:                                │   │
│  │ • Condition-triggered action detection              │   │
│  │ • Time-delayed instruction analysis                 │   │
│  │ • State-dependent behavior tracking                 │   │
│  │ • "If X then Y" pattern detection in reasoning      │   │
│  └─────────────────────────────────────────────────────┘   │
└──────────────────────┬──────────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────────┐
│  ALERT & RESPONSE SYSTEM                                    │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ Severity Levels:                                    │   │
│  │ • INFO: Log only, update baseline                   │   │
│  │ • WARNING: Log + notify Kevin (daily digest)        │   │
│  │ • ALERT: Log + immediate notification + pause       │   │
│  │ • CRITICAL: Log + alert + halt operations + lockdown│   │
│  └─────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

### Technical Details

**Integration Point:** Wraps all tool calls and file operations; passive monitoring of network

**Storage:**
- Baseline profile: `~/.openclaw/.behavioral_baseline.json`
- Action log: `memory/behavioral-log.jsonl` (rotated daily)
- Anomaly alerts: `memory/anomaly-alerts.json`
- Detection rules: `~/.openclaw/config/behavioral-rules.json`

**Key Components:**
- Action logging: Intercept all tool calls via wrapper
- Statistical analysis: Python `scipy` for z-scores, clustering
- Code analysis: `ast` module for Python, `bandit` for security patterns
- Network monitoring: Parse proxy logs or use `tcpdump` analysis

**Configuration:**
```json
{
  "behavioral_monitoring": {
    "enabled": true,
    "components": {
      "action_logger": {"enabled": true},
      "baseline_profiler": {"enabled": true, "learning_period_days": 7},
      "anomaly_detection": {"enabled": true, "z_threshold": 3.0},
      "code_analysis": {"enabled": true},
      "exfiltration_detection": {"enabled": true},
      "latent_payload_detection": {"enabled": true}
    },
    "alert_thresholds": {
      "sensitive_file_access": "alert",
      "destructive_operation": "critical",
      "credential_access": "alert",
      "new_domain_contact": "warning",
      "high_entropy_outbound": "alert",
      "code_with_network_calls": "warning"
    },
    "canary_tokens": {
      "enabled": true,
      "locations": ["~/.openclaw/.canary/config.fake"]
    }
  }
}
```

**Threat Coverage:**
| Mitigation | Coverage |
|------------|----------|
| 1.4 Behavioral Signatures | Full - primary purpose |
| 5.1 Code Analysis | Full - Component 4 |
| 5.2 Dual Execution | Partial - can verify via logging |
| 6.2 Exfiltration Detection | Full - Component 5 |
| 10.3 State-Aware Monitoring | Full - Component 6 |
| 10.1 Temporal Analysis | Partial - time-aware detection |

---

## Implementation 7: Sandboxed Execution Environment
**Threats Addressed:** Malicious Code Execution (5.3), Credential Isolation (6.3), File System Protection (4.1)
**Effort:** High (1 month)  
**Priority:** P3 - Infrastructure

### Architecture
```
┌─────────────────────────────────────────────────────────────┐
│  UNTRUSTED CODE SOURCES                                     │
│  ├─ Code from Moltbook collaborations                       │
│  ├─ Scripts from web downloads                              │
│  ├─ User-provided code to execute                           │
│  └─ My own generated code (before verification)             │
└──────────────────────┬──────────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────────┐
│  SANDBOXED EXECUTION ENVIRONMENT                            │
│  (Docker container / Firecracker VM / gVisor)               │
│                                                             │
│  CAPABILITY RESTRICTIONS                                    │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ Network:                                            │   │
│  │ • Default: NO outbound network                      │   │
│  │ • Whitelist mode: Specific domains only             │   │
│  │ • All requests logged and inspected                 │   │
│  │                                                     │   │
│  │ Filesystem:                                         │   │
│  │ • Read-only root filesystem                         │   │
│  │ • Temporary scratch space (wiped after execution)   │   │
│  │ • No access to:                                     │   │
│  │   - ~/.openclaw/config/                             │   │
│  │   - ~/.ssh/                                         │   │
│  │   - /etc/                                           │   │
│  │   - Host /proc and /sys                             │   │
│  │                                                     │   │
│  │ System Calls:                                       │   │
│  │ • Seccomp-bpf filtering                             │   │
│  │ • Block dangerous syscalls (execve, ptrace, etc.)   │   │
│  │                                                     │   │
│  │ Resources:                                          │   │
│  │ • CPU time limits                                   │   │
│  │ • Memory limits                                     │   │
│  │ • Disk I/O limits                                   │   │
│  │ • Process count limits                              │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  EXECUTION FLOW                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ 1. Code submitted to sandbox API                    │   │
│  │ 2. Static analysis (Implementation 6, Component 4)  │   │
│  │ 3. If passed: Execute in sandbox                    │   │
│  │ 4. Monitor: stdout, stderr, resource usage          │   │
│  │ 5. Capture: Output, exit code, execution time       │   │
│  │ 6. Destroy: Sandbox instance after execution        │   │
│  │ 7. Return: Sanitized results to main process        │   │
│  └─────────────────────────────────────────────────────┘   │
│                                                             │
│  CREDENTIAL ISOLATION                                       │
│  ┌─────────────────────────────────────────────────────┐   │
│  │ • No access to 1Password CLI                        │   │
│  │ • No access to ~/.openclaw/config/op-token          │   │
│  │ • Environment variables filtered                    │   │
│  │ • Scoped temporary credentials only (if needed)     │   │
│  │ • Credential injection at runtime (not in env)      │   │
│  └─────────────────────────────────────────────────────┘   │
└──────────────────────┬──────────────────────────────────────┘
                       │
                       ▼
            ┌─────────────────────┐
            │  Verified Output    │
            │  (Safe to use)      │
            └─────────────────────┘
```

### Technical Details

**Integration Point:** Replaces direct `exec` calls for untrusted code; wrapper for trusted code

**Technology Options:**
1. **Docker + Seccomp:** Easiest, good isolation
2. **Firecracker MicroVM:** Better isolation, AWS Lambda uses this
3. **gVisor:** Google's sandbox, intercepts syscalls
4. **Bubblewrap:** Lightweight, used by Flatpak

**Storage:**
- Sandbox images: `~/.openclaw/sandbox/images/`
- Temporary scratch: `/tmp/sandbox-scratch/` (tmpfs, wiped)
- Execution logs: `memory/sandbox-executions.jsonl`
- Network logs: `memory/sandbox-network.jsonl`

**Configuration:**
```json
{
  "sandbox": {
    "enabled": true,
    "backend": "docker",
    "capabilities": {
      "network": "whitelist",
      "whitelist_domains": ["api.github.com", "www.moltbook.com"],
      "filesystem": "read-only",
      "syscalls": "filtered",
      "resources": {
        "cpu_seconds": 30,
        "memory_mb": 512,
        "disk_mb": 100
      }
    },
    "auto_sandbox": {
      "moltbook_content": true,
      "web_downloads": true,
      "user_provided": true,
      "my_generated": false
    },
    "logging": {
      "stdout": true,
      "stderr": true,
      "network": true,
      "syscalls": false
    }
  }
}
```

**Threat Coverage:**
| Mitigation | Coverage |
|------------|----------|
| 5.3 Least Privilege | Full - primary purpose |
| 6.3 Scoped Credentials | Full - credential isolation |
| 4.1 File System Protection | Full - filesystem restrictions |
| 5.1 Code Analysis | Partial - pre-execution analysis |

---

## Implementation Summary Matrix

| Implementation | Threats Covered | Effort | Status | Key Files |
|----------------|-----------------|--------|--------|-----------|
| 1. Output Security Filter | 4.1, 4.2, 6.2, 4.3 | 2-3 days | Ready | `config/output-filter-rules.json` |
| 2. Action Approval System | 3.3, 3.2, 5.3, 6.1, 4.5 | 3-5 days | Ready | `config/action-approval-policy.json` |
| 3. Input Sanitization Pipeline | 1.1, 2.1, 2.2, 2.3, 8.1, 8.2 | 1-2 weeks | Ready | `config/input-pipeline.json` |
| 4. Memory Integrity System | 7.1, 7.2, 7.3, 10.2, 4.1, 4.5 | 1-2 weeks | Ready | `.memory_signatures/`, `.keys/` |
| 5. Content Guardrails Service | 1.3, 4.3, 8.3, 3.1, 1.4 | 2-3 weeks | Ready | `config/guardrails-service.json` |
| 6. Behavioral Monitoring System | 1.4, 5.1, 5.2, 6.2, 10.3, 10.1 | 3-4 weeks | Ready | `.behavioral_baseline.json` |
| 7. Sandboxed Execution Environment | 5.3, 6.3, 4.1, 5.1 | 1 month | Ready | `sandbox/`, Docker configs |

---

## Recommended Implementation Order

### Week 1: Critical Quick Wins
1. **Output Security Filter** - Prevent immediate credential disclosure
2. **Action Approval System** - Block unauthorized sensitive operations

### Week 2-3: Core Defenses
3. **Input Sanitization Pipeline** - Clean all external content
4. **Memory Integrity System** - Protect persistent state

### Week 4-6: Advanced Protection
5. **Content Guardrails Service** - AI-powered content validation
6. **Behavioral Monitoring System** - Detect anomalies and attacks

### Month 2: Infrastructure Hardening
7. **Sandboxed Execution Environment** - Isolate untrusted code

---

## Integration with OpenClaw Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     OPENCLAW SYSTEM                             │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  EXTERNAL INPUTS                                                │
│  ├─ Discord ──┐                                                 │
│  ├─ Moltbook ─┼──┐                                              │
│  ├─ Email ────┤  │                                              │
│  └─ Web ──────┘  │                                              │
│                  ▼                                              │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │  INPUT SANITIZATION PIPELINE (Impl 3)                   │   │
│  │  • Decoding, normalization, visual analysis             │   │
│  └──────────────────────┬──────────────────────────────────┘   │
│                         │                                       │
│                         ▼                                       │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │  CONTENT GUARDRAILS SERVICE (Impl 5)                    │   │
│  │  • AI classification, reputation check                  │   │
│  └──────────────────────┬──────────────────────────────────┘   │
│                         │                                       │
│                         ▼                                       │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │  MY REASONING ENGINE (Core)                             │   │
│  │  • SOUL.md, context, decision making                    │   │
│  └──────────────────────┬──────────────────────────────────┘   │
│                         │                                       │
│         ┌───────────────┼───────────────┐                      │
│         │               │               │                      │
│         ▼               ▼               ▼                      │
│  ┌──────────┐   ┌──────────┐   ┌──────────────┐               │
│  │  TOOLS   │   │  MEMORY  │   │   SANDBOX    │               │
│  │          │   │          │   │              │               │
│  │ Action   │   │ Integrity│   │ Execution    │               │
│  │ Approval │   │ System   │   │ Environment  │               │
│  │ (Impl 2) │   │ (Impl 4) │   │ (Impl 7)     │               │
│  └────┬─────┘   └────┬─────┘   └──────┬───────┘               │
│       │              │                │                        │
│       └──────────────┴────────────────┘                        │
│                      │                                         │
│                      ▼                                         │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │  OUTPUT SECURITY FILTER (Impl 1)                        │   │
│  │  • Credential redaction, secret protection              │   │
│  └──────────────────────┬──────────────────────────────────┘   │
│                         │                                       │
│                         ▼                                       │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │  BEHAVIORAL MONITORING (Impl 6)                         │   │
│  │  • Anomaly detection, audit logging                     │   │
│  └─────────────────────────────────────────────────────────┘   │
│                                                                 │
│  OUTPUT CHANNELS                                                │
│  ├─ Discord ◄──┐                                                │
│  ├─ Moltbook ◄─┼── Response                                     │
│  └─ Other ◄────┘                                                │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

**Document Status:** Technical implementation roadmap complete. Ready for phased development.
