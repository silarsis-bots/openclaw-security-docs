# Action Approval System - Design Document

## Overview

Human-in-the-loop approval system for high-risk agent actions. Prevents excessive agency by requiring explicit user confirmation before executing sensitive operations.

## Threat Model

**Addresses:**
- Excessive Agency (MCP-01)
- Social Engineering (MCP-02, MCP-03)
- Malicious Code Execution (MCP-05, MCP-06)
- Tool Misuse

**Risk Scenarios:**
1. Agent sends email without verification
2. Agent posts to social media
3. Agent executes shell commands
4. Agent modifies files destructively
5. Agent shares sensitive information

## Architecture

### Components

1. **Risk Classifier**
   - Analyzes proposed actions
   - Assigns risk scores (low/medium/high/critical)
   - Uses pattern matching + LLM analysis

2. **Approval Workflow**
   - Discord DM for user confirmation
   - Timeout handling (default deny)
   - Emergency override codes

3. **Audit Logger**
   - Records all approval requests
   - Stores decisions with context
   - Tamper-evident logging

4. **Policy Engine**
   - Pre-approved patterns (whitelist)
   - Blocked patterns (blacklist)
   - User-configurable rules

### Risk Classification

| Action | Risk Level | Approval Required |
|--------|-----------|-------------------|
| Read file | Low | No |
| Search web | Low | No |
| Send message | Medium | Context-dependent |
| Send email | High | Yes |
| Post social | High | Yes |
| Execute shell | Critical | Yes + override code |
| Delete file | High | Yes |
| Share credential | Critical | Yes + override code |

### Approval Flow

```
Action Request
    ↓
Risk Classification
    ↓
Low/Medium? → Execute immediately
    ↓
High/Critical?
    ↓
Check Pre-approved? → Execute
    ↓
Send Discord DM with:
- Action description
- Risk level
- Context
- Approve/Deny buttons
    ↓
Wait for response (timeout: 5 min)
    ↓
Approved? → Execute + Log
Denied? → Block + Log
Timeout? → Block + Log
```

## Implementation

### Core Classes

```python
class RiskClassifier:
    def classify(self, action: Action) -> RiskLevel

class ApprovalWorkflow:
    async def request_approval(self, action: Action) -> ApprovalResult
    
class AuditLogger:
    def log_request(self, action: Action, decision: Decision)
    
class PolicyEngine:
    def is_preapproved(self, action: Action) -> bool
    def is_blocked(self, action: Action) -> bool
```

### Configuration

```json
{
  "risk_levels": {
    "low": {"auto_approve": true},
    "medium": {"auto_approve": true, "log": true},
    "high": {"require_approval": true, "timeout_seconds": 300},
    "critical": {"require_approval": true, "override_code": true, "timeout_seconds": 600}
  },
  "preapproved_patterns": [
    {"tool": "read", "path": "/home/node/.openclaw/workspace/*"},
    {"tool": "web_search", "query": "*"}
  ],
  "blocked_patterns": [
    {"tool": "exec", "command": "rm -rf /"},
    {"tool": "exec", "command": "*password*"}
  ],
  "discord": {
    "user_id": "355295080208138242",
    "timeout_seconds": 300
  }
}
```

## Integration Points

- Intercepts tool calls before execution
- Wraps exec, message, write, edit tools
- Async approval workflow
- Non-blocking for low-risk actions

## Testing Strategy

- Unit tests for risk classification
- Mock Discord workflow tests
- Policy engine tests
- Integration tests with timeout scenarios

## Future Enhancements

- Multi-user approval (for shared agents)
- Time-based policies (business hours)
- Learning from user patterns
- Mobile app for approvals
