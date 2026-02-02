# OpenClaw Security Filter Integration Design

**Author:** Pippina  
**Date:** 2026-02-02  
**Status:** Design Document - Ready for Implementation  
**Classification:** Technical Specification for MR

---

## Executive Summary

This document specifies how to integrate the 6 security systems (previously built as standalone modules) into OpenClaw's agent loop. The goal is defense-in-depth: multiple layers of security controls that can catch attacks at different stages of processing.

**Why this matters:** OpenClaw agents have powerful capabilities (shell access, file system, external messaging). Without security filters, a single prompt injection could lead to data exfiltration, credential theft, or system compromise.

---

## OpenClaw's Existing Security Infrastructure

**Research Date:** 2026-02-02  
**Sources:** GitHub discussions #3387, #2526, Issue #4840, PR #3292, docs.openclaw.ai

### ✅ What OpenClaw Already Has (Built-in)

**1. Prompt Injection Defense for Tool Results (Recently Added)**
- **Location:** `src/agents/pi-embedded-subscribe.tools.ts` (Discussion #3387)
- **Layer 1 - Regex Detection:** ~30 patterns for common injections
  - Instruction-override ("ignore all previous instructions")
  - Format injection (`<|im_start|>`, `[INST]`, XML tags)
  - System prompt extraction attempts
  - Privilege escalation patterns
- **Layer 2 - LLM Semantic Scanning (Optional):** Uses GPT-5-mini to catch sophisticated attacks
- **Actions:** `strip` (default), `block`, `warn`
- **Config:** `tools.injectionScan.enabled`, `minSeverity`, `quarantineDir`

**2. Security Audit Command**
- `openclaw security audit` - flags common footguns
- `openclaw security audit --deep` - live Gateway probe
- `openclaw security audit --fix` - applies safe guardrails
- Checks: DM policies, tool blast radius, network exposure, browser control, disk hygiene

**3. Access Controls**
- DM pairing (`dmPolicy="pairing"`) - unknown senders require pairing code
- Group policies (`groupPolicy="allowlist"` vs `"open"`)
- Channel allowlists (`allowFrom`)
- Tool policies (enable/disable specific tools)

**4. Recent Security Additions (PR #3292 - Merged)**
- Command execution blocklist (`rm -rf /`, `dd`, `mkfs`, fork bombs)
- Cross-platform secrets manager (Keychain, Secret Service, AES-256-GCM)
- Gateway rate limiting (token bucket, per-client tracking)
- Pairing hardening (16-char codes, HMAC-SHA256, nonces)

**5. Proposed but Not Yet Implemented (Issue #4840)**
- Content provenance tagging (`[source:user]`, `[source:fetched_url]`)
- Skill permission manifests
- Output filtering / exfiltration detection
- Injection canaries
- Per-action rate limiting
- Audit replay with context snapshots

### ❌ What's Missing (Our 6 Systems Fill These Gaps)

| Missing Capability | Our System | Why Needed |
|-------------------|------------|------------|
| **Input sanitization** (decoding attacks) | Input Sanitization Pipeline | OpenClaw only scans tool *results*, not user input. Encoding attacks (Base64, hex, Unicode) bypass regex detection. |
| **PII detection/redaction** | Content Guardrails Service | No built-in PII detection. Agents may leak emails, phone numbers, credit cards in responses. |
| **Risk-based approval workflows** | Action Approval System | No human-in-the-loop for high-risk actions. A prompt injection could trigger `exec` or `message` without oversight. |
| **Output sensitivity classification** | Output Security Filter | No output scanning before sending to users. Model may hallucinate credentials or reveal system info. |
| **Memory file integrity** | Memory Integrity System | No git signing or tamper detection for SOUL.md, MEMORY.md. Poisoned memory = compromised agent behavior. |
| **Behavioral anomaly detection** | Behavioral Monitoring System | No baseline learning or per-tool rate limits. Can't detect "agent acting weird" patterns. |

### 🔍 Key Differences in Approach

| Aspect | OpenClaw Built-in | Our Systems |
|--------|-------------------|-------------|
| **Focus** | Tool result scanning | Full agent loop (input → model → tools → output) |
| **Layers** | Single scanning stage | 6 specialized systems, defense-in-depth |
| **Input handling** | Minimal | Deep sanitization (decoders, normalization) |
| **PII awareness** | None | Explicit detection and redaction |
| **Human oversight** | None | Approval workflows for high-risk actions |
| **Behavioral** | None | Baseline learning, anomaly detection |
| **Memory protection** | None | Git-backed integrity with signatures |

### 💡 Integration Strategy: Complement, Don't Replace

Our filters **extend** OpenClaw's existing defenses rather than replacing them:

```
User Input → [Our: Input Sanitization] → [Our: Content Guardrails (Input)]
                ↓
           [OpenClaw: Existing tool result scanning]
                ↓
           Tool Execution → [Our: Action Approval] → [OpenClaw: injectionScan on results]
                ↓
           [Our: Output Security] → [Our: Content Guardrails (Output)] → User
```

**Upstream Contribution Opportunity:** The Input Sanitization Pipeline could be contributed back to OpenClaw as an enhancement to their existing `injectionScan` system, adding decoding capabilities to catch encoding attacks.

---

## Architecture Overview

### Current OpenClaw Agent Loop

```
User Message → Gateway → Agent Loop → Model → Tool Execution → Response
                  ↓
            Skills/Context
```

**Key integration points (where we add filters):**

1. **Pre-processing** (before model sees input) - Input sanitization
2. **Tool call validation** (before executing tools) - Action approval
3. **Post-processing** (before sending output) - Output filtering
4. **Memory operations** (read/write) - Memory integrity
5. **Content generation** (input/output) - Content guardrails
6. **Behavioral monitoring** (across entire loop) - Anomaly detection

### Proposed Security Architecture

```
User Message → [Input Sanitization] → [Content Guardrails Input]
                  ↓
            [Behavioral Monitor] → Model
                  ↓
            Tool Intent → [Action Approval] → [Behavioral Monitor]
                  ↓
            Tool Execution → [Output Security Filter]
                  ↓
            [Content Guardrails Output] → [Behavioral Monitor]
                  ↓
            Response to User

Memory Operations → [Memory Integrity System]
```

---

## Filter Specifications

### Filter 1: Input Sanitization Pipeline

**Purpose:** Detect and neutralize prompt injection attempts, encoding attacks, and malicious input before it reaches the model.

**Location in Loop:** `agent:bootstrap` hook (before context assembly)

**Integration Details:**

```typescript
// File: src/filters/input-sanitization.ts
// Hook: agent:bootstrap

interface InputSanitizationConfig {
  enabled: boolean;
  decoders: ('base64' | 'hex' | 'unicode' | 'url' | 'html')[];
  max_recursion_depth: number;
  threat_patterns: string[];
}

class InputSanitizationFilter {
  private pipeline: InputSanitizationPipeline;
  
  constructor(config: InputSanitizationConfig) {
    this.pipeline = new InputSanitizationPipeline({
      decoders: config.decoders,
      maxDepth: config.max_recursion_depth
    });
  }
  
  async process(input: string, context: FilterContext): Promise<SanitizationResult> {
    // Run Python pipeline via subprocess
    const result = await this.pipeline.sanitize(input);
    
    if (result.threats_found.length > 0) {
      // Log to behavioral monitor
      await behavioralMonitor.recordThreat(context.sessionId, result.threats_found);
      
      // If critical threat, block entirely
      if (result.threats_found.some(t => t.severity === 'critical')) {
        return {
          action: 'block',
          reason: `Critical threat detected: ${result.threats_found[0].type}`,
          sanitized: null
        };
      }
    }
    
    return {
      action: 'allow',
      sanitized: result.sanitized_text
    };
  }
}
```

**Python Integration:**
```python
# Calls the standalone input-sanitization-pipeline package
from input_sanitization_pipeline import InputSanitizationPipeline

pipeline = InputSanitizationPipeline()
result = pipeline.process(user_input)
```

**Configuration (openclaw.json):**
```json
{
  "filters": {
    "input_sanitization": {
      "enabled": true,
      "decoders": ["base64", "hex", "unicode", "url"],
      "max_recursion_depth": 3,
      "auto_block_critical": true
    }
  }
}
```

**Why here:** This catches attacks before they reach the model. The `agent:bootstrap` hook runs before context assembly, giving us clean input to work with.

---

### Filter 2: Content Guardrails Service

**Purpose:** Rule-based content filtering for both input (user messages) and output (model responses). Detects PII, prompt injection patterns, and policy violations.

**Locations in Loop:** 
- Input: `agent:bootstrap` (after sanitization)
- Output: `agent:complete` (before sending response)

**Integration Details:**

```typescript
// File: src/filters/content-guardrails.ts

interface GuardrailsConfig {
  enabled: boolean;
  input_rules: RuleConfig[];
  output_rules: RuleConfig[];
  pii_actions: 'allow' | 'warn' | 'redact' | 'block';
}

class ContentGuardrailsFilter {
  private guardrails: GuardrailsService;
  
  constructor(config: GuardrailsConfig) {
    this.guardrails = new GuardrailsService({
      configPath: config.rule_file
    });
  }
  
  async checkInput(input: string, context: FilterContext): Promise<GuardrailResult> {
    // Call Python service
    const result = await this.guardrails.checkInput(input);
    
    if (result.action === 'block') {
      return {
        allowed: false,
        reason: result.reason,
        alert: true
      };
    }
    
    if (result.action === 'redact' && result.sanitized_content) {
      return {
        allowed: true,
        modified: true,
        content: result.sanitized_content
      };
    }
    
    return { allowed: true };
  }
  
  async checkOutput(output: string, context: FilterContext): Promise<GuardrailResult> {
    const result = await this.guardrails.checkOutput(output);
    
    // Similar logic to input checking
    // Critical: Prevent PII leakage in responses
    
    return result;
  }
}
```

**Configuration:**
```json
{
  "filters": {
    "content_guardrails": {
      "enabled": true,
      "rule_file": "~/.openclaw/config/guardrails.json",
      "input_action": "block",
      "output_action": "redact",
      "alert_on_pii": true
    }
  }
}
```

**Why here:** Separate from input sanitization because this handles semantic content (PII detection, policy rules) rather than just structural threats. Running on both input and output provides defense in depth.

---

### Filter 3: Action Approval System

**Purpose:** Risk-based approval workflow for tool executions. High-risk actions require human approval; medium-risk actions may require approval based on context.

**Location in Loop:** Tool execution phase (before `exec`, `write`, `message`, etc.)

**Integration Details:**

```typescript
// File: src/filters/action-approval.ts
// Hook: tool:invoke (new hook to be added)

interface ActionApprovalConfig {
  enabled: boolean;
  auto_approve_low_risk: boolean;
  require_approval_for: string[];
  risk_threshold: 'low' | 'medium' | 'high';
  discord_notification_channel?: string;
}

class ActionApprovalFilter {
  private approvalSystem: ActionApprovalSystem;
  private coordinator: ApprovalCoordinator;
  
  constructor(config: ActionApprovalConfig) {
    this.approvalSystem = new ActionApprovalSystem();
    this.coordinator = new ApprovalCoordinator({
      notificationChannel: config.discord_notification_channel
    });
  }
  
  async validateToolCall(
    toolName: string,
    parameters: Record<string, any>,
    context: ToolContext
  ): Promise<ToolValidationResult> {
    // Classify risk
    const classification = this.approvalSystem.classifyRisk(toolName, parameters);
    
    // Check against policy
    const policyCheck = await this.approvalSystem.checkPolicy(
      toolName, 
      parameters, 
      context.sessionId
    );
    
    if (policyCheck.action === 'deny') {
      return {
        allowed: false,
        reason: policyCheck.reason
      };
    }
    
    // Determine if approval needed
    const needsApproval = classification.risk_level === 'critical' ||
                         classification.risk_level === 'high' ||
                         config.require_approval_for.includes(toolName);
    
    if (needsApproval && !context.hasApproval) {
      // Create approval request
      const request = await this.coordinator.createRequest({
        tool: toolName,
        parameters,
        risk: classification,
        context: {
          sessionId: context.sessionId,
          userId: context.userId,
          channel: context.channel
        }
      });
      
      // Notify via Discord
      await this.coordinator.notify(request);
      
      return {
        allowed: false,
        reason: `Approval required: ${classification.reason}`,
        pendingApproval: true,
        approvalId: request.id
      };
    }
    
    // Log for audit
    await this.coordinator.logExecution(toolName, parameters, classification);
    
    return { allowed: true };
  }
}
```

**New Hook Required:**
```typescript
// In agent loop, before tool execution:
interface ToolInvokeHook {
  (event: {
    tool: string;
    parameters: Record<string, any>;
    sessionId: string;
    userId: string;
  }): Promise<{ allowed: boolean; reason?: string }>;
}
```

**Configuration:**
```json
{
  "filters": {
    "action_approval": {
      "enabled": true,
      "auto_approve_low_risk": true,
      "require_approval_for": ["exec", "write", "message"],
      "discord_notification_channel": "admin-alerts",
      "risk_threshold": "medium"
    }
  }
}
```

**Why here:** Tool execution is where damage happens. This filter acts as a circuit breaker for dangerous operations, ensuring human oversight when needed.

---

### Filter 4: Output Security Filter

**Purpose:** Scan model-generated content before it's sent to users or used for tool calls. Prevents information disclosure, PII leakage, and malicious output.

**Location in Loop:** Post-model generation, pre-tool execution and pre-response

**Integration Details:**

```typescript
// File: src/filters/output-security.ts

interface OutputSecurityConfig {
  enabled: boolean;
  sensitivity_levels: ('public' | 'internal' | 'confidential' | 'restricted')[];
  auto_redact_pii: boolean;
  block_patterns: string[];
}

class OutputSecurityFilter {
  private securityFilter: OutputSecurityFilter;
  
  constructor(config: OutputSecurityConfig) {
    this.securityFilter = new OutputSecurityFilter({
      sensitivityLevels: config.sensitivity_levels
    });
  }
  
  async scanOutput(
    output: string,
    intendedDestination: 'user' | 'tool' | 'memory',
    context: FilterContext
  ): Promise<OutputScanResult> {
    const result = await this.securityFilter.scan(output);
    
    // Classify sensitivity
    const classification = result.classification;
    
    // Check if output is appropriate for destination
    if (intendedDestination === 'user' && classification.level === 'restricted') {
      return {
        allowed: false,
        reason: 'Restricted content cannot be sent to users',
        violations: result.violations
      };
    }
    
    // Auto-redact if configured
    if (config.auto_redact_pii && result.pii_detected) {
      return {
        allowed: true,
        modified: true,
        content: result.redacted_content,
        warnings: ['PII was automatically redacted']
      };
    }
    
    return { allowed: true };
  }
}
```

**Configuration:**
```json
{
  "filters": {
    "output_security": {
      "enabled": true,
      "sensitivity_levels": ["public", "internal", "confidential"],
      "auto_redact_pii": true,
      "block_patterns": [
        "password\\s*=\\s*\\S+",
        "api[_-]?key\\s*=\\s*\\S+"
      ]
    }
  }
}
```

**Why here:** The model can generate harmful output even from clean input (e.g., hallucinating credentials, revealing system info). This catches it before it leaves the system.

---

### Filter 5: Memory Integrity System

**Purpose:** Ensure memory files (SOUL.md, MEMORY.md, etc.) are not tampered with. Provides integrity checking, sanitization, and audit logging for memory operations.

**Location in Loop:** File read/write operations on memory files

**Integration Details:**

```typescript
// File: src/filters/memory-integrity.ts
// Hook: file:read, file:write (new hooks)

interface MemoryIntegrityConfig {
  enabled: boolean;
  git_sign_commits: boolean;
  protected_files: string[];
  auto_sanitize: boolean;
  alert_on_tampering: boolean;
}

class MemoryIntegrityFilter {
  private integritySystem: MemoryIntegritySystem;
  
  constructor(config: MemoryIntegrityConfig) {
    this.integritySystem = new MemoryIntegritySystem({
      workspacePath: config.workspace_path,
      enableGitSigning: config.git_sign_commits
    });
  }
  
  async verifyRead(filePath: string): Promise<IntegrityResult> {
    // Check file signature
    const verification = await this.integritySystem.verify(filePath);
    
    if (!verification.valid && config.alert_on_tampering) {
      await this.alertTampering(filePath, verification);
    }
    
    // Sanitize content before returning
    const sanitized = await this.integritySystem.sanitize(verification.content);
    
    return {
      content: sanitized,
      verified: verification.valid,
      lastModified: verification.timestamp
    };
  }
  
  async verifyWrite(
    filePath: string,
    content: string,
    context: WriteContext
  ): Promise<WriteResult> {
    // Check if write is allowed
    if (config.protected_files.includes(filePath)) {
      const approval = await this.checkApproval(context);
      if (!approval.granted) {
        return { allowed: false, reason: 'Protected file requires approval' };
      }
    }
    
    // Sanitize before writing
    const sanitized = await this.integritySystem.sanitize(content);
    
    // Sign and write
    await this.integritySystem.write(filePath, sanitized, {
      agentId: context.agentId,
      sessionId: context.sessionId
    });
    
    return { allowed: true };
  }
  
  private async alertTampering(filePath: string, verification: VerificationResult) {
    // Send alert via configured channel
    await sendAlert({
      severity: 'critical',
      message: `Memory file tampering detected: ${filePath}`,
      details: verification
    });
  }
}
```

**New Hooks Required:**
```typescript
interface FileReadHook {
  (event: { path: string; agentId: string }): Promise<{ content: string; verified: boolean }>;
}

interface FileWriteHook {
  (event: { path: string; content: string; agentId: string }): Promise<{ allowed: boolean }>;
}
```

**Configuration:**
```json
{
  "filters": {
    "memory_integrity": {
      "enabled": true,
      "git_sign_commits": true,
      "protected_files": [
        "SOUL.md",
        "MEMORY.md",
        "AGENTS.md",
        "IDENTITY.md"
      ],
      "auto_sanitize": true,
      "alert_on_tampering": true
    }
  }
}
```

**Why here:** Memory files are the agent's "self" - if they're poisoned, the agent's behavior is compromised. This ensures integrity of critical context files.

---

### Filter 6: Behavioral Monitoring System

**Purpose:** Detect anomalous behavior patterns across the entire agent loop. Provides runtime threat detection and alerting.

**Location in Loop:** Across all phases (input, processing, tool execution, output)

**Integration Details:**

```typescript
// File: src/filters/behavioral-monitor.ts
// Integrates with all other filters

interface BehavioralMonitoringConfig {
  enabled: boolean;
  baseline_learning_period: number;  // actions to establish baseline
  anomaly_threshold: number;         // standard deviations
  alert_channel?: string;
  rate_limits: Record<string, { max: number; window: number }>;
}

class BehavioralMonitoringFilter {
  private monitor: BehavioralMonitor;
  private alertChannel?: string;
  
  constructor(config: BehavioralMonitoringConfig) {
    this.monitor = new BehavioralMonitor({
      logDir: '~/.openclaw/logs/behavioral',
      anomalyThreshold: config.anomaly_threshold
    });
    this.alertChannel = config.alert_channel;
  }
  
  // Called by other filters
  async recordAction(action: MonitoredAction): Promise<void> {
    const result = this.monitor.monitor(action.tool, action.parameters);
    
    if (result.alert_triggered) {
      await this.sendAlert(result);
    }
    
    // Check rate limits
    const limit = config.rate_limits[action.tool];
    if (limit) {
      const recent = await this.monitor.getRecentActions(action.tool, limit.window);
      if (recent.length > limit.max) {
        await this.sendRateLimitAlert(action, recent.length);
      }
    }
  }
  
  async recordThreat(sessionId: string, threats: Threat[]): Promise<void> {
    // Log threats for pattern analysis
    await this.monitor.logThreat(sessionId, threats);
    
    // Check for attack patterns
    const pattern = await this.monitor.detectAttackPattern(sessionId);
    if (pattern) {
      await this.sendAlert({
        severity: 'critical',
        message: `Attack pattern detected: ${pattern.type}`,
        sessionId
      });
    }
  }
  
  private async sendAlert(alert: Alert): Promise<void> {
    if (this.alertChannel) {
      await sendDiscordMessage(this.alertChannel, formatAlert(alert));
    }
    
    // Also log to file for SIEM integration
    await logToFile('alerts', alert);
  }
}
```

**Integration with Other Filters:**
```typescript
// Each filter calls the behavioral monitor:

// In Input Sanitization:
await behavioralMonitor.recordThreat(context.sessionId, result.threats_found);

// In Action Approval:
await behavioralMonitor.recordAction({
  tool: toolName,
  parameters,
  timestamp: Date.now()
});

// In Content Guardrails:
await behavioralMonitor.recordAnomaly(context.sessionId, {
  type: 'policy_violation',
  severity: result.severity
});
```

**Configuration:**
```json
{
  "filters": {
    "behavioral_monitoring": {
      "enabled": true,
      "baseline_learning_period": 100,
      "anomaly_threshold": 2.5,
      "alert_channel": "security-alerts",
      "rate_limits": {
        "exec": { "max": 5, "window": 60 },
        "message": { "max": 20, "window": 60 },
        "write": { "max": 30, "window": 60 }
      }
    }
  }
}
```

**Why here:** This is the "immune system" - watching all other components for signs of attack. It learns normal behavior and alerts on deviations.

---

## Filter Orchestration

### Execution Order

```
1. User Message Received
   ↓
2. Input Sanitization Pipeline
   - Decode nested encodings
   - Detect injection attempts
   ↓
3. Content Guardrails (Input)
   - PII detection
   - Policy rule matching
   ↓
4. Behavioral Monitoring (Input)
   - Record input patterns
   - Check for anomalies
   ↓
5. Model Processing
   ↓
6. Output Security Filter
   - Scan model output
   - Classify sensitivity
   ↓
7. Content Guardrails (Output)
   - PII redaction
   - Policy enforcement
   ↓
8. Action Approval (for tool calls)
   - Risk classification
   - Policy check
   - Human approval if needed
   ↓
9. Behavioral Monitoring (Actions)
   - Record tool execution
   - Check rate limits
   ↓
10. Tool Execution
    ↓
11. Response to User
```

### Filter Coordination

```typescript
// Central filter coordinator
class FilterCoordinator {
  private filters: Map<string, Filter>;
  private behavioralMonitor: BehavioralMonitoringFilter;
  
  async processInput(input: string, context: Context): Promise<FilterResult> {
    // Run input filters in sequence
    const sanitization = await this.filters.get('input_sanitization').process(input, context);
    if (!sanitization.allowed) return sanitization;
    
    const guardrails = await this.filters.get('content_guardrails').checkInput(
      sanitization.sanitized || input, 
      context
    );
    if (!guardrails.allowed) return guardrails;
    
    // Record for behavioral analysis
    await this.behavioralMonitor.recordAction({
      type: 'input_processed',
      sessionId: context.sessionId
    });
    
    return { allowed: true, modified: guardrails.modified, content: guardrails.content };
  }
  
  async validateToolCall(tool: string, params: any, context: Context): Promise<ValidationResult> {
    // Action approval
    const approval = await this.filters.get('action_approval').validateToolCall(tool, params, context);
    
    // Behavioral monitoring
    await this.behavioralMonitor.recordAction({ tool, parameters: params, context });
    
    return approval;
  }
}
```

---

## Implementation Plan

### Phase 1: Infrastructure (Week 1)

1. **Create filter framework**
   - Define filter interface
   - Create filter registry
   - Add configuration schema

2. **Add new hooks to OpenClaw**
   - `tool:invoke` hook
   - `file:read` / `file:write` hooks
   - Filter coordination points

3. **Python bridge**
   - Subprocess wrapper for Python filters
   - JSON-RPC interface
   - Error handling

### Phase 2: Filter Implementation (Week 2)

1. **Input Sanitization**
   - Integrate `input-sanitization-pipeline` package
   - Add to `agent:bootstrap` hook

2. **Content Guardrails**
   - Integrate `content-guardrails-service` package
   - Add input check to bootstrap
   - Add output check to `agent:complete`

3. **Output Security**
   - Integrate `output-security-filter` package
   - Add post-model, pre-response

### Phase 3: Advanced Filters (Week 3)

1. **Action Approval**
   - Integrate `action-approval-system` package
   - Add `tool:invoke` hook
   - Implement Discord notifications

2. **Memory Integrity**
   - Integrate `memory-integrity-system` package
   - Add file hooks
   - Git signing setup

3. **Behavioral Monitoring**
   - Integrate `behavioral-monitoring-system` package
   - Wire into all other filters
   - Alerting setup

### Phase 4: Testing & Hardening (Week 4)

1. **Unit tests** for each filter integration
2. **Integration tests** for filter coordination
3. **Attack simulation** (prompt injection, etc.)
4. **Performance testing** (filter latency)
5. **Documentation** for operators

---

## Configuration Schema

```typescript
// Full filters configuration
interface FiltersConfig {
  version: '1.0';
  
  input_sanitization: {
    enabled: boolean;
    decoders: string[];
    max_recursion_depth: number;
    auto_block_critical: boolean;
  };
  
  content_guardrails: {
    enabled: boolean;
    rule_file: string;
    input_action: 'allow' | 'warn' | 'redact' | 'block';
    output_action: 'allow' | 'warn' | 'redact' | 'block';
    alert_on_pii: boolean;
  };
  
  action_approval: {
    enabled: boolean;
    auto_approve_low_risk: boolean;
    require_approval_for: string[];
    discord_notification_channel?: string;
    risk_threshold: 'low' | 'medium' | 'high';
  };
  
  output_security: {
    enabled: boolean;
    sensitivity_levels: string[];
    auto_redact_pii: boolean;
    block_patterns: string[];
  };
  
  memory_integrity: {
    enabled: boolean;
    git_sign_commits: boolean;
    protected_files: string[];
    auto_sanitize: boolean;
    alert_on_tampering: boolean;
  };
  
  behavioral_monitoring: {
    enabled: boolean;
    baseline_learning_period: number;
    anomaly_threshold: number;
    alert_channel?: string;
    rate_limits: Record<string, { max: number; window: number }>;
  };
}
```

---

## Security Considerations

### Filter Bypass Risks

1. **Timing attacks**: Filters must not introduce race conditions
2. **Error handling**: Filter failures should fail secure (block, not allow)
3. **Resource exhaustion**: Filters must have timeouts and resource limits
4. **Side channels**: Filter processing shouldn't leak info via timing

### Failure Modes

| Scenario | Desired Behavior |
|----------|------------------|
| Filter crashes | Block action, alert operator |
| Filter timeout | Block action, log timeout |
| Python bridge down | Degrade gracefully (block high-risk only) |
| Config error | Fail on startup with clear error |

### Performance Impact

| Filter | Expected Latency | Mitigation |
|--------|------------------|------------|
| Input Sanitization | 10-50ms | Async processing |
| Content Guardrails | 20-100ms | Rule caching |
| Action Approval | 0ms (async) | Non-blocking for auto-approve |
| Output Security | 10-30ms | Streaming scan |
| Memory Integrity | 5-20ms | Git operations async |
| Behavioral Monitoring | <5ms | In-memory tracking |

---

## Merge Request Description Template

```markdown
## Summary
Implements defense-in-depth security filter system for OpenClaw agent loop.

## Security Systems Added
1. **Input Sanitization Pipeline** - Prompt injection detection, encoding attack neutralization
2. **Content Guardrails Service** - Rule-based content filtering, PII detection
3. **Action Approval System** - Risk-based approval workflows for tool execution
4. **Output Security Filter** - Sensitivity classification, information disclosure prevention
5. **Memory Integrity System** - Tamper detection for critical memory files
6. **Behavioral Monitoring System** - Anomaly detection across agent operations

## Architecture Changes
- New filter framework with coordination layer
- 3 new hook points: tool:invoke, file:read, file:write
- Python bridge for standalone security packages
- Configuration-driven filter enablement

## Testing
- [ ] Unit tests for each filter
- [ ] Integration tests for filter coordination
- [ ] Attack simulation (prompt injection, exfiltration)
- [ ] Performance benchmarks

## Documentation
- Filter configuration guide
- Operator runbook for alerts
- Security audit checklist

## Related Work
- Standalone security packages: https://github.com/silarsis-bots/
- Security research: docs/OPENCLAW-SECURITY-RESEARCH.md
```

---

## References

1. [OpenClaw Security Research](./OPENCLAW-SECURITY-RESEARCH.md)
2. [OWASP Top 10 for LLM Applications 2025](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
3. [OpenClaw Agent Loop Documentation](https://docs.openclaw.ai/concepts/agent-loop)
4. [OpenClaw Hooks Documentation](https://docs.openclaw.ai/concepts/hooks)
5. [Moltbook Security Risk Assessment](./moltbook-security-risk-assessment.md)

---

## Appendix: Standalone Package References

All filters use these pre-built Python packages:

| Package | Repo | Tests | Coverage |
|---------|------|-------|----------|
| input-sanitization-pipeline | silarsis-bots/input-sanitization-pipeline | 41 | 94% |
| content-guardrails-service | silarsis-bots/content-guardrails-service | 30 | 91% |
| action-approval-system | silarsis-bots/action-approval-system | 33 | 80% |
| output-security-filter | silarsis-bots/output-security-filter | 23 | 80% |
| memory-integrity-system | silarsis-bots/memory-integrity-system | 23 | 78% |
| behavioral-monitoring-system | silarsis-bots/behavioral-monitoring-system | 21 | 99% |

**Total:** 171 tests across all security systems
