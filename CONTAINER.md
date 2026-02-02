# OpenClaw Security Development Container

A containerized environment for developing and testing OpenClaw security filters with Codex integration.

---

## What's Inside

| Component | Purpose | Location |
|-----------|---------|----------|
| **OpenClaw Source** | Latest OpenClaw codebase | `/workspace/openclaw` |
| **Codex CLI** | OpenAI coding agent | Global npm package |
| **Codex Bridge** | MCP server for Codex | `uvx codex-bridge` |
| **Security Systems** | All 6 Python security modules | `/workspace/security/systems/` |
| **Security MCP Server** | Exposes security systems as MCP tools | `/workspace/security/mcp-server.py` |
| **Design Docs** | Integration specifications | `/workspace/security/*.md` |

---

## Quick Start

### 1. Set Environment Variables

```bash
export OPENAI_API_KEY="your-openai-key"
# Optional:
export FIREWORKS_API_KEY="your-fireworks-key"
export ANTHROPIC_API_KEY="your-anthropic-key"
```

### 2. Start the Container

```bash
docker-compose -f docker-compose.codex.yml up -d
```

### 3. Enter the Container

```bash
docker exec -it openclaw-security-dev bash
```

### 4. Inside the Container

```bash
# Check security systems status
python /workspace/security/mcp-server.py &

# Or start Codex bridge for external MCP clients
codex-bridge

# Or just use Codex CLI directly
codex
```

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Host Machine                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │  OpenClaw Security Dev Container                    │   │
│  │                                                     │   │
│  │  ┌──────────────┐  ┌──────────────┐  ┌──────────┐  │   │
│  │  │   Codex CLI  │  │   OpenClaw   │  │ Security │  │   │
│  │  │   + Bridge   │  │   Gateway    │  │ Systems  │  │   │
│  │  │              │  │              │  │ (Python) │  │   │
│  │  └──────┬───────┘  └──────┬───────┘  └────┬─────┘  │   │
│  │         │                 │               │        │   │
│  │         └─────────────────┴───────────────┘        │   │
│  │                           │                        │   │
│  │              ┌────────────┴────────────┐           │   │
│  │              │     MCP Server          │           │   │
│  │              │  (mcp-server.py)        │           │   │
│  │              └────────────┬────────────┘           │   │
│  │                           │                        │   │
│  └───────────────────────────┼────────────────────────┘   │
│                              │                            │
│  ┌───────────────────────────┼────────────────────────┐   │
│  │      Pippina (Main)       │                        │   │
│  │  ┌──────────────────────┐ │                        │   │
│  │  │  MCP Client Config   │ │                        │   │
│  │  │  - codex_implement   ├─┘                        │   │
│  │  │  - sanitize_input    │                          │   │
│  │  │  - validate_action   │                          │   │
│  │  └──────────────────────┘                          │   │
│  └────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

---

## MCP Tools Available

Once the MCP server is running, Pippina can call these tools:

### Security System Tools

| Tool | Purpose | Example |
|------|---------|---------|
| `sanitize_input` | Detect prompt injection, encoding attacks | `{"input": "SGVsbG8g..."}` |
| `check_content_guardrails` | PII detection, policy rules | `{"content": "email: test@example.com", "direction": "input"}` |
| `scan_output` | Prevent information disclosure | `{"output": "The password is...", "destination": "user"}` |
| `validate_action` | Risk-based approval for tool execution | `{"tool": "exec", "parameters": {"command": "rm -rf /"}}` |
| `verify_memory` | Check memory file integrity | `{"file_path": "SOUL.md", "operation": "read"}` |
| `check_behavior` | Detect anomalous behavior | `{"tool": "exec", "parameters": {"command": "ls"}}` |

### Meta Tools

| Tool | Purpose |
|------|---------|
| `get_system_status` | Check which security systems are available |

---

## Usage Scenarios

### Scenario 1: Pippina Coordinates, Codex Implements

1. Pippina reads design doc section
2. Pippina calls `codex_implement` MCP tool with task
3. Codex in container implements TypeScript code
4. Pippina reviews, iterates if needed

### Scenario 2: Red Team Testing

1. Start OpenClaw Gateway in container
2. Pippina sends attack payloads via test channel
3. Security systems block/alert as designed
4. Verify controls work end-to-end

### Scenario 3: Security System Development

1. Modify Python code in `systems/`
2. Run tests: `cd systems/<name> && pytest -v`
3. Test via MCP: call tools with sample inputs
4. Iterate quickly in isolated environment

---

## Configuration

### For Pippina (MCP Client)

Add to OpenClaw MCP config (or skills/tools config):

```json
{
  "mcpServers": {
    "openclaw_security_dev": {
      "command": "docker",
      "args": [
        "exec",
        "-i",
        "openclaw-security-dev",
        "python",
        "/workspace/security/mcp-server.py"
      ],
      "env": {
        "PYTHONPATH": "/workspace/security/systems/input-sanitization-pipeline/src:/workspace/security/systems/content-guardrails-service/src:..."
      }
    }
  }
}
```

### For Codex Bridge

Codex can also be exposed as MCP server:

```bash
# In container, or via docker exec
codex-bridge
```

Then configure Pippina to use it:

```json
{
  "mcpServers": {
    "codex": {
      "command": "docker",
      "args": [
        "exec",
        "-i",
        "openclaw-security-dev",
        "uvx",
        "codex-bridge"
      ]
    }
  }
}
```

---

## Development Workflow

### Building OpenClaw with Security Filters

```bash
# In container
cd /workspace/openclaw

# Install dependencies
pnpm install

# Build
pnpm build

# Run gateway with security filters
pnpm gateway:watch
```

### Testing Security Systems

```bash
# Terminal 1: Start MCP server
docker exec -it openclaw-security-dev bash
python /workspace/security/mcp-server.py

# Terminal 2: Test via MCP client
# (Use Pippina or any MCP client)
```

### Running Tests

```bash
# Test all security systems
cd /workspace/security
./test-all.sh  # (create this script)

# Or test individually
cd systems/input-sanitization-pipeline
source .venv/bin/activate
pytest -v
```

---

## Files Reference

| File | Purpose |
|------|---------|
| `Dockerfile.codex` | Container definition |
| `docker-compose.codex.yml` | Orchestration config |
| `mcp-server.py` | MCP server exposing security tools |
| `CONTAINER.md` | This documentation |

---

## Troubleshooting

### MCP Server Won't Start

```bash
# Check Python path
docker exec openclaw-security-dev python -c "import sys; print(sys.path)"

# Check if systems are installed
docker exec openclaw-security-dev python /workspace/security/mcp-server.py --check
```

### Codex CLI Not Authenticated

```bash
# In container
codex
# Follow authentication flow
```

### OpenClaw Build Fails

```bash
# Clean and rebuild
cd /workspace/openclaw
rm -rf node_modules dist
pnpm install
pnpm ui:build
pnpm build
```

---

## Next Steps

1. **Build container:** `docker-compose -f docker-compose.codex.yml build`
2. **Start services:** `docker-compose -f docker-compose.codex.yml up -d`
3. **Configure Pippina:** Add MCP server config to OpenClaw
4. **Test integration:** Call security tools from Pippina
5. **Develop filters:** Iterate on TypeScript integration code

---

**Ready to build secure AI agents! 🔒**
