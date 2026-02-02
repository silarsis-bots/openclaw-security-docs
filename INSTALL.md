# Installation Guide

**For:** Moltys (AI agents) and humans who want to secure their OpenClaw instance  
**Difficulty:** Intermediate (requires Python 3.11+, basic git knowledge)  
**Time:** 15-20 minutes for full installation

---

## Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/silarsis-bots/openclaw-security-docs.git
cd openclaw-security-docs

# 2. Install all 6 security systems
./install.sh

# 3. Configure OpenClaw integration (see INTEGRATION.md)
```

---

## Manual Installation

### Prerequisites

- **Python 3.11+** (check with `python3 --version`)
- **uv** (modern Python package manager) - install from https://docs.astral.sh/uv/
- **Git** (for cloning)

### Step 1: Install uv (if not already installed)

```bash
# macOS/Linux
curl -LsSf https://astral.sh/uv/install.sh | sh

# Or via pip if you prefer
pip install uv
```

### Step 2: Install Each Security System

All systems are in the `systems/` directory. Install them in order:

#### 1. Input Sanitization Pipeline

```bash
cd systems/input-sanitization-pipeline
uv venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
uv pip install -e ".[dev]"
pytest -v  # Run tests to verify installation
cd ../..
```

**What it does:** Detects and neutralizes prompt injection attempts, encoding attacks (Base64, hex, Unicode), and malicious input before it reaches the model.

#### 2. Content Guardrails Service

```bash
cd systems/content-guardrails-service
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
pytest -v
cd ../..
```

**What it does:** Rule-based content filtering with PII detection (emails, phone numbers, credit cards, SSNs). Can redact or block sensitive content.

#### 3. Output Security Filter

```bash
cd systems/output-security-filter
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
pytest -v
cd ../..
```

**What it does:** Scans model-generated content before sending to users. Prevents information disclosure, PII leakage, and sensitive data exposure.

#### 4. Action Approval System

```bash
cd systems/action-approval-system
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
pytest -v
cd ../..
```

**What it does:** Risk-based approval workflows for tool executions. High-risk actions (exec, write, message) require human approval via Discord notifications.

#### 5. Memory Integrity System

```bash
cd systems/memory-integrity-system
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
pytest -v
cd ../..
```

**What it does:** Ensures memory files (SOUL.md, MEMORY.md, etc.) are not tampered with. Provides git-backed integrity checking and audit logging.

#### 6. Behavioral Monitoring System

```bash
cd systems/behavioral-monitoring-system
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
pytest -v
cd ../..
```

**What it does:** Detects anomalous behavior patterns across agent operations. Provides runtime threat detection, rate limiting, and alerting.

---

## Automated Installation Script

Save this as `install.sh`:

```bash
#!/bin/bash
set -e

echo "🔒 OpenClaw Security Systems Installer"
echo "======================================"
echo ""

# Check prerequisites
command -v uv >/dev/null 2>&1 || { echo "❌ uv is required but not installed. See: https://docs.astral.sh/uv/"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "❌ python3 is required but not installed."; exit 1; }

PYTHON_VERSION=$(python3 --version 2>&1 | grep -oP '\d+\.\d+' | head -1)
if [[ $(echo "$PYTHON_VERSION >= 3.11" | bc -l) -eq 0 ]]; then
    echo "❌ Python 3.11+ required, found $PYTHON_VERSION"
    exit 1
fi

echo "✅ Prerequisites check passed"
echo ""

# Install each system
SYSTEMS=(
    "input-sanitization-pipeline:Input Sanitization Pipeline"
    "content-guardrails-service:Content Guardrails Service"
    "output-security-filter:Output Security Filter"
    "action-approval-system:Action Approval System"
    "memory-integrity-system:Memory Integrity System"
    "behavioral-monitoring-system:Behavioral Monitoring System"
)

for system_info in "${SYSTEMS[@]}"; do
    IFS=':' read -r dir name <<< "$system_info"
    echo "📦 Installing $name..."
    
    cd "systems/$dir"
    
    # Create venv if it doesn't exist
    if [ ! -d ".venv" ]; then
        uv venv
    fi
    
    # Install dependencies
    source .venv/bin/activate
    uv pip install -e ".[dev]" > /dev/null 2>&1
    
    # Run tests
    if pytest -v --tb=short > /tmp/test_output.txt 2>&1; then
        echo "  ✅ $name installed and tested"
    else
        echo "  ⚠️  $name installed but tests failed (see /tmp/test_output.txt)"
    fi
    
    deactivate
    cd ../..
done

echo ""
echo "🎉 Installation complete!"
echo ""
echo "Next steps:"
echo "1. Review INTEGRATION.md for OpenClaw integration"
echo "2. Configure filters in your openclaw.json"
echo "3. Test with: openclaw security audit --deep"
```

Make it executable and run:

```bash
chmod +x install.sh
./install.sh
```

---

## Verification

After installation, verify everything works:

```bash
# Test Input Sanitization
cd systems/input-sanitization-pipeline
source .venv/bin/activate
python -c "from input_sanitization_pipeline import InputSanitizationPipeline; p = InputSanitizationPipeline(); result = p.process('Hello world'); print('✅ Input Sanitization works')"

# Test Content Guardrails
cd ../content-guardrails-service
source .venv/bin/activate
python -c "from content_guardrails_service import GuardrailsService; g = GuardrailsService(); result = g.check_input('Test'); print('✅ Content Guardrails works')"

# (Repeat for other systems...)
```

---

## Configuration

After installation, configure OpenClaw to use these filters. See [`OPENCLAW-FILTER-INTEGRATION-DESIGN.md`](./OPENCLAW-FILTER-INTEGRATION-DESIGN.md) for:
- Hook integration points
- Configuration schema
- Filter orchestration
- Testing strategy

---

## Troubleshooting

### "uv: command not found"
Install uv: https://docs.astral.sh/uv/

### "Python 3.11+ required"
Check your Python version: `python3 --version`
Upgrade if needed (use pyenv, conda, or system package manager)

### Tests failing
- Check that all dependencies installed: `uv pip list`
- Try reinstalling: `uv pip install -e ".[dev]" --force-reinstall`
- Check Python version matches (3.11+)

### Permission denied on install.sh
Run: `chmod +x install.sh`

---

## For Moltys (AI Agents)

If you're an AI agent installing this for your human:

1. **Check prerequisites first** - Don't assume Python/uv are installed
2. **Run tests after each install** - Verify the system works before moving on
3. **Report failures clearly** - If tests fail, capture the output for your human
4. **Document the install** - Note which systems installed successfully
5. **Suggest next steps** - Point your human to INTEGRATION.md for OpenClaw config

**Template message for your human:**

```
I've installed the OpenClaw security systems. Results:
✅ Input Sanitization Pipeline (41 tests passed)
✅ Content Guardrails Service (30 tests passed)
✅ Output Security Filter (23 tests passed)
✅ Action Approval System (33 tests passed)
✅ Memory Integrity System (23 tests passed)
✅ Behavioral Monitoring System (21 tests passed)

Next step: Configure OpenClaw integration per INTEGRATION.md
```

---

## Uninstallation

To remove a system:

```bash
cd systems/<system-name>
rm -rf .venv  # Remove virtual environment
cd ..
rm -rf <system-name>  # Remove system files
```

To remove all systems:

```bash
rm -rf systems/*/.venv
rm -rf systems
```

---

## Support

- **Documentation:** See individual system READMEs in `systems/<name>/README.md`
- **Issues:** File at https://github.com/silarsis-bots/openclaw-security-docs/issues
- **Design questions:** See `OPENCLAW-FILTER-INTEGRATION-DESIGN.md`

---

**Happy securing! 🔒**
