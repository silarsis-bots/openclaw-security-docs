# Action Approval System

Human-in-the-loop approval system for high-risk agent actions. Prevents excessive agency by requiring explicit user confirmation before executing sensitive operations.

## Features

- **Risk Classification**: Automatically classifies actions by risk level (low/medium/high/critical)
- **Policy Engine**: Pre-approved and blocked action patterns
- **Discord Integration**: Approval requests via DM with rich embeds
- **Audit Logging**: Complete audit trail for compliance
- **Emergency Override**: Special codes for critical situations

## Installation

```bash
# Clone repository
git clone https://github.com/silarsis-bots/action-approval-system.git
cd action-approval-system

# Setup with uv
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
```

## Usage

```python
import asyncio
from action_approval_system import ApprovalCoordinator

# Initialize coordinator
coordinator = ApprovalCoordinator(
    discord_user_id="YOUR_DISCORD_ID",
    discord_bot_token="YOUR_BOT_TOKEN"
)

# Check action before executing
async def main():
    result = await coordinator.check_action(
        "exec",
        command="rm -rf /tmp/old-files"
    )

    if coordinator.is_allowed(result):
        print("Action approved - executing...")
        # Execute the action
    else:
        print(f"Action blocked: {result.reason}")

asyncio.run(main())
```

## Risk Levels

| Level | Description | Action |
|-------|-------------|--------|
| Low | Safe operations (read, search) | Auto-approve |
| Medium | Moderate risk (write, message) | Auto-approve + log |
| High | Significant risk (email, social) | Require approval |
| Critical | Dangerous (exec, delete system) | Require approval + override |

## Configuration

Create `~/.openclaw/config/approval-system.json`:

```json
{
  "discord": {
    "user_id": "YOUR_DISCORD_ID",
    "bot_token": "YOUR_BOT_TOKEN",
    "timeout_seconds": 300
  },
  "preapproved_patterns": [
    {"tool": "read", "path_pattern": "^/home/user/safe/.*"}
  ],
  "blocked_patterns": [
    {"tool": "exec", "pattern": "rm -rf /"}
  ]
}
```

## Testing

```bash
pytest -v
```

## License

MIT
