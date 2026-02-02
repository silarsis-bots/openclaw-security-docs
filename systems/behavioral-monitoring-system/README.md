# Behavioral Monitoring System

Anomaly detection for agent behavior patterns. Detects unusual actions, rate violations, and potentially malicious sequences.

## Features

- **Action Logging**: Records all tool calls with context
- **Rate Limiting**: Detects excessive tool usage
- **Sequence Detection**: Identifies dangerous tool combinations
- **Baseline Learning**: Learns normal behavior patterns
- **Time Analysis**: Detects unusual activity times

## Installation

```bash
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
```

## Usage

```python
from behavioral_monitoring_system import BehavioralMonitor

monitor = BehavioralMonitor()

# Monitor an action
result = monitor.monitor("exec", command="ls -la")

if result.alert_triggered:
    print(f"Anomalies: {[a.description for a in result.anomalies]}")

# Quick check
if monitor.is_anomalous("exec"):
    print("Action would be anomalous")

# Get stats
stats = monitor.get_stats()
print(f"Total actions: {stats['total_actions']}")
```

## Anomaly Types

- **Rate Anomaly**: Too many actions in short time
- **Sequence Anomaly**: Dangerous tool combinations (e.g., read -> exec)
- **Time Anomaly**: Actions at unusual hours
- **Baseline Deviation**: Unusual tool usage patterns

## Testing

```bash
pytest -v
```

## License

MIT
