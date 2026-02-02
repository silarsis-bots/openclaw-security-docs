"""Action logging for behavioral monitoring."""

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Optional
from collections import deque

from behavioral_monitoring_system.models import Action, ActionRecord


class ActionLogger:
    """Logs and retrieves agent actions for analysis."""

    def __init__(
        self,
        log_dir: str = "~/.openclaw/logs/actions",
        memory_window: int = 1000
    ) -> None:
        self.log_dir = Path(log_dir).expanduser()
        self.log_dir.mkdir(parents=True, exist_ok=True)

        # In-memory recent actions
        self.recent_actions: deque[ActionRecord] = deque(maxlen=memory_window)

    def log(self, action: Action, context: Optional[dict] = None) -> None:
        """Log an action."""
        record = ActionRecord(
            action=action,
            context=context or {},
            recorded_at=datetime.now()
        )

        # Add to memory
        self.recent_actions.append(record)

        # Write to daily log file
        self._write_to_file(record)

    def _write_to_file(self, record: ActionRecord) -> None:
        """Write record to daily log file."""
        # Ensure directory exists
        self.log_dir.mkdir(parents=True, exist_ok=True)

        date_str = record.recorded_at.strftime("%Y-%m-%d")
        log_file = self.log_dir / f"actions-{date_str}.jsonl"

        with open(log_file, "a") as f:
            data = {
                "timestamp": record.recorded_at.isoformat(),
                "tool": record.action.tool,
                "parameters": record.action.parameters,
                "session_id": record.action.session_id,
                "context": record.context
            }
            f.write(json.dumps(data) + "\n")

    def get_recent_actions(
        self,
        tool: Optional[str] = None,
        seconds: int = 60
    ) -> List[ActionRecord]:
        """Get recent actions within time window."""
        cutoff = datetime.now() - timedelta(seconds=seconds)

        results = []
        for record in reversed(self.recent_actions):
            if record.recorded_at < cutoff:
                break
            if tool is None or record.action.tool == tool:
                results.append(record)

        return results

    def get_action_count(
        self,
        tool: Optional[str] = None,
        seconds: int = 60
    ) -> int:
        """Count actions within time window."""
        return len(self.get_recent_actions(tool, seconds))

    def get_tool_sequence(self, n: int = 10) -> List[str]:
        """Get recent tool sequence."""
        sequence = []
        for record in list(self.recent_actions)[-n:]:
            sequence.append(record.action.tool)
        return sequence

    def clear_memory(self) -> None:
        """Clear in-memory actions."""
        self.recent_actions.clear()
