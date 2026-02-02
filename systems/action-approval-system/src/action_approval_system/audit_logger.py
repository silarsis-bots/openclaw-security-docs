"""Audit logging for compliance and forensics."""

import json
from datetime import datetime
from pathlib import Path
from typing import Optional

from action_approval_system.models import AuditLogEntry, RiskAssessment, Action, Decision


class AuditLogger:
    """Logs all approval requests and decisions."""

    def __init__(self, log_dir: str = "~/.openclaw/logs/approvals") -> None:
        self.log_dir = Path(log_dir).expanduser()
        self.log_dir.mkdir(parents=True, exist_ok=True)

    def log_request(
        self,
        action: Action,
        risk_assessment: RiskAssessment,
        decision: Decision,
        approved_by: Optional[str] = None,
        context: Optional[dict] = None
    ) -> None:
        """Log an approval request with decision."""
        entry = AuditLogEntry(
            action=action,
            risk_assessment=risk_assessment,
            decision=decision,
            approved_by=approved_by,
            context=context or {}
        )

        # Write to daily log file
        log_file = self._get_log_file()

        with open(log_file, "a") as f:
            f.write(entry.model_dump_json() + "\n")

    def _get_log_file(self) -> Path:
        """Get log file for current date."""
        today = datetime.now().strftime("%Y-%m-%d")
        return self.log_dir / f"approvals-{today}.jsonl"

    def get_recent_entries(self, limit: int = 100) -> list[AuditLogEntry]:
        """Get recent log entries."""
        entries = []
        log_file = self._get_log_file()

        if not log_file.exists():
            return entries

        with open(log_file) as f:
            lines = f.readlines()

        # Get last N entries
        for line in reversed(lines[-limit:]):
            try:
                data = json.loads(line)
                entries.append(AuditLogEntry(**data))
            except Exception:
                continue

        return entries

    def get_stats(self, days: int = 7) -> dict:
        """Get approval statistics."""
        stats = {
            "total_requests": 0,
            "approved": 0,
            "denied": 0,
            "timeout": 0,
            "auto_approved": 0,
            "by_risk_level": {}
        }

        # Read last N days of logs
        for i in range(days):
            date = datetime.now()
            date_str = date.strftime("%Y-%m-%d")
            log_file = self.log_dir / f"approvals-{date_str}.jsonl"

            if not log_file.exists():
                continue

            with open(log_file) as f:
                for line in f:
                    try:
                        data = json.loads(line)
                        stats["total_requests"] += 1
                        stats[data["decision"]] += 1

                        risk_level = data["risk_assessment"]["level"]
                        if risk_level not in stats["by_risk_level"]:
                            stats["by_risk_level"][risk_level] = 0
                        stats["by_risk_level"][risk_level] += 1
                    except Exception:
                        continue

        return stats
