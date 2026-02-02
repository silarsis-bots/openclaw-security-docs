"""Main behavioral monitoring coordinator."""

from datetime import datetime
from typing import Optional

from behavioral_monitoring_system.models import (
    Action, MonitoringResult, Baseline, Severity
)
from behavioral_monitoring_system.action_logger import ActionLogger
from behavioral_monitoring_system.anomaly_detector import AnomalyDetector


class BehavioralMonitor:
    """Main coordinator for behavioral monitoring."""

    def __init__(
        self,
        log_dir: str = "~/.openclaw/logs/actions",
        anomaly_threshold: float = 2.0
    ) -> None:
        self.logger = ActionLogger(log_dir)
        self.detector = AnomalyDetector(anomaly_threshold=anomaly_threshold)
        self.baseline = Baseline()
        self.alert_threshold = Severity.MEDIUM

    def monitor(self, tool: str, **parameters) -> MonitoringResult:
        """Monitor an action and detect anomalies."""
        action = Action(
            tool=tool,
            parameters=parameters,
            timestamp=datetime.now()
        )

        # Get recent actions for context
        recent = [r.action for r in self.logger.get_recent_actions(seconds=300)]

        # Detect anomalies
        anomalies = self.detector.detect(action, recent, self.baseline)

        # Update baseline
        self.baseline = self.detector.update_baseline(self.baseline, action)

        # Log the action
        self.logger.log(action, {"anomalies": len(anomalies)})

        # Determine if alert needed
        alert_triggered = any(
            a.severity.value >= self.alert_threshold.value for a in anomalies
        )

        # Calculate baseline score
        baseline_score = self._calculate_baseline_score(action)

        return MonitoringResult(
            action=action,
            anomalies=anomalies,
            baseline_score=baseline_score,
            alert_triggered=alert_triggered
        )

    def _calculate_baseline_score(self, action: Action) -> float:
        """Calculate how normal the action is (0-1, higher = more normal)."""
        if self.baseline.sample_count < 10:
            return 0.5  # Neutral if not enough data

        tool_count = self.baseline.tool_usage.get(action.tool, 0)
        total = sum(self.baseline.tool_usage.values())

        if total == 0:
            return 0.5

        # Score based on how common this tool is
        return tool_count / total

    def get_stats(self) -> dict:
        """Get monitoring statistics."""
        return {
            "total_actions": self.baseline.sample_count,
            "tool_usage": self.baseline.tool_usage,
            "baseline_established": self.baseline.sample_count >= 10
        }

    def is_anomalous(self, tool: str, **parameters) -> bool:
        """Quick check if action would be anomalous."""
        result = self.monitor(tool, **parameters)
        return len(result.anomalies) > 0
