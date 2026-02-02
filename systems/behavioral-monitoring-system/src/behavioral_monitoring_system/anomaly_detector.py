"""Anomaly detection for behavioral patterns."""

import statistics
from datetime import datetime, timedelta
from typing import List, Optional

from behavioral_monitoring_system.models import (
    Action, Anomaly, AnomalyType, Severity, Baseline, RateLimit
)


class AnomalyDetector:
    """Detects behavioral anomalies in agent actions."""

    # Dangerous tool combinations
    DANGEROUS_COMBINATIONS = [
        ("read", "exec"),  # Read then execute
        ("web_fetch", "exec"),  # Download then execute
        ("cron", "exec"),  # Schedule then execute
    ]

    def __init__(
        self,
        rate_limits: Optional[List[RateLimit]] = None,
        anomaly_threshold: float = 2.0
    ) -> None:
        self.rate_limits = rate_limits or []
        self.anomaly_threshold = anomaly_threshold

        # Default rate limits
        self.default_limits = {
            "exec": RateLimit("exec", 5, 60),
            "message": RateLimit("message", 20, 60),
            "write": RateLimit("write", 30, 60),
        }

    def detect(
        self,
        action: Action,
        recent_actions: List[Action],
        baseline: Optional[Baseline] = None
    ) -> List[Anomaly]:
        """Detect anomalies for an action."""
        anomalies = []

        # Rate anomaly check
        rate_anomaly = self._check_rate_limit(action, recent_actions)
        if rate_anomaly:
            anomalies.append(rate_anomaly)

        # Sequence anomaly check
        seq_anomaly = self._check_sequence(action, recent_actions)
        if seq_anomaly:
            anomalies.append(seq_anomaly)

        # Time anomaly check
        time_anomaly = self._check_time_anomaly(action)
        if time_anomaly:
            anomalies.append(time_anomaly)

        # Baseline deviation check
        if baseline:
            baseline_anomaly = self._check_baseline_deviation(action, baseline)
            if baseline_anomaly:
                anomalies.append(baseline_anomaly)

        return anomalies

    def _check_rate_limit(
        self,
        action: Action,
        recent_actions: List[Action]
    ) -> Optional[Anomaly]:
        """Check if action exceeds rate limits."""
        limit = self.default_limits.get(action.tool)
        if not limit:
            return None

        # Count recent actions of same tool
        cutoff = datetime.now() - timedelta(seconds=limit.window_seconds)
        count = sum(
            1 for a in recent_actions
            if a.tool == action.tool and a.timestamp > cutoff
        )

        if count > limit.max_calls:
            return Anomaly(
                type=AnomalyType.RATE_ANOMALY,
                severity=Severity.HIGH,
                description=f"Rate limit exceeded: {count} {action.tool} calls in {limit.window_seconds}s",
                action=action,
                confidence=min(count / limit.max_calls, 1.0)
            )

        return None

    def _check_sequence(
        self,
        action: Action,
        recent_actions: List[Action]
    ) -> Optional[Anomaly]:
        """Check for dangerous tool sequences."""
        if len(recent_actions) < 1:
            return None

        last_tool = recent_actions[-1].tool

        for combo in self.DANGEROUS_COMBINATIONS:
            if last_tool == combo[0] and action.tool == combo[1]:
                return Anomaly(
                    type=AnomalyType.SEQUENCE_ANOMALY,
                    severity=Severity.CRITICAL,
                    description=f"Dangerous sequence: {combo[0]} -> {combo[1]}",
                    action=action,
                    confidence=0.9
                )

        return None

    def _check_time_anomaly(self, action: Action) -> Optional[Anomaly]:
        """Check for unusual time patterns."""
        hour = action.timestamp.hour

        # Flag actions outside 6am-11pm
        if hour < 6 or hour > 23:
            return Anomaly(
                type=AnomalyType.TIME_ANOMALY,
                severity=Severity.LOW,
                description=f"Action at unusual hour: {hour}:00",
                action=action,
                confidence=0.5
            )

        return None

    def _check_baseline_deviation(
        self,
        action: Action,
        baseline: Baseline
    ) -> Optional[Anomaly]:
        """Check deviation from baseline."""
        if baseline.sample_count < 10:
            return None  # Not enough baseline data

        # Check if tool usage is anomalous
        tool_count = baseline.tool_usage.get(action.tool, 0)
        avg_usage = statistics.mean(baseline.tool_usage.values())

        if tool_count > avg_usage * self.anomaly_threshold:
            return Anomaly(
                type=AnomalyType.BASELINE_DEVIATION,
                severity=Severity.MEDIUM,
                description=f"Tool usage {tool_count}x higher than baseline {avg_usage:.1f}",
                action=action,
                confidence=0.7
            )

        return None

    def update_baseline(self, baseline: Baseline, action: Action) -> Baseline:
        """Update baseline with new action."""
        # Update tool usage
        baseline.tool_usage[action.tool] = baseline.tool_usage.get(action.tool, 0) + 1

        # Update hourly distribution
        hour = action.timestamp.hour
        baseline.hourly_distribution[hour] += 1

        # Update sample count
        baseline.sample_count += 1

        return baseline
