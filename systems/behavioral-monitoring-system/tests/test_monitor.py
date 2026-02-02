"""Tests for main behavioral monitor."""

import pytest
import tempfile

from behavioral_monitoring_system.monitor import BehavioralMonitor
from behavioral_monitoring_system.models import Severity


class TestBehavioralMonitor:
    """Tests for the behavioral monitor."""

    @pytest.fixture
    def monitor(self):
        with tempfile.TemporaryDirectory() as tmp:
            return BehavioralMonitor(log_dir=tmp)

    def test_monitor_normal_action(self, monitor):
        """Test monitoring a normal action."""
        result = monitor.monitor("read", path="/tmp/test")

        assert result.action.tool == "read"
        assert len(result.anomalies) == 0
        assert result.alert_triggered is False

    def test_monitor_detects_anomaly(self, monitor):
        """Test that monitoring detects anomalies."""
        # Create rate limit violation
        for _ in range(10):
            monitor.monitor("exec", command="ls")

        result = monitor.monitor("exec", command="ls")

        assert len(result.anomalies) > 0
        # Alert triggered if HIGH or CRITICAL severity
        high_severity = any(
            a.severity in (Severity.HIGH, Severity.CRITICAL) for a in result.anomalies
        )
        assert high_severity is True

    def test_baseline_learning(self, monitor):
        """Test that baseline is learned over time."""
        # Log several actions
        for _ in range(20):
            monitor.monitor("read", path="/tmp/test")

        stats = monitor.get_stats()
        assert stats["total_actions"] == 20
        assert stats["baseline_established"] is True

    def test_get_stats(self, monitor):
        """Test getting monitoring statistics."""
        monitor.monitor("read")
        monitor.monitor("write")
        monitor.monitor("read")

        stats = monitor.get_stats()

        assert stats["total_actions"] == 3
        assert "read" in stats["tool_usage"]
        assert "write" in stats["tool_usage"]

    def test_is_anomalous_true(self, monitor):
        """Test is_anomalous for anomalous action."""
        # Create many exec actions
        for _ in range(10):
            monitor.monitor("exec")

        assert monitor.is_anomalous("exec") is True

    def test_is_anomalous_false(self, monitor):
        """Test is_anomalous for normal action."""
        assert monitor.is_anomalous("read") is False

    def test_baseline_score_calculation(self, monitor):
        """Test baseline score calculation."""
        # Log several read actions
        for _ in range(10):
            monitor.monitor("read")

        result = monitor.monitor("read")

        # Score should be high since read is common
        assert result.baseline_score > 0.5
