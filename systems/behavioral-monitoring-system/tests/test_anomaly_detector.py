"""Tests for anomaly detector."""

import pytest
from datetime import datetime

from behavioral_monitoring_system.anomaly_detector import AnomalyDetector
from behavioral_monitoring_system.models import Action, AnomalyType, Severity, Baseline


class TestAnomalyDetector:
    """Tests for the anomaly detector."""

    @pytest.fixture
    def detector(self):
        return AnomalyDetector()

    def test_no_anomalies_for_normal_action(self, detector):
        """Test that normal actions have no anomalies."""
        action = Action(tool="read", timestamp=datetime.now())
        anomalies = detector.detect(action, [], None)

        assert len(anomalies) == 0

    def test_rate_limit_detection(self, detector):
        """Test detection of rate limit violations."""
        # Create many exec actions
        recent = [Action(tool="exec") for _ in range(10)]
        new_action = Action(tool="exec")

        anomalies = detector.detect(new_action, recent, None)

        rate_anomalies = [a for a in anomalies if a.type == AnomalyType.RATE_ANOMALY]
        assert len(rate_anomalies) > 0

    def test_dangerous_sequence_detection(self, detector):
        """Test detection of dangerous tool sequences."""
        recent = [Action(tool="read")]
        new_action = Action(tool="exec")

        anomalies = detector.detect(new_action, recent, None)

        seq_anomalies = [a for a in anomalies if a.type == AnomalyType.SEQUENCE_ANOMALY]
        assert len(seq_anomalies) > 0
        assert seq_anomalies[0].severity == Severity.CRITICAL

    def test_time_anomaly_detection(self, detector):
        """Test detection of unusual time patterns."""
        # Action at 3am
        action = Action(tool="read")
        action.timestamp = action.timestamp.replace(hour=3, minute=0)

        anomalies = detector.detect(action, [], None)

        time_anomalies = [a for a in anomalies if a.type == AnomalyType.TIME_ANOMALY]
        assert len(time_anomalies) > 0

    def test_baseline_deviation_detection(self, detector):
        """Test detection of baseline deviation."""
        # Create baseline with low exec usage
        baseline = Baseline()
        baseline.sample_count = 20
        baseline.tool_usage = {"read": 100, "write": 50}

        # Now use exec many times
        action = Action(tool="exec")
        baseline.tool_usage["exec"] = 500  # Much higher

        anomalies = detector.detect(action, [], baseline)

        baseline_anomalies = [a for a in anomalies if a.type == AnomalyType.BASELINE_DEVIATION]
        assert len(baseline_anomalies) > 0

    def test_update_baseline(self, detector):
        """Test baseline updating."""
        baseline = Baseline()
        action = Action(tool="read")

        updated = detector.update_baseline(baseline, action)

        assert updated.sample_count == 1
        assert updated.tool_usage["read"] == 1

    def test_multiple_anomalies(self, detector):
        """Test detection of multiple anomalies."""
        # Rate limit + dangerous sequence
        recent = [Action(tool="read")] + [Action(tool="exec") for _ in range(10)]
        new_action = Action(tool="exec")

        anomalies = detector.detect(new_action, recent, None)

        # Should detect at least one anomaly (rate limit)
        assert len(anomalies) >= 1
