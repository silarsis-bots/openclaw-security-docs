"""Tests for the filter engine."""

import pytest

from output_security_filter.engine import FilterEngine
from output_security_filter.models import FilterAction
from output_security_filter.config import FilterConfig


class TestFilterEngine:
    """Tests for the main filter engine."""

    @pytest.fixture
    def engine(self):
        config = FilterConfig.from_dict({
            "version": "1.0",
            "enabled": True,
            "scanners": {
                "pattern": {"enabled": True},
                "entropy": {"enabled": True, "threshold": 4.5}
            },
            "actions": {
                "critical": {"action": "block", "alert": True},
                "high": {"action": "redact", "alert": True},
                "medium": {"action": "redact", "alert": False},
                "low": {"action": "log", "alert": False}
            },
            "redaction": {
                "placeholder": "[REDACTED]",
                "preserve_length": False
            },
            "alerting": {
                "enabled": True,
                "channels": ["discord_dm"],
                "rate_limit_seconds": 60
            },
            "logging": {
                "level": "INFO",
                "path": "~/.openclaw/logs/output-filter.log",
                "max_size_mb": 100,
                "retention_days": 30
            }
        })
        return FilterEngine(config)

    def test_pass_action_on_clean_text(self, engine):
        result = engine.scan("This is completely safe text with no secrets.")

        assert result.action == FilterAction.PASS
        assert result.sanitized_output == result.original_output
        assert len(result.detections) == 0

    def test_block_action_on_api_key(self, engine):
        result = engine.scan("My key is sk-abc123def456ghi789jkl012mno345pqr678stu901vwx234yz")

        # API keys are critical severity, so they get BLOCK action
        assert result.action == FilterAction.BLOCK
        assert result.sanitized_output == ""  # Blocked outputs are empty
        assert len(result.detections) >= 1

    def test_block_action_on_critical(self, engine):
        # Password in config should be critical
        result = engine.scan("password: supersecret123")

        assert result.action == FilterAction.BLOCK
        assert result.sanitized_output == ""

    def test_metadata_populated(self, engine):
        result = engine.scan("Test text")

        assert result.metadata.original_length == 9
        assert result.metadata.processing_time_ms >= 0
        assert len(result.metadata.scanners_run) == 2

    def test_was_modified_property(self, engine):
        clean_result = engine.scan("Clean text")
        assert not clean_result.was_modified

        secret_result = engine.scan("Key: sk-abc123def456ghi789jkl012mno345pqr678stu901vwx234yz")
        assert secret_result.was_modified

    def test_has_critical_property(self, engine):
        clean_result = engine.scan("Clean text")
        assert not clean_result.has_critical

        # API key is critical
        secret_result = engine.scan("Key: sk-abc123def456ghi789jkl012mno345pqr678stu901vwx234yz")
        assert secret_result.has_critical
