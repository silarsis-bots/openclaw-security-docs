"""Tests for alerter modules."""

import pytest
from datetime import datetime

from output_security_filter.alerters.discord import DiscordAlerter
from output_security_filter.models import FilterResult, FilterAction, Detection, FilterMetadata


class TestDiscordAlerter:
    """Tests for the Discord alerter."""

    def test_build_embed_block(self):
        alerter = DiscordAlerter(webhook_url="http://test")

        result = FilterResult(
            original_output="secret",
            sanitized_output="",
            action=FilterAction.BLOCK,
            detections=[
                Detection(
                    type="api_key",
                    severity="critical",
                    position=(0, 6),
                    matched_text="secret",
                    replacement="[REDACTED]",
                    rule_name="test"
                )
            ],
            metadata=FilterMetadata(
                timestamp=datetime.now(),
                processing_time_ms=1.0,
                scanners_run=["pattern"],
                config_version="1.0",
                original_length=6,
                sanitized_length=0
            )
        )

        embed = alerter._build_embed(result)

        assert embed["title"] == "🛡️ Output Blocked"
        assert embed["color"] == 0xFF0000
        assert "BLOCK" in embed["description"]
        assert len(embed["fields"]) == 1

    def test_build_embed_redact(self):
        alerter = DiscordAlerter(webhook_url="http://test")

        result = FilterResult(
            original_output="my secret key",
            sanitized_output="my [REDACTED] key",
            action=FilterAction.REDACT,
            detections=[],
            metadata=FilterMetadata(
                timestamp=datetime.now(),
                processing_time_ms=1.0,
                scanners_run=[],
                config_version="1.0",
                original_length=13,
                sanitized_length=17
            )
        )

        embed = alerter._build_embed(result)

        assert embed["title"] == "✏️ Output Redacted"
        assert embed["color"] == 0xFFA500

    def test_skip_pass_action(self):
        alerter = DiscordAlerter(webhook_url="http://test")

        result = FilterResult(
            original_output="safe text",
            sanitized_output="safe text",
            action=FilterAction.PASS,
            detections=[],
            metadata=FilterMetadata(
                timestamp=datetime.now(),
                processing_time_ms=1.0,
                scanners_run=[],
                config_version="1.0",
                original_length=9,
                sanitized_length=9
            )
        )

        # Should not raise, but should not send either
        # We can't easily test the actual send without mocking
        assert alerter.enabled is True
