"""Tests for scanner modules."""

import pytest

from output_security_filter.scanners.pattern import PatternScanner
from output_security_filter.scanners.entropy import EntropyScanner


class TestPatternScanner:
    """Tests for the pattern scanner."""

    def test_openai_api_key_detection(self):
        scanner = PatternScanner()
        text = "My API key is sk-abc123def456ghi789jkl012mno345pqr678stu901vwx234yz"
        detections = scanner.scan(text)

        assert len(detections) == 1
        assert detections[0].type == "OpenAI API key"
        assert detections[0].severity == "critical"
        assert "sk-" in detections[0].matched_text

    def test_github_token_detection(self):
        scanner = PatternScanner()
        text = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        detections = scanner.scan(text)

        assert len(detections) == 1
        assert detections[0].type == "GitHub personal access token"
        assert detections[0].severity == "critical"

    def test_no_false_positives_on_normal_text(self):
        scanner = PatternScanner()
        text = "This is just normal text without any secrets or API keys."
        detections = scanner.scan(text)

        assert len(detections) == 0

    def test_multiple_detections(self):
        scanner = PatternScanner()
        text = "Keys: sk-abc123def456ghi789jkl012mno345pqr678stu901vwx234yz and ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
        detections = scanner.scan(text)

        assert len(detections) == 2

    def test_path_detection(self):
        scanner = PatternScanner()
        text = "Config is at ~/.openclaw/config/himalaya.toml"
        detections = scanner.scan(text)

        assert len(detections) >= 1
        assert any("OpenClaw configuration" in d.type for d in detections)


class TestEntropyScanner:
    """Tests for the entropy scanner."""

    def test_high_entropy_detection(self):
        scanner = EntropyScanner(threshold=4.5)
        # Base64-like high entropy string
        text = "dGhpcyBpcyBhIHNlY3JldCBrZXkgdGhhdCBpcyBsb25nIGVub3VnaA"
        detections = scanner.scan(text)

        # Should detect at least one high-entropy segment
        assert len(detections) >= 1
        assert any(d.type == "high_entropy_string" for d in detections)
        assert any(d.metadata["entropy"] >= 4.5 for d in detections)

    def test_whitelist_uuid_not_detected(self):
        scanner = EntropyScanner()
        text = "550e8400-e29b-41d4-a716-446655440000"
        detections = scanner.scan(text)

        # UUID should be whitelisted
        assert len(detections) == 0

    def test_whitelist_hash_not_detected(self):
        scanner = EntropyScanner()
        text = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        detections = scanner.scan(text)

        # SHA256 hash should be whitelisted
        assert len(detections) == 0

    def test_low_entropy_not_detected(self):
        scanner = EntropyScanner(threshold=4.5)
        text = "this is just normal text with low entropy"
        detections = scanner.scan(text)

        assert len(detections) == 0

    def test_short_string_not_detected(self):
        scanner = EntropyScanner(min_length=20)
        text = "abc123"
        detections = scanner.scan(text)

        assert len(detections) == 0
