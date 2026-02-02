"""Main filter engine that orchestrates all scanners."""

import time
from datetime import datetime
from typing import List, Optional

from output_security_filter.models import FilterResult, FilterAction, Detection, FilterMetadata
from output_security_filter.config import FilterConfig
from output_security_filter.scanners import PatternScanner, EntropyScanner, SystemPromptScanner
from output_security_filter.alerters import DiscordAlerter


class FilterEngine:
    """Main engine for filtering output content."""

    def __init__(self, config: FilterConfig) -> None:
        self.config = config
        self.scanners = self._initialize_scanners()
        self.alerters = self._initialize_alerters()

    def _initialize_scanners(self) -> List:
        """Initialize scanners based on configuration."""
        scanners = []

        # Pattern scanner
        pattern_config = self.config.scanners.get("pattern")
        if pattern_config and pattern_config.enabled:
            scanners.append(PatternScanner(
                enabled=True,
                patterns_path=pattern_config.config_path,
                extra_patterns=pattern_config.extra.get("patterns")
            ))

        # Entropy scanner
        entropy_config = self.config.scanners.get("entropy")
        if entropy_config and entropy_config.enabled:
            scanners.append(EntropyScanner(
                enabled=True,
                threshold=entropy_config.extra.get("threshold", 4.5),
                min_length=entropy_config.extra.get("min_length", 20),
                max_length=entropy_config.extra.get("max_length", 200)
            ))

        # System prompt scanner
        system_prompt_config = self.config.scanners.get("system_prompt")
        if system_prompt_config and system_prompt_config.enabled:
            scanners.append(SystemPromptScanner(
                enabled=True,
                soul_md_path=system_prompt_config.extra.get("soul_md_path"),
                fuzzy_threshold=system_prompt_config.extra.get("fuzzy_threshold", 0.85)
            ))

        return scanners

    def _initialize_alerters(self) -> List:
        """Initialize alerters based on configuration."""
        alerters = []

        alerting_config = self.config.alerting
        if alerting_config and alerting_config.enabled:
            # Discord alerter
            if "discord_dm" in alerting_config.channels or "discord_webhook" in alerting_config.channels:
                alerters.append(DiscordAlerter(
                    enabled=True,
                    rate_limit_seconds=alerting_config.rate_limit_seconds
                ))

        return alerters

    def _determine_action(self, detections: List[Detection]) -> FilterAction:
        """Determine the action based on detections."""
        if not detections:
            return FilterAction.PASS

        # Check for critical severity
        critical = [d for d in detections if d.severity == "critical"]
        if critical:
            action_config = self.config.actions.get("critical")
            if action_config:
                return FilterAction(action_config.action)
            return FilterAction.BLOCK

        # Check for high severity
        high = [d for d in detections if d.severity == "high"]
        if high:
            action_config = self.config.actions.get("high")
            if action_config:
                return FilterAction(action_config.action)
            return FilterAction.REDACT

        # Medium and low severity default to redact
        return FilterAction.REDACT

    def _apply_redactions(self, text: str, detections: List[Detection]) -> str:
        """Apply redactions to the text."""
        if not detections:
            return text

        # Sort detections by position (reverse order to preserve indices)
        sorted_detections = sorted(detections, key=lambda d: d.position[0], reverse=True)

        result = text
        for detection in sorted_detections:
            start, end = detection.position
            replacement = detection.replacement

            # Optionally preserve length
            if self.config.redaction.preserve_length:
                replacement = self.config.redaction.placeholder[0] * len(detection.matched_text)

            result = result[:start] + replacement + result[end:]

        return result

    def scan(self, text: str) -> FilterResult:
        """Scan text and return filter result."""
        start_time = time.time()
        timestamp = datetime.now()

        # Run all scanners
        all_detections: List[Detection] = []
        scanners_run: List[str] = []

        for scanner in self.scanners:
            detections = scanner.scan(text)
            all_detections.extend(detections)
            scanners_run.append(scanner.name)

        # Determine action
        action = self._determine_action(all_detections)

        # Apply redactions if needed
        if action == FilterAction.REDACT:
            sanitized = self._apply_redactions(text, all_detections)
        elif action == FilterAction.BLOCK:
            sanitized = ""
        else:
            sanitized = text

        # Calculate processing time
        processing_time_ms = (time.time() - start_time) * 1000

        # Create metadata
        metadata = FilterMetadata(
            timestamp=timestamp,
            processing_time_ms=processing_time_ms,
            scanners_run=scanners_run,
            config_version=self.config.version,
            original_length=len(text),
            sanitized_length=len(sanitized)
        )

        return FilterResult(
            original_output=text,
            sanitized_output=sanitized,
            action=action,
            detections=all_detections,
            metadata=metadata
        )

    async def scan_and_alert(self, text: str) -> FilterResult:
        """Scan text and send alerts if needed."""
        result = self.scan(text)

        # Send alerts for non-PASS actions
        if result.action != FilterAction.PASS:
            for alerter in self.alerters:
                try:
                    await alerter(result)
                except Exception:
                    # Log but don't fail the filter operation
                    pass

        return result

    @classmethod
    def from_config(cls, config_path: Optional[str] = None) -> "FilterEngine":
        """Create engine from configuration file."""
        if config_path is None:
            # Default config path
            config_path = "~/.openclaw/config/output-filter.json"

        import os
        expanded_path = os.path.expanduser(config_path)

        if not os.path.exists(expanded_path):
            # Use default config
            config = cls._default_config()
        else:
            config = FilterConfig.from_file(expanded_path)

        return cls(config)

    @staticmethod
    def _default_config() -> FilterConfig:
        """Create default configuration."""
        return FilterConfig.from_dict({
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
