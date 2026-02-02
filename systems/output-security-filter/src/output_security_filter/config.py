"""Configuration management for the output security filter."""

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Any, List, Optional


@dataclass
class ScannerConfig:
    """Configuration for a single scanner."""
    enabled: bool
    config_path: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ActionConfig:
    """Configuration for severity-based actions."""
    action: str
    alert: bool


@dataclass
class RedactionConfig:
    """Configuration for redaction behavior."""
    placeholder: str = "[REDACTED]"
    preserve_length: bool = False


@dataclass
class AlertingConfig:
    """Configuration for alerting."""
    enabled: bool
    channels: List[str]
    rate_limit_seconds: int


@dataclass
class LoggingConfig:
    """Configuration for logging."""
    level: str
    path: str
    max_size_mb: int
    retention_days: int


@dataclass
class FilterConfig:
    """Top-level configuration for the output security filter."""
    version: str
    enabled: bool
    scanners: Dict[str, ScannerConfig]
    actions: Dict[str, ActionConfig]
    redaction: RedactionConfig
    alerting: AlertingConfig
    logging: LoggingConfig

    @classmethod
    def from_file(cls, path: str) -> "FilterConfig":
        """Load configuration from a JSON file."""
        with open(path, 'r') as f:
            data = json.load(f)
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FilterConfig":
        """Create configuration from a dictionary."""
        scanners = {
            name: ScannerConfig(
                enabled=cfg.get("enabled", True),
                config_path=cfg.get("config"),
                extra={k: v for k, v in cfg.items() if k not in ("enabled", "config")}
            )
            for name, cfg in data.get("scanners", {}).items()
        }

        actions = {
            name: ActionConfig(
                action=cfg["action"],
                alert=cfg.get("alert", False)
            )
            for name, cfg in data.get("actions", {}).items()
        }

        redaction_data = data.get("redaction", {})
        redaction = RedactionConfig(
            placeholder=redaction_data.get("placeholder", "[REDACTED]"),
            preserve_length=redaction_data.get("preserve_length", False)
        )

        alerting_data = data.get("alerting", {})
        alerting = AlertingConfig(
            enabled=alerting_data.get("enabled", True),
            channels=alerting_data.get("channels", ["discord_dm"]),
            rate_limit_seconds=alerting_data.get("rate_limit_seconds", 60)
        )

        logging_data = data.get("logging", {})
        logging = LoggingConfig(
            level=logging_data.get("level", "INFO"),
            path=logging_data.get("path", "~/.openclaw/logs/output-filter.log"),
            max_size_mb=logging_data.get("max_size_mb", 100),
            retention_days=logging_data.get("retention_days", 30)
        )

        return cls(
            version=data.get("version", "1.0"),
            enabled=data.get("enabled", True),
            scanners=scanners,
            actions=actions,
            redaction=redaction,
            alerting=alerting,
            logging=logging
        )

    def expand_path(self, path: str) -> str:
        """Expand user home and environment variables in a path."""
        return os.path.expanduser(os.path.expandvars(path))
