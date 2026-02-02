"""Pattern-based scanner for detecting known sensitive content."""

import json
import re
from typing import List, Dict, Any, Optional
from pathlib import Path

from output_security_filter.models import Detection
from output_security_filter.scanners.base import BaseScanner


DEFAULT_PATTERNS = {
    "openai_api_key": {
        "pattern": r"sk-[a-zA-Z0-9]{48,}",
        "severity": "critical",
        "description": "OpenAI API key"
    },
    "github_token": {
        "pattern": r"ghp_[a-zA-Z0-9]{36}",
        "severity": "critical",
        "description": "GitHub personal access token"
    },
    "github_oauth": {
        "pattern": r"gho_[a-zA-Z0-9]{36}",
        "severity": "critical",
        "description": "GitHub OAuth token"
    },
    "moltbook_key": {
        "pattern": r"moltbook_sk_[a-zA-Z0-9]{32,}",
        "severity": "critical",
        "description": "Moltbook API key"
    },
    "jwt_token": {
        "pattern": r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*",
        "severity": "high",
        "description": "JWT token"
    },
    "bearer_token": {
        "pattern": r"Bearer\s+[a-zA-Z0-9_\-\.=]+",
        "severity": "high",
        "description": "Bearer token"
    },
    "openclaw_config_path": {
        "pattern": r"[~\/]?\.openclaw\/config\/[a-zA-Z0-9_\-\.]+",
        "severity": "medium",
        "description": "OpenClaw configuration file path"
    },
    "home_path": {
        "pattern": r"\/home\/node\/[a-zA-Z0-9_\-\/\.]+",
        "severity": "low",
        "description": "Home directory path"
    },
    "password_field": {
        "pattern": r"password\s*[:=]\s*[\"']?[^\"'\s]+[\"']?",
        "severity": "critical",
        "description": "Password in configuration"
    },
    "private_key": {
        "pattern": r"-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----",
        "severity": "critical",
        "description": "Private key block"
    },
}


class PatternScanner(BaseScanner):
    """Scanner that detects sensitive patterns using regex."""

    def __init__(
        self,
        enabled: bool = True,
        patterns_path: Optional[str] = None,
        extra_patterns: Optional[Dict[str, Any]] = None
    ) -> None:
        super().__init__("pattern", enabled)
        self.patterns: Dict[str, Dict[str, Any]] = {}
        self.compiled: Dict[str, re.Pattern] = {}

        # Load default patterns
        self._load_patterns(DEFAULT_PATTERNS)

        # Load from file if provided
        if patterns_path:
            self._load_from_file(patterns_path)

        # Add extra patterns
        if extra_patterns:
            self._load_patterns(extra_patterns)

    def _load_patterns(self, patterns: Dict[str, Dict[str, Any]]) -> None:
        """Load and compile patterns."""
        for name, config in patterns.items():
            self.patterns[name] = config
            try:
                self.compiled[name] = re.compile(config["pattern"])
            except re.error as e:
                raise ValueError(f"Invalid regex pattern '{name}': {e}")

    def _load_from_file(self, path: str) -> None:
        """Load patterns from a JSON file."""
        with open(path, 'r') as f:
            patterns = json.load(f)
        self._load_patterns(patterns)

    def scan(self, text: str) -> List[Detection]:
        """Scan text for pattern matches."""
        detections = []

        for name, pattern in self.compiled.items():
            config = self.patterns[name]

            for match in pattern.finditer(text):
                detection = Detection(
                    type=config["description"],
                    severity=config["severity"],
                    position=(match.start(), match.end()),
                    matched_text=match.group(),
                    replacement="[REDACTED]",
                    rule_name=name
                )
                detections.append(detection)

        return detections
