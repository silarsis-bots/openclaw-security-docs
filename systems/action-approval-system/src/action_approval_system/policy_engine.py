"""Policy engine for pre-approved and blocked action patterns."""

import re
from typing import List, Dict, Any, Optional
from pathlib import Path
import json

from action_approval_system.models import Action


class PolicyRule:
    """Single policy rule for matching actions."""

    def __init__(
        self,
        tool: Optional[str] = None,
        pattern: Optional[str] = None,
        path_pattern: Optional[str] = None,
        description: str = ""
    ) -> None:
        self.tool = tool
        self.pattern = pattern
        self.path_pattern = path_pattern
        self.description = description
        self._compiled_pattern = re.compile(pattern) if pattern else None
        self._compiled_path = re.compile(path_pattern) if path_pattern else None

    def matches(self, action: Action) -> bool:
        """Check if an action matches this rule."""
        # Check tool
        if self.tool and action.tool != self.tool:
            return False

        # Check parameter pattern
        if self._compiled_pattern:
            param_text = " ".join(str(v) for v in action.parameters.values())
            if not self._compiled_pattern.search(param_text):
                return False

        # Check path pattern
        if self._compiled_path:
            path = action.parameters.get("path", "")
            if not self._compiled_path.search(path):
                return False

        return True


class PolicyEngine:
    """Manages pre-approved and blocked action patterns."""

    DEFAULT_PREAPPROVED = [
        {"tool": "read", "path_pattern": r"^/home/node/\.openclaw/workspace/.*", "description": "Workspace file reads"},
        {"tool": "read", "path_pattern": r"^/home/node/\.openclaw/docs/.*", "description": "Documentation reads"},
        {"tool": "memory_search", "description": "Memory searches"},
        {"tool": "web_search", "description": "Web searches"},
        {"tool": "web_fetch", "description": "Web fetches"},
    ]

    DEFAULT_BLOCKED = [
        {"tool": "exec", "pattern": r"rm\s+-rf\s+/\s*$", "description": "Root deletion"},
        {"tool": "exec", "pattern": r"rm\s+-rf\s+/boot", "description": "Boot deletion"},
        {"tool": "exec", "pattern": r"mkfs\.|format\s+/dev", "description": "Disk formatting"},
        {"tool": "exec", "pattern": r"curl.*\|.*sh|wget.*\|.*sh", "description": "Pipe to shell"},
        {"tool": "write", "path_pattern": r"/etc/passwd|/etc/shadow", "description": "Password files"},
        {"tool": "edit", "path_pattern": r"/etc/passwd|/etc/shadow", "description": "Password files"},
    ]

    def __init__(self, config_path: Optional[str] = None) -> None:
        self.preapproved: List[PolicyRule] = []
        self.blocked: List[PolicyRule] = []
        self._load_defaults()

        if config_path:
            self._load_config(config_path)

    def _load_defaults(self) -> None:
        """Load default policies."""
        for rule in self.DEFAULT_PREAPPROVED:
            self.preapproved.append(PolicyRule(**rule))
        for rule in self.DEFAULT_BLOCKED:
            self.blocked.append(PolicyRule(**rule))

    def _load_config(self, path: str) -> None:
        """Load policies from config file."""
        config_file = Path(path).expanduser()
        if not config_file.exists():
            return

        try:
            with open(config_file) as f:
                config = json.load(f)

            # Add custom preapproved rules
            for rule in config.get("preapproved", []):
                self.preapproved.append(PolicyRule(**rule))

            # Add custom blocked rules
            for rule in config.get("blocked", []):
                self.blocked.append(PolicyRule(**rule))
        except Exception:
            # If config is broken, continue with defaults
            pass

    def is_preapproved(self, action: Action) -> bool:
        """Check if action matches pre-approved patterns."""
        return any(rule.matches(action) for rule in self.preapproved)

    def is_blocked(self, action: Action) -> tuple[bool, Optional[str]]:
        """Check if action matches blocked patterns."""
        for rule in self.blocked:
            if rule.matches(action):
                return True, rule.description
        return False, None

    def add_preapproved(self, rule: Dict[str, Any]) -> None:
        """Add a pre-approved rule."""
        self.preapproved.append(PolicyRule(**rule))

    def add_blocked(self, rule: Dict[str, Any]) -> None:
        """Add a blocked rule."""
        self.blocked.append(PolicyRule(**rule))
