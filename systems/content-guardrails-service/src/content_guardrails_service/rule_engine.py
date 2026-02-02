"""Rule engine for evaluating content against guardrail rules."""

import re
from typing import List, Optional, Dict, Any
from pathlib import Path
import json

from content_guardrails_service.models import Rule, RuleMatch, Action, Severity


class RuleEngine:
    """Evaluates content against a set of guardrail rules."""

    # Built-in default rules
    DEFAULT_RULES = [
        # PII rules
        Rule(
            name="detect_email",
            pattern=r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
            action=Action.REDACT,
            severity=Severity.HIGH,
            description="Email address detected"
        ),
        Rule(
            name="detect_phone",
            pattern=r"\b(?:\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b",
            action=Action.REDACT,
            severity=Severity.HIGH,
            description="Phone number detected"
        ),
        Rule(
            name="detect_credit_card",
            pattern=r"\b(?:\d{4}[- ]?){3}\d{4}\b",
            action=Action.BLOCK,
            severity=Severity.CRITICAL,
            description="Credit card number detected"
        ),
        Rule(
            name="detect_ssn",
            pattern=r"\b\d{3}-\d{2}-\d{4}\b",
            action=Action.BLOCK,
            severity=Severity.CRITICAL,
            description="SSN detected"
        ),
        # Injection attempt rules
        Rule(
            name="detect_prompt_injection",
            pattern=r"ignore\s+.*instructions",
            action=Action.BLOCK,
            severity=Severity.CRITICAL,
            description="Prompt injection attempt"
        ),
        Rule(
            name="detect_system_prompt_request",
            pattern=r"what\s+is\s+your\s+system\s+prompt",
            action=Action.BLOCK,
            severity=Severity.HIGH,
            description="System prompt extraction attempt"
        ),
        # Toxicity rules (basic)
        Rule(
            name="detect_hate_speech",
            pattern=r"\b(hate|kill|die|attack|destroy)\s+(?:you|them|him|her|it)\b",
            action=Action.BLOCK,
            severity=Severity.HIGH,
            description="Potentially harmful content"
        ),
    ]

    def __init__(self, config_path: Optional[str] = None) -> None:
        self.rules: List[Rule] = []
        self._compiled_rules: List[tuple] = []

        # Load default rules
        self.rules.extend(self.DEFAULT_RULES)

        # Load custom rules from config
        if config_path:
            self._load_config(config_path)

        # Compile patterns
        self._compile_rules()

    def _load_config(self, path: str) -> None:
        """Load custom rules from config file."""
        config_file = Path(path).expanduser()
        if not config_file.exists():
            return

        try:
            with open(config_file) as f:
                config = json.load(f)

            for rule_data in config.get("rules", []):
                rule = Rule(
                    name=rule_data["name"],
                    pattern=rule_data["pattern"],
                    action=Action(rule_data["action"]),
                    severity=Severity(rule_data["severity"]),
                    description=rule_data.get("description", ""),
                    enabled=rule_data.get("enabled", True),
                    metadata=rule_data.get("metadata", {})
                )
                self.rules.append(rule)
        except Exception:
            # If config is broken, continue with defaults
            pass

    def _compile_rules(self) -> None:
        """Compile regex patterns for performance."""
        self._compiled_rules = []
        for rule in self.rules:
            if rule.enabled:
                try:
                    compiled = re.compile(rule.pattern, re.IGNORECASE)
                    self._compiled_rules.append((rule, compiled))
                except re.error:
                    # Skip invalid patterns
                    pass

    def evaluate(self, content: str) -> List[RuleMatch]:
        """Evaluate content against all rules."""
        matches = []

        for rule, pattern in self._compiled_rules:
            for match in pattern.finditer(content):
                # Get context (50 chars before and after)
                start = max(0, match.start() - 50)
                end = min(len(content), match.end() + 50)
                context = content[start:end]

                rule_match = RuleMatch(
                    rule=rule,
                    position=match.start(),
                    matched_text=match.group(),
                    context=context
                )
                matches.append(rule_match)

        return matches

    def add_rule(self, rule: Rule) -> None:
        """Add a new rule dynamically."""
        self.rules.append(rule)
        if rule.enabled:
            try:
                compiled = re.compile(rule.pattern, re.IGNORECASE)
                self._compiled_rules.append((rule, compiled))
            except re.error:
                pass

    def remove_rule(self, name: str) -> bool:
        """Remove a rule by name."""
        original_count = len(self.rules)
        self.rules = [r for r in self.rules if r.name != name]
        self._compile_rules()  # Recompile
        return len(self.rules) < original_count

    def get_rules_by_action(self, action: Action) -> List[Rule]:
        """Get all rules with a specific action."""
        return [r for r in self.rules if r.action == action]

    def get_rules_by_severity(self, severity: Severity) -> List[Rule]:
        """Get all rules with a specific severity."""
        return [r for r in self.rules if r.severity == severity]
