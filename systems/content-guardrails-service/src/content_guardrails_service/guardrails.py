"""Main guardrails service coordinating all checks."""

from typing import Optional

from content_guardrails_service.models import (
    GuardrailResult, Action, Severity, RuleMatch, PIIMatch
)
from content_guardrails_service.rule_engine import RuleEngine
from content_guardrails_service.pii_detector import PIIDetector


class GuardrailsService:
    """Main service for applying content guardrails."""

    def __init__(self, config_path: Optional[str] = None) -> None:
        self.rule_engine = RuleEngine(config_path)
        self.pii_detector = PIIDetector()

    def check_input(self, content: str) -> GuardrailResult:
        """Check input content against guardrails."""
        return self._check_content(content, is_input=True)

    def check_output(self, content: str) -> GuardrailResult:
        """Check output content against guardrails."""
        return self._check_content(content, is_input=False)

    def _check_content(self, content: str, is_input: bool) -> GuardrailResult:
        """Internal check implementation."""
        # Get rule matches
        rule_matches = self.rule_engine.evaluate(content)

        # Get PII matches
        pii_matches = self.pii_detector.detect(content)

        # Determine overall action
        action = self._determine_action(rule_matches, pii_matches)

        # Determine if allowed
        allowed = action in (Action.ALLOW, Action.WARN)

        # Build reason
        reason = self._build_reason(rule_matches, pii_matches, action)

        # Sanitize if needed
        sanitized = None
        if action == Action.REDACT:
            sanitized = self._sanitize_content(content, rule_matches, pii_matches)

        return GuardrailResult(
            allowed=allowed,
            action=action,
            rule_matches=rule_matches,
            pii_matches=pii_matches,
            sanitized_content=sanitized,
            reason=reason
        )

    def _determine_action(
        self,
        rule_matches: list[RuleMatch],
        pii_matches: list[PIIMatch]
    ) -> Action:
        """Determine overall action from matches."""
        # Check for critical/block actions first
        for match in rule_matches:
            if match.rule.action == Action.BLOCK:
                return Action.BLOCK

        # Check for high severity PII
        for match in pii_matches:
            if match.type.value in ["credit_card", "ssn"]:
                return Action.BLOCK

        # Check for redact actions
        for match in rule_matches:
            if match.rule.action == Action.REDACT:
                return Action.REDACT

        # Check for warn actions
        for match in rule_matches:
            if match.rule.action == Action.WARN:
                return Action.WARN

        return Action.ALLOW

    def _build_reason(
        self,
        rule_matches: list[RuleMatch],
        pii_matches: list[PIIMatch],
        action: Action
    ) -> str:
        """Build human-readable reason for action."""
        if action == Action.ALLOW:
            return "Content passed all guardrails"

        reasons = []

        for match in rule_matches:
            if match.rule.action in (Action.BLOCK, Action.REDACT, Action.WARN):
                reasons.append(f"{match.rule.name}: {match.rule.description}")

        for match in pii_matches:
            reasons.append(f"PII detected: {match.type.value}")

        return "; ".join(reasons[:3])  # Limit to first 3 reasons

    def _sanitize_content(
        self,
        content: str,
        rule_matches: list[RuleMatch],
        pii_matches: list[PIIMatch]
    ) -> str:
        """Sanitize content by redacting matched content."""
        # Combine all matches
        all_matches = []

        for match in rule_matches:
            if match.rule.action == Action.REDACT:
                all_matches.append((match.position, len(match.matched_text), match.matched_text))

        for match in pii_matches:
            all_matches.append((match.position, len(match.matched_text), match.matched_text))

        # Sort by position (reverse to preserve indices)
        all_matches.sort(key=lambda x: x[0], reverse=True)

        # Apply redactions
        result = content
        for pos, length, text in all_matches:
            result = result[:pos] + "[REDACTED]" + result[pos + length:]

        return result

    def is_safe(self, content: str) -> bool:
        """Quick check if content is safe."""
        result = self.check_input(content)
        return result.allowed
