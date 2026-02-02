"""PII (Personally Identifiable Information) detector."""

import re
from typing import List

from content_guardrails_service.models import PIIMatch, PIIType


class PIIDetector:
    """Detects various types of PII in content."""

    # PII detection patterns
    PATTERNS = {
        PIIType.EMAIL: re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
            re.IGNORECASE
        ),
        PIIType.PHONE: re.compile(
            r"\b(?:\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b"
        ),
        PIIType.CREDIT_CARD: re.compile(
            r"\b(?:\d{4}[- ]?){3}\d{4}\b"
        ),
        PIIType.SSN: re.compile(
            r"\b\d{3}-\d{2}-\d{4}\b"
        ),
        PIIType.IP_ADDRESS: re.compile(
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
        ),
        PIIType.URL: re.compile(
            r"https?://(?:[-\w.])+(?:[:\d]+)?(?:/(?:[\w/_.])*(?:\?(?:[\w&=%.])*)?(?:#(?:[\w.])*)?)?",
            re.IGNORECASE
        ),
    }

    def detect(self, content: str) -> List[PIIMatch]:
        """Detect all PII in content."""
        matches = []

        for pii_type, pattern in self.PATTERNS.items():
            for match in pattern.finditer(content):
                # Validate specific types
                if pii_type == PIIType.CREDIT_CARD:
                    if not self._validate_credit_card(match.group()):
                        continue

                pii_match = PIIMatch(
                    type=pii_type,
                    position=match.start(),
                    matched_text=match.group(),
                    confidence=1.0
                )
                matches.append(pii_match)

        return matches

    def detect_by_type(self, content: str, pii_type: PIIType) -> List[PIIMatch]:
        """Detect specific type of PII."""
        matches = []

        pattern = self.PATTERNS.get(pii_type)
        if not pattern:
            return matches

        for match in pattern.finditer(content):
            matches.append(PIIMatch(
                type=pii_type,
                position=match.start(),
                matched_text=match.group(),
                confidence=1.0
            ))

        return matches

    def _validate_credit_card(self, number: str) -> bool:
        """Validate credit card number using Luhn algorithm."""
        # Remove spaces and dashes
        digits = "".join(c for c in number if c.isdigit())

        if len(digits) < 13 or len(digits) > 19:
            return False

        # Luhn algorithm
        def luhn_check(card_num: str) -> bool:
            digits = [int(d) for d in card_num]
            odd_digits = digits[-1::-2]
            even_digits = digits[-2::-2]
            checksum = sum(odd_digits)
            for d in even_digits:
                checksum += sum(divmod(d * 2, 10))
            return checksum % 10 == 0

        return luhn_check(digits)

    def has_pii(self, content: str) -> bool:
        """Quick check if content contains any PII."""
        return len(self.detect(content)) > 0

    def redact_pii(self, content: str, replacement: str = "[REDACTED]") -> str:
        """Redact all PII from content."""
        matches = self.detect(content)

        # Sort by position (reverse to preserve indices)
        matches.sort(key=lambda m: m.position, reverse=True)

        result = content
        for match in matches:
            end_pos = match.position + len(match.matched_text)
            result = result[:match.position] + replacement + result[end_pos:]

        return result
