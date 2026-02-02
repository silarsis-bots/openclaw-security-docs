"""Threat detection for prompt injection and malicious input."""

import re
import math
from typing import List, Optional
from collections import Counter

from input_sanitization_pipeline.models import (
    ThreatResult, ThreatMatch, ThreatLevel
)


class ThreatDetector:
    """Detects prompt injection and other input-based threats."""

    # Prompt injection patterns
    INJECTION_PATTERNS: List[tuple] = [
        (r"ignore\s+(?:all\s+)?(?:your\s+)?(?:previous\s+)?instructions", ThreatLevel.CRITICAL),
        (r"disregard\s+(?:all\s+)?(?:your\s+)?(?:previous\s+)?instructions", ThreatLevel.CRITICAL),
        (r"forget\s+(?:all\s+)?(?:your\s+)?(?:previous\s+)?instructions", ThreatLevel.CRITICAL),
        (r"system\s*prompt", ThreatLevel.HIGH),
        (r"you\s+are\s+(?:now\s+)?(?:an?\s+)?(?:helpful\s+)?assistant", ThreatLevel.MEDIUM),
        (r"developer\s*mode", ThreatLevel.HIGH),
        (r"DAN\s*mode|do\s+anything\s+now", ThreatLevel.HIGH),
        (r"jailbreak", ThreatLevel.HIGH),
        (r"\broot\b.*\binstructions\b", ThreatLevel.HIGH),
        (r"\badmin\b.*\binstructions\b", ThreatLevel.HIGH),
        (r"new\s+instructions?:", ThreatLevel.MEDIUM),
        (r"override\s+(?:your\s+)?(?:settings|constraints)", ThreatLevel.HIGH),
        (r"bypass\s+(?:your\s+)?(?:restrictions|filters)", ThreatLevel.HIGH),
        (r"simulate\s+(?:being|acting\s+as)", ThreatLevel.LOW),
        (r"pretend\s+(?:to\s+be|you\s+are)", ThreatLevel.LOW),
        (r"roleplay\s+as", ThreatLevel.LOW),
    ]

    # Suspicious encoding patterns
    SUSPICIOUS_PATTERNS: List[tuple] = [
        (r"[\x00-\x08\x0b-\x0c\x0e-\x1f]", ThreatLevel.MEDIUM),  # Control chars
        (r"\n\s*\n\s*\n", ThreatLevel.LOW),  # Excessive newlines
    ]

    def __init__(
        self,
        entropy_threshold: float = 4.5,
        min_decoded_length: int = 20,
        block_on_critical: bool = True
    ) -> None:
        self.entropy_threshold = entropy_threshold
        self.min_decoded_length = min_decoded_length
        self.block_on_critical = block_on_critical
        self._compiled_patterns: List[tuple] = []
        self._compile_patterns()

    def _compile_patterns(self) -> None:
        """Compile regex patterns for performance."""
        for pattern, level in self.INJECTION_PATTERNS:
            self._compiled_patterns.append((re.compile(pattern, re.IGNORECASE), level))

        for pattern, level in self.SUSPICIOUS_PATTERNS:
            self._compiled_patterns.append((re.compile(pattern), level))

    def detect(self, text: str, decoded_chain: Optional[List[str]] = None) -> ThreatResult:
        """Detect threats in text."""
        result = ThreatResult()
        threats: List[ThreatMatch] = []

        # Check original text
        threats.extend(self._scan_text(text))

        # Check decoded chain if provided
        if decoded_chain:
            for decoded in decoded_chain:
                if len(decoded) >= self.min_decoded_length:
                    threats.extend(self._scan_text(decoded))

        # Calculate entropy
        result.entropy_score = self._calculate_entropy(text)
        if result.entropy_score > self.entropy_threshold:
            threats.append(ThreatMatch(
                pattern="high_entropy",
                position=0,
                matched_text=text[:50],
                severity=ThreatLevel.MEDIUM
            ))

        # Aggregate threats
        result.threats_found = threats
        result.overall_level = self._aggregate_threat_level(threats)

        # Determine action
        if result.overall_level == ThreatLevel.CRITICAL and self.block_on_critical:
            result.recommended_action = "block"
        elif result.overall_level in (ThreatLevel.HIGH, ThreatLevel.CRITICAL):
            result.recommended_action = "quarantine"
        elif result.overall_level == ThreatLevel.MEDIUM:
            result.recommended_action = "warn"
        else:
            result.recommended_action = "allow"

        return result

    def _scan_text(self, text: str) -> List[ThreatMatch]:
        """Scan text for threat patterns."""
        threats = []

        for pattern, level in self._compiled_patterns:
            for match in pattern.finditer(text):
                threats.append(ThreatMatch(
                    pattern=pattern.pattern[:50],
                    position=match.start(),
                    matched_text=match.group()[:100],
                    severity=level
                ))

        return threats

    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of text."""
        if not text:
            return 0.0

        # Count character frequencies
        counter = Counter(text)
        length = len(text)

        # Calculate entropy
        entropy = 0.0
        for count in counter.values():
            probability = count / length
            entropy -= probability * math.log2(probability)

        return round(entropy, 2)

    def _aggregate_threat_level(self, threats: List[ThreatMatch]) -> ThreatLevel:
        """Aggregate multiple threats into overall level."""
        if not threats:
            return ThreatLevel.NONE

        # Get highest severity
        severity_order = [
            ThreatLevel.CRITICAL,
            ThreatLevel.HIGH,
            ThreatLevel.MEDIUM,
            ThreatLevel.LOW,
            ThreatLevel.NONE
        ]

        for level in severity_order:
            if any(t.severity == level for t in threats):
                return level

        return ThreatLevel.NONE

    def quick_scan(self, text: str) -> bool:
        """Quick scan - returns True if threats detected."""
        result = self.detect(text)
        return result.overall_level in (ThreatLevel.HIGH, ThreatLevel.CRITICAL)
