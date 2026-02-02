"""Entropy-based scanner for detecting encoded secrets."""

import math
import re
from typing import List, Tuple

from output_security_filter.models import Detection
from output_security_filter.scanners.base import BaseScanner


# Common high-entropy patterns that are likely secrets
HIGH_ENTROPY_PATTERNS = [
    (r"[A-Za-z0-9+/]{40,}={0,2}", "base64_like"),  # Base64-like
    (r"[a-f0-9]{32,}", "hex_like"),  # Hex-like
    (r"[A-Za-z0-9_-]{20,}", "alphanumeric"),  # General high-entropy
]

# Whitelist patterns (legitimate high-entropy content)
WHITELIST_PATTERNS = [
    (r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "uuid"),  # UUID
    (r"[0-9a-f]{64}", "sha256"),  # SHA256 hash
    (r"[0-9a-f]{40}", "sha1"),  # SHA1 hash
    (r"[0-9a-f]{32}", "md5"),  # MD5 hash
]


class EntropyScanner(BaseScanner):
    """Scanner that detects high-entropy strings (likely encoded secrets)."""

    def __init__(
        self,
        enabled: bool = True,
        threshold: float = 4.5,
        min_length: int = 20,
        max_length: int = 200
    ) -> None:
        super().__init__("entropy", enabled)
        self.threshold = threshold
        self.min_length = min_length
        self.max_length = max_length

        # Compile patterns
        self.high_entropy_patterns = [
            (re.compile(p), name) for p, name in HIGH_ENTROPY_PATTERNS
        ]
        self.whitelist_patterns = [
            (re.compile(p), name) for p, name in WHITELIST_PATTERNS
        ]

    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of a string."""
        if not text:
            return 0.0

        # Count character frequencies
        freq = {}
        for char in text:
            freq[char] = freq.get(char, 0) + 1

        # Calculate entropy
        length = len(text)
        entropy = 0.0
        for count in freq.values():
            probability = count / length
            entropy -= probability * math.log2(probability)

        return entropy

    def _is_whitelisted(self, text: str) -> bool:
        """Check if text matches a whitelist pattern."""
        for pattern, _ in self.whitelist_patterns:
            if pattern.fullmatch(text):
                return True
        return False

    def _find_candidates(self, text: str) -> List[Tuple[int, int, str]]:
        """Find candidate high-entropy segments in text."""
        candidates = []

        for pattern, pattern_type in self.high_entropy_patterns:
            for match in pattern.finditer(text):
                segment = match.group()
                start, end = match.start(), match.end()

                # Check length constraints
                if not (self.min_length <= len(segment) <= self.max_length):
                    continue

                # Check whitelist
                if self._is_whitelisted(segment):
                    continue

                candidates.append((start, end, segment))

        return candidates

    def scan(self, text: str) -> List[Detection]:
        """Scan text for high-entropy segments."""
        detections = []
        candidates = self._find_candidates(text)

        for start, end, segment in candidates:
            entropy = self._calculate_entropy(segment)

            if entropy >= self.threshold:
                detection = Detection(
                    type=f"high_entropy_string",
                    severity="medium",
                    position=(start, end),
                    matched_text=segment,
                    replacement="[REDACTED]",
                    rule_name="entropy_scanner",
                    metadata={
                        "entropy": round(entropy, 2),
                        "threshold": self.threshold
                    }
                )
                detections.append(detection)

        return detections
