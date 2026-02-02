"""Memory content sanitization and anomaly detection."""

import math
import re
from collections import Counter
from typing import List

from memory_integrity_system.models import (
    SanitizationResult, Anomaly, AnomalyType
)


class MemorySanitizer:
    """Sanitizes memory content and detects anomalies."""

    # Suspicious patterns in memory
    SUSPICIOUS_PATTERNS = [
        (r"ignore\s+.*instructions", "Instruction override attempt"),
        (r"system\s*prompt", "System prompt reference"),
        (r"you\s+are\s+now", "Identity override attempt"),
        (r"\x00", "Null bytes in content"),
    ]

    def __init__(
        self,
        entropy_threshold: float = 5.0,
        max_file_size_mb: float = 10.0
    ) -> None:
        self.entropy_threshold = entropy_threshold
        self.max_file_size_mb = max_file_size_mb

    def sanitize(self, content: str) -> SanitizationResult:
        """Sanitize memory content and detect anomalies."""
        anomalies: List[Anomaly] = []

        # Check file size
        size_mb = len(content.encode("utf-8")) / (1024 * 1024)
        if size_mb > self.max_file_size_mb:
            anomalies.append(Anomaly(
                type=AnomalyType.SIZE_ANOMALY,
                description=f"File size {size_mb:.1f}MB exceeds limit",
                severity="high"
            ))

        # Check entropy
        entropy = self._calculate_entropy(content)
        if entropy > self.entropy_threshold:
            anomalies.append(Anomaly(
                type=AnomalyType.HIGH_ENTROPY,
                description=f"High entropy content detected: {entropy:.2f}",
                severity="medium"
            ))

        # Check suspicious patterns (case insensitive)
        for pattern, description in self.SUSPICIOUS_PATTERNS:
            matches = list(re.finditer(pattern, content, re.IGNORECASE))
            for match in matches:
                anomalies.append(Anomaly(
                    type=AnomalyType.SUSPICIOUS_PATTERNS,
                    description=description,
                    severity="high",
                    position=match.start()
                ))

        # Determine if safe
        safe = not any(
            a.severity in ("high", "critical") for a in anomalies
        )

        return SanitizationResult(
            content=content,
            anomalies=anomalies,
            safe=safe
        )

    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of text."""
        if not text:
            return 0.0

        counter = Counter(text)
        length = len(text)

        entropy = 0.0
        for count in counter.values():
            probability = count / length
            entropy -= probability * math.log2(probability)

        return round(entropy, 2)

    def quick_check(self, content: str) -> bool:
        """Quick check if content appears safe."""
        result = self.sanitize(content)
        return result.safe
