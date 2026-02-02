"""Data models for the output security filter."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, auto
from typing import List, Tuple, Optional, Dict, Any


class FilterAction(Enum):
    """Actions that can be taken on filtered output."""
    PASS = "pass"
    REDACT = "redact"
    BLOCK = "block"


@dataclass
class Detection:
    """A single detection of sensitive content."""
    type: str
    severity: str
    position: Tuple[int, int]
    matched_text: str
    replacement: str
    rule_name: str
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FilterMetadata:
    """Metadata about the filtering operation."""
    timestamp: datetime
    processing_time_ms: float
    scanners_run: List[str]
    config_version: str
    original_length: int
    sanitized_length: int


@dataclass
class FilterResult:
    """Result of filtering an output."""
    original_output: str
    sanitized_output: str
    action: FilterAction
    detections: List[Detection]
    metadata: FilterMetadata

    @property
    def was_modified(self) -> bool:
        """Check if the output was modified."""
        return self.original_output != self.sanitized_output

    @property
    def has_critical(self) -> bool:
        """Check if any critical severity detections exist."""
        return any(d.severity == "critical" for d in self.detections)
