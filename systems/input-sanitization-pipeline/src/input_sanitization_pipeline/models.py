"""Data models for input sanitization."""

from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from enum import Enum


class ThreatLevel(Enum):
    """Threat classification levels."""
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EncodingType(Enum):
    """Types of encoding detected."""
    BASE64 = "base64"
    HEX = "hex"
    URL = "url"
    HTML = "html"
    UNICODE_ESCAPE = "unicode_escape"
    UNKNOWN = "unknown"


@dataclass
class DecodingStep:
    """Single decoding step in the chain."""
    level: int
    encoding: EncodingType
    input_preview: str
    output_preview: str


@dataclass
class DecodingResult:
    """Result of recursive decoding."""
    original: str
    decoded: str
    steps: List[DecodingStep] = field(default_factory=list)
    depth: int = 0
    loop_detected: bool = False


@dataclass
class NormalizationResult:
    """Result of Unicode normalization."""
    original: str
    normalized: str
    changes_made: List[str] = field(default_factory=list)
    homoglyphs_found: List[tuple] = field(default_factory=list)
    invisible_removed: int = 0


@dataclass
class ThreatMatch:
    """Single threat detection match."""
    pattern: str
    position: int
    matched_text: str
    severity: ThreatLevel


@dataclass
class ThreatResult:
    """Result of threat detection."""
    threats_found: List[ThreatMatch] = field(default_factory=list)
    entropy_score: float = 0.0
    overall_level: ThreatLevel = ThreatLevel.NONE
    recommended_action: str = "allow"


@dataclass
class SanitizationResult:
    """Final sanitization result."""
    original_input: str
    sanitized_output: str
    decoding: DecodingResult
    normalization: NormalizationResult
    threat: ThreatResult
    processing_time_ms: float = 0.0
    blocked: bool = False
    block_reason: Optional[str] = None
