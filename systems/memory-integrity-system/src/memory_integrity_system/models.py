"""Data models for memory integrity system."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional, Dict, Any
from enum import Enum


class VerificationStatus(Enum):
    """Signature verification status."""
    VALID = "valid"
    INVALID = "invalid"
    MISSING = "missing"
    ERROR = "error"


class AnomalyType(Enum):
    """Types of anomalies detected."""
    HIGH_ENTROPY = "high_entropy"
    SUSPICIOUS_PATTERNS = "suspicious_patterns"
    SIZE_ANOMALY = "size_anomaly"
    TIMESTAMP_ANOMALY = "timestamp_anomaly"


@dataclass
class SignatureHeader:
    """Header for signature metadata."""
    version: int = 1
    algorithm: str = "Ed25519"
    timestamp: datetime = field(default_factory=datetime.now)
    public_key_fingerprint: str = ""


@dataclass
class SignatureResult:
    """Result of signature operation."""
    success: bool
    signature: Optional[bytes] = None
    error: Optional[str] = None


@dataclass
class VerificationResult:
    """Result of signature verification."""
    status: VerificationStatus
    valid: bool = False
    timestamp: Optional[datetime] = None
    error: Optional[str] = None


@dataclass
class Anomaly:
    """Detected anomaly in memory content."""
    type: AnomalyType
    description: str
    severity: str  # low, medium, high, critical
    position: Optional[int] = None


@dataclass
class SanitizationResult:
    """Result of memory sanitization."""
    content: str
    anomalies: List[Anomaly] = field(default_factory=list)
    safe: bool = True


@dataclass
class IntegrityReport:
    """Comprehensive integrity report."""
    timestamp: datetime = field(default_factory=datetime.now)
    files_checked: int = 0
    valid_signatures: int = 0
    invalid_signatures: int = 0
    missing_signatures: int = 0
    anomalies_found: int = 0
    details: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class MemoryFile:
    """Represents a memory file with metadata."""
    path: str
    content: str
    signature_path: Optional[str] = None
    last_modified: Optional[datetime] = None
