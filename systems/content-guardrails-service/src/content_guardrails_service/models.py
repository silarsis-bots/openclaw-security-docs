"""Data models for content guardrails."""

from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from enum import Enum


class Action(Enum):
    """Actions that can be taken on matched content."""
    ALLOW = "allow"
    WARN = "warn"
    REDACT = "redact"
    BLOCK = "block"


class Severity(Enum):
    """Severity levels for rule matches."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class PIIType(Enum):
    """Types of PII that can be detected."""
    EMAIL = "email"
    PHONE = "phone"
    CREDIT_CARD = "credit_card"
    SSN = "ssn"
    IP_ADDRESS = "ip_address"
    URL = "url"


@dataclass
class Rule:
    """A single guardrail rule."""
    name: str
    pattern: str  # regex pattern
    action: Action
    severity: Severity
    description: str = ""
    enabled: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RuleMatch:
    """A match of a rule against content."""
    rule: Rule
    position: int
    matched_text: str
    context: str = ""  # surrounding context


@dataclass
class PIIMatch:
    """A detected PII instance."""
    type: PIIType
    position: int
    matched_text: str
    confidence: float = 1.0


@dataclass
class GuardrailResult:
    """Result of guardrails check."""
    allowed: bool
    action: Action
    rule_matches: List[RuleMatch] = field(default_factory=list)
    pii_matches: List[PIIMatch] = field(default_factory=list)
    sanitized_content: Optional[str] = None
    reason: str = ""
