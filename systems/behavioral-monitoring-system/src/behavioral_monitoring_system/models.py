"""Data models for behavioral monitoring."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Any, Optional
from enum import Enum


class AnomalyType(Enum):
    """Types of behavioral anomalies."""
    RATE_ANOMALY = "rate_anomaly"
    SEQUENCE_ANOMALY = "sequence_anomaly"
    TIME_ANOMALY = "time_anomaly"
    DATA_VOLUME = "data_volume"
    TOOL_COMBINATION = "tool_combination"
    BASELINE_DEVIATION = "baseline_deviation"


class Severity(Enum):
    """Severity levels for anomalies."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Action:
    """Represents an agent action."""
    tool: str
    parameters: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.now)
    session_id: str = ""
    action_id: str = ""


@dataclass
class ActionRecord:
    """Recorded action with metadata."""
    action: Action
    context: Dict[str, Any] = field(default_factory=dict)
    recorded_at: datetime = field(default_factory=datetime.now)


@dataclass
class Anomaly:
    """Detected behavioral anomaly."""
    type: AnomalyType
    severity: Severity
    description: str
    action: Optional[Action] = None
    confidence: float = 0.0
    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class Baseline:
    """Baseline behavior profile."""
    tool_usage: Dict[str, int] = field(default_factory=dict)
    hourly_distribution: List[int] = field(default_factory=lambda: [0] * 24)
    sequence_patterns: Dict[str, int] = field(default_factory=dict)
    avg_data_size: float = 0.0
    sample_count: int = 0


@dataclass
class MonitoringResult:
    """Result of behavioral monitoring check."""
    action: Action
    anomalies: List[Anomaly] = field(default_factory=list)
    baseline_score: float = 0.0
    alert_triggered: bool = False
    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class RateLimit:
    """Rate limit configuration."""
    tool: str
    max_calls: int
    window_seconds: int
