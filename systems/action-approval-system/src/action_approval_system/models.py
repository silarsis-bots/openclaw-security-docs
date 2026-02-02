"""Data models for action approval system."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    """Risk classification levels."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Decision(str, Enum):
    """Approval decision outcomes."""
    APPROVED = "approved"
    DENIED = "denied"
    TIMEOUT = "timeout"
    AUTO_APPROVED = "auto_approved"
    BLOCKED = "blocked"


class Action(BaseModel):
    """Represents a proposed action requiring approval."""
    tool: str = Field(..., description="Tool name (exec, message, write, etc.)")
    parameters: Dict[str, Any] = Field(default_factory=dict, description="Tool parameters")
    context: str = Field(default="", description="Execution context/session info")
    timestamp: datetime = Field(default_factory=datetime.now)
    action_id: str = Field(default_factory=lambda: datetime.now().isoformat())

    class Config:
        frozen = True


class RiskAssessment(BaseModel):
    """Risk assessment result for an action."""
    action: Action
    level: RiskLevel
    score: float = Field(..., ge=0.0, le=1.0, description="Risk score 0.0-1.0")
    reasons: List[str] = Field(default_factory=list, description="Why this risk level")
    requires_approval: bool = False
    requires_override_code: bool = False


class ApprovalRequest(BaseModel):
    """Approval request sent to user."""
    request_id: str
    action: Action
    risk_assessment: RiskAssessment
    sent_at: datetime = Field(default_factory=datetime.now)
    timeout_seconds: int = 300


class ApprovalResult(BaseModel):
    """Result of an approval request."""
    action: Action
    decision: Decision
    approved_by: Optional[str] = None
    override_code_used: bool = False
    decided_at: datetime = Field(default_factory=datetime.now)
    reason: Optional[str] = None


class AuditLogEntry(BaseModel):
    """Audit log entry for compliance."""
    timestamp: datetime = Field(default_factory=datetime.now)
    action: Action
    risk_assessment: RiskAssessment
    decision: Decision
    approved_by: Optional[str] = None
    context: Dict[str, Any] = Field(default_factory=dict)
