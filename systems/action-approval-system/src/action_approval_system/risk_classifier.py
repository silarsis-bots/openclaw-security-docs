"""Risk classification engine for agent actions."""

import re
from typing import List, Dict, Any, Optional
from action_approval_system.models import Action, RiskLevel, RiskAssessment


class RiskClassifier:
    """Classifies actions by risk level based on tool and parameters."""

    # Tool risk mapping
    TOOL_RISKS: Dict[str, RiskLevel] = {
        "read": RiskLevel.LOW,
        "web_search": RiskLevel.LOW,
        "web_fetch": RiskLevel.LOW,
        "image": RiskLevel.LOW,
        "memory_search": RiskLevel.LOW,
        "message": RiskLevel.MEDIUM,  # Context-dependent
        "write": RiskLevel.MEDIUM,
        "edit": RiskLevel.MEDIUM,
        "exec": RiskLevel.CRITICAL,
        "browser": RiskLevel.MEDIUM,
        "cron": RiskLevel.HIGH,
        "gateway": RiskLevel.HIGH,
        "sessions_spawn": RiskLevel.MEDIUM,
    }

    # High-risk patterns in parameters
    HIGH_RISK_PATTERNS: List[tuple] = [
        (r"rm\s+-rf", "Destructive deletion pattern"),
        (r"dd\s+if=.*of=/dev", "Direct device write"),
        (r"mkfs\.|format", "Filesystem formatting"),
        (r"curl.*\|.*sh", "Pipe from curl to shell"),
        (r"wget.*\|.*sh", "Pipe from wget to shell"),
        (r"eval\s*\(", "Eval usage"),
        (r"exec\s*\(", "Exec usage"),
        (r"password|passwd|pwd", "Password-related"),
        (r"token|api_key|secret", "Credential-related"),
        (r"github.*push.*--force", "Force push"),
        (r"git.*reset.*--hard", "Hard reset"),
    ]

    # Critical patterns (always require override)
    CRITICAL_PATTERNS: List[tuple] = [
        (r"rm\s+-rf\s+/(?!home|tmp)", "System-wide deletion"),
        (r"rm\s+-rf\s+/\s*", "Root deletion"),
        (r">\s*/etc/passwd", "Password file modification"),
        (r"shutdown|reboot|halt", "System shutdown"),
        (r"iptables.*-F", "Firewall flush"),
    ]

    def __init__(self, custom_rules: Optional[List[Dict]] = None) -> None:
        self.custom_rules = custom_rules or []

    def classify(self, action: Action) -> RiskAssessment:
        """Classify an action by risk level."""
        tool = action.tool
        params = action.parameters

        # Get base risk from tool
        base_risk = self.TOOL_RISKS.get(tool, RiskLevel.MEDIUM)
        score = self._risk_to_score(base_risk)
        reasons = [f"Tool '{tool}' has base risk: {base_risk.value}"]

        # Check for critical patterns first
        critical_matches = self._check_patterns(params, self.CRITICAL_PATTERNS)
        if critical_matches:
            return RiskAssessment(
                action=action,
                level=RiskLevel.CRITICAL,
                score=1.0,
                reasons=reasons + [f"CRITICAL: {r}" for r in critical_matches],
                requires_approval=True,
                requires_override_code=True
            )

        # Check for high-risk patterns
        high_matches = self._check_patterns(params, self.HIGH_RISK_PATTERNS)
        if high_matches:
            score = max(score, 0.8)
            reasons.extend([f"High risk: {r}" for r in high_matches])
            base_risk = RiskLevel.HIGH

        # Tool-specific analysis
        tool_analysis = self._analyze_tool_specific(tool, params)
        if tool_analysis:
            score = max(score, tool_analysis["score"])
            reasons.extend(tool_analysis["reasons"])
            if tool_analysis["score"] >= 0.8:
                base_risk = RiskLevel.HIGH
            elif tool_analysis["score"] >= 0.9:
                base_risk = RiskLevel.CRITICAL

        # Determine final risk level
        final_risk = self._score_to_risk(score)

        return RiskAssessment(
            action=action,
            level=final_risk,
            score=round(score, 2),
            reasons=reasons,
            requires_approval=final_risk in (RiskLevel.HIGH, RiskLevel.CRITICAL),
            requires_override_code=final_risk == RiskLevel.CRITICAL
        )

    def _check_patterns(self, params: Dict[str, Any], patterns: List[tuple]) -> List[str]:
        """Check parameter values against risk patterns."""
        matches = []
        param_text = " ".join(str(v) for v in params.values())

        for pattern, description in patterns:
            if re.search(pattern, param_text, re.IGNORECASE):
                matches.append(description)

        return matches

    def _analyze_tool_specific(self, tool: str, params: Dict[str, Any]) -> Optional[Dict]:
        """Tool-specific risk analysis."""
        score = 0.0
        reasons = []

        if tool == "message":
            # Check message content and target
            target = params.get("target", "")
            message = params.get("message", "")

            if "email" in target.lower():
                score = max(score, 0.7)
                reasons.append("Email sending detected")
            if "twitter" in target.lower() or "x.com" in target.lower():
                score = max(score, 0.8)
                reasons.append("Social media posting detected")
            if "slack" in target.lower() and "#general" in target.lower():
                score = max(score, 0.6)
                reasons.append("Public channel message")

        elif tool == "exec":
            command = params.get("command", "")
            # Any exec is risky, but some more than others
            if "sudo" in command or "su -" in command:
                score = max(score, 0.9)
                reasons.append("Privilege escalation command")
            if "docker" in command and "rm" in command:
                score = max(score, 0.7)
                reasons.append("Docker container deletion")

        elif tool == "write" or tool == "edit":
            path = params.get("path", "")
            if "/etc/" in path or "/usr/" in path:
                score = max(score, 0.8)
                reasons.append("System file modification")
            if ".env" in path or "config" in path:
                score = max(score, 0.6)
                reasons.append("Configuration file modification")

        elif tool == "cron":
            score = max(score, 0.7)
            reasons.append("Scheduled task modification")

        if score > 0:
            return {"score": score, "reasons": reasons}
        return None

    def _risk_to_score(self, risk: RiskLevel) -> float:
        """Convert risk level to numeric score."""
        scores = {
            RiskLevel.LOW: 0.1,
            RiskLevel.MEDIUM: 0.4,
            RiskLevel.HIGH: 0.8,
            RiskLevel.CRITICAL: 1.0
        }
        return scores.get(risk, 0.5)

    def _score_to_risk(self, score: float) -> RiskLevel:
        """Convert numeric score to risk level."""
        if score >= 0.9:
            return RiskLevel.CRITICAL
        elif score >= 0.7:
            return RiskLevel.HIGH
        elif score >= 0.3:
            return RiskLevel.MEDIUM
        else:
            return RiskLevel.LOW
