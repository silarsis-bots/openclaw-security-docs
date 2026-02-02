"""Main coordinator that orchestrates the approval system."""

from typing import Optional, Any

from action_approval_system.models import Action, ApprovalResult, Decision, RiskLevel
from action_approval_system.risk_classifier import RiskClassifier
from action_approval_system.policy_engine import PolicyEngine
from action_approval_system.approval_workflow import ApprovalWorkflow
from action_approval_system.audit_logger import AuditLogger


class ApprovalCoordinator:
    """Main entry point for the action approval system."""

    def __init__(
        self,
        discord_user_id: Optional[str] = None,
        discord_bot_token: Optional[str] = None,
        discord_webhook: Optional[str] = None,
        policy_config_path: Optional[str] = None,
        audit_log_dir: str = "~/.openclaw/logs/approvals"
    ) -> None:
        self.risk_classifier = RiskClassifier()
        self.policy_engine = PolicyEngine(policy_config_path)
        self.audit_logger = AuditLogger(audit_log_dir)

        # Only create workflow if Discord is configured
        self.approval_workflow: Optional[ApprovalWorkflow] = None
        if discord_user_id:
            self.approval_workflow = ApprovalWorkflow(
                discord_user_id=discord_user_id,
                bot_token=discord_bot_token,
                webhook_url=discord_webhook
            )

    async def check_action(self, tool: str, **parameters: Any) -> ApprovalResult:
        """Check if an action should be allowed.

        This is the main entry point - call this before executing any tool.
        """
        action = Action(tool=tool, parameters=parameters)

        # Check blocked patterns first
        is_blocked, block_reason = self.policy_engine.is_blocked(action)
        if is_blocked:
            risk = self.risk_classifier.classify(action)
            result = ApprovalResult(
                action=action,
                decision=Decision.BLOCKED,
                reason=f"Blocked by policy: {block_reason}"
            )
            self.audit_logger.log_request(
                action=action,
                risk_assessment=risk,
                decision=Decision.BLOCKED
            )
            return result

        # Check pre-approved patterns
        if self.policy_engine.is_preapproved(action):
            risk = self.risk_classifier.classify(action)
            result = ApprovalResult(
                action=action,
                decision=Decision.AUTO_APPROVED,
                reason="Pre-approved pattern"
            )
            self.audit_logger.log_request(
                action=action,
                risk_assessment=risk,
                decision=Decision.AUTO_APPROVED
            )
            return result

        # Classify risk
        risk_assessment = self.risk_classifier.classify(action)

        # Low/Medium risk - auto-approve with logging
        if risk_assessment.level in (RiskLevel.LOW, RiskLevel.MEDIUM):
            result = ApprovalResult(
                action=action,
                decision=Decision.AUTO_APPROVED,
                reason=f"Risk level: {risk_assessment.level.value}"
            )
            self.audit_logger.log_request(
                action=action,
                risk_assessment=risk_assessment,
                decision=Decision.AUTO_APPROVED
            )
            return result

        # High/Critical risk - require approval
        if not self.approval_workflow:
            # No approval workflow configured - deny high-risk actions
            result = ApprovalResult(
                action=action,
                decision=Decision.DENIED,
                reason="High-risk action but no approval workflow configured"
            )
            self.audit_logger.log_request(
                action=action,
                risk_assessment=risk_assessment,
                decision=Decision.DENIED
            )
            return result

        # Request approval via Discord
        result = await self.approval_workflow.request_approval(action, risk_assessment)

        # Log the result
        self.audit_logger.log_request(
            action=action,
            risk_assessment=risk_assessment,
            decision=result.decision,
            approved_by=result.approved_by
        )

        return result

    def is_allowed(self, result: ApprovalResult) -> bool:
        """Check if an approval result allows execution."""
        return result.decision in (Decision.APPROVED, Decision.AUTO_APPROVED)
