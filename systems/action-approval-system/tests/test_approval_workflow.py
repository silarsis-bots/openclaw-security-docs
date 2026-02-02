"""Tests for approval workflow."""

import pytest
import asyncio
from datetime import datetime

from action_approval_system.models import Action, RiskAssessment, RiskLevel, Decision
from action_approval_system.approval_workflow import ApprovalWorkflow


class TestApprovalWorkflow:
    """Tests for the approval workflow."""

    @pytest.fixture
    def workflow(self):
        return ApprovalWorkflow(
            discord_user_id="123456789",
            default_timeout=1  # Short timeout for tests
        )

    @pytest.fixture
    def sample_action(self):
        return Action(
            tool="exec",
            parameters={"command": "rm -rf /tmp/test"},
            action_id="test-123"
        )

    @pytest.fixture
    def sample_risk(self, sample_action):
        return RiskAssessment(
            action=sample_action,
            level=RiskLevel.HIGH,
            score=0.8,
            reasons=["Test reason"],
            requires_approval=True
        )

    def test_build_request_embed(self, workflow, sample_action, sample_risk):
        """Test Discord embed building."""
        from action_approval_system.models import ApprovalRequest

        request = ApprovalRequest(
            request_id="test-123",
            action=sample_action,
            risk_assessment=sample_risk,
            timeout_seconds=300
        )

        embed = workflow._build_request_embed(request)

        assert embed["title"] is not None
        assert "test-123" in embed["title"]
        assert embed["color"] is not None
        assert "exec" in embed["description"]
        assert "HIGH" in embed["description"]

    def test_pending_requests_tracking(self, workflow, sample_action, sample_risk):
        """Test that pending requests are tracked."""
        # Initially empty
        assert len(workflow.get_pending_requests()) == 0

    def test_approve_method(self, workflow):
        """Test approve method."""
        # Create a mock pending request
        action = Action(tool="test", parameters={})
        risk = RiskAssessment(
            action=action,
            level=RiskLevel.HIGH,
            score=0.8,
            reasons=[],
            requires_approval=True
        )

        # Add to pending manually
        from action_approval_system.models import ApprovalRequest
        request = ApprovalRequest(
            request_id="test-approve",
            action=action,
            risk_assessment=risk
        )
        workflow._pending_requests["test-approve"] = request

        # Create future
        future = asyncio.get_event_loop().create_future()
        workflow._request_callbacks["test-approve"] = future

        # Approve
        result = workflow.approve("test-approve")
        assert result is True

        # Check future result
        assert future.done()
        assert future.result() == Decision.APPROVED

    def test_deny_method(self, workflow):
        """Test deny method."""
        action = Action(tool="test", parameters={})
        risk = RiskAssessment(
            action=action,
            level=RiskLevel.HIGH,
            score=0.8,
            reasons=[],
            requires_approval=True
        )

        from action_approval_system.models import ApprovalRequest
        request = ApprovalRequest(
            request_id="test-deny",
            action=action,
            risk_assessment=risk
        )
        workflow._pending_requests["test-deny"] = request

        future = asyncio.get_event_loop().create_future()
        workflow._request_callbacks["test-deny"] = future

        result = workflow.deny("test-deny")
        assert result is True
        assert future.done()
        assert future.result() == Decision.DENIED

    def test_handle_response_unknown_request(self, workflow):
        """Test handling response for unknown request."""
        result = workflow.handle_response("unknown-id", Decision.APPROVED)
        assert result is False

    @pytest.mark.asyncio
    async def test_wait_for_response_timeout(self, workflow, sample_action, sample_risk):
        """Test that waiting times out correctly."""
        # Set very short timeout (must be int)
        workflow.default_timeout = 1

        result = await workflow.request_approval(sample_action, sample_risk, timeout_seconds=1)

        assert result.decision == Decision.TIMEOUT
        assert "timeout" in result.reason.lower()
