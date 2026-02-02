"""Tests for the approval coordinator."""

import pytest
import asyncio

from action_approval_system.models import Action, Decision, RiskLevel
from action_approval_system.coordinator import ApprovalCoordinator


class TestApprovalCoordinator:
    """Tests for the main coordinator."""

    @pytest.fixture
    def coordinator(self, tmp_path):
        # Create coordinator without Discord
        return ApprovalCoordinator(
            audit_log_dir=str(tmp_path / "logs")
        )

    @pytest.mark.asyncio
    async def test_preapproved_action(self, coordinator):
        """Test that pre-approved actions pass through."""
        result = await coordinator.check_action("read", path="/home/node/.openclaw/workspace/test.txt")

        assert result.decision == Decision.AUTO_APPROVED
        assert coordinator.is_allowed(result)

    @pytest.mark.asyncio
    async def test_blocked_action(self, coordinator):
        """Test that blocked actions are rejected."""
        result = await coordinator.check_action("exec", command="rm -rf /")

        assert result.decision == Decision.BLOCKED
        assert not coordinator.is_allowed(result)
        assert "deletion" in result.reason.lower()

    @pytest.mark.asyncio
    async def test_low_risk_auto_approved(self, coordinator):
        """Test low-risk actions are auto-approved."""
        result = await coordinator.check_action("web_search", query="python")

        assert result.decision == Decision.AUTO_APPROVED
        assert coordinator.is_allowed(result)

    @pytest.mark.asyncio
    async def test_high_risk_without_discord(self, coordinator):
        """Test high-risk actions denied when no approval workflow."""
        result = await coordinator.check_action("exec", command="sudo apt update")

        # Should be denied because no Discord configured
        assert result.decision == Decision.DENIED
        assert not coordinator.is_allowed(result)

    def test_is_allowed_approved(self, coordinator):
        """Test is_allowed with approved result."""
        from action_approval_system.models import ApprovalResult, Action

        action = Action(tool="test", parameters={})
        result = ApprovalResult(
            action=action,
            decision=Decision.APPROVED
        )
        assert coordinator.is_allowed(result)

    def test_is_allowed_auto_approved(self, coordinator):
        """Test is_allowed with auto-approved result."""
        from action_approval_system.models import ApprovalResult, Action

        action = Action(tool="test", parameters={})
        result = ApprovalResult(
            action=action,
            decision=Decision.AUTO_APPROVED
        )
        assert coordinator.is_allowed(result)

    def test_is_allowed_denied(self, coordinator):
        """Test is_allowed with denied result."""
        from action_approval_system.models import ApprovalResult, Action

        action = Action(tool="test", parameters={})
        result = ApprovalResult(
            action=action,
            decision=Decision.DENIED
        )
        assert not coordinator.is_allowed(result)

    def test_is_allowed_blocked(self, coordinator):
        """Test is_allowed with blocked result."""
        from action_approval_system.models import ApprovalResult, Action

        action = Action(tool="test", parameters={})
        result = ApprovalResult(
            action=action,
            decision=Decision.BLOCKED
        )
        assert not coordinator.is_allowed(result)

    def test_is_allowed_timeout(self, coordinator):
        """Test is_allowed with timeout result."""
        from action_approval_system.models import ApprovalResult, Action

        action = Action(tool="test", parameters={})
        result = ApprovalResult(
            action=action,
            decision=Decision.TIMEOUT
        )
        assert not coordinator.is_allowed(result)

    @pytest.mark.asyncio
    async def test_audit_log_written(self, coordinator, tmp_path):
        """Test that actions are logged."""
        result = await coordinator.check_action("read", path="/home/node/.openclaw/workspace/test.txt")

        # Check log file exists
        log_dir = tmp_path / "logs"
        log_files = list(log_dir.glob("*.jsonl"))
        assert len(log_files) == 1

        # Check log entry (decision is lowercase in JSON)
        with open(log_files[0]) as f:
            line = f.readline()
            assert "auto_approved" in line
