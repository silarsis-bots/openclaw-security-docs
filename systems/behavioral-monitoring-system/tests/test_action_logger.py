"""Tests for action logger."""

import pytest
import tempfile
from datetime import datetime, timedelta

from behavioral_monitoring_system.action_logger import ActionLogger
from behavioral_monitoring_system.models import Action


class TestActionLogger:
    """Tests for the action logger."""

    @pytest.fixture
    def logger(self):
        with tempfile.TemporaryDirectory() as tmp:
            return ActionLogger(log_dir=tmp, memory_window=100)

    def test_log_action(self, logger):
        """Test logging an action."""
        action = Action(tool="read", parameters={"path": "/tmp/test"})
        logger.log(action)

        assert len(logger.recent_actions) == 1

    def test_get_recent_actions(self, logger):
        """Test retrieving recent actions."""
        action1 = Action(tool="read")
        action2 = Action(tool="write")

        logger.log(action1)
        logger.log(action2)

        recent = logger.get_recent_actions(seconds=60)
        assert len(recent) == 2

    def test_get_recent_actions_filtered_by_tool(self, logger):
        """Test filtering recent actions by tool."""
        logger.log(Action(tool="read"))
        logger.log(Action(tool="write"))
        logger.log(Action(tool="read"))

        recent = logger.get_recent_actions(tool="read", seconds=60)
        assert len(recent) == 2

    def test_get_action_count(self, logger):
        """Test counting actions."""
        for _ in range(5):
            logger.log(Action(tool="exec"))

        count = logger.get_action_count(tool="exec", seconds=60)
        assert count == 5

    def test_get_tool_sequence(self, logger):
        """Test getting tool sequence."""
        logger.log(Action(tool="read"))
        logger.log(Action(tool="write"))
        logger.log(Action(tool="exec"))

        sequence = logger.get_tool_sequence(n=3)
        assert sequence == ["read", "write", "exec"]

    def test_clear_memory(self, logger):
        """Test clearing in-memory actions."""
        logger.log(Action(tool="read"))
        assert len(logger.recent_actions) == 1

        logger.clear_memory()
        assert len(logger.recent_actions) == 0

    def test_time_window_filtering(self, logger):
        """Test that old actions are filtered out."""
        from behavioral_monitoring_system.models import ActionRecord
        from datetime import datetime, timedelta

        # Create old action record
        old_action = Action(tool="read")
        old_record = ActionRecord(
            action=old_action,
            recorded_at=datetime.now() - timedelta(seconds=120)
        )

        logger.recent_actions.append(old_record)
        logger.log(Action(tool="write"))

        recent = logger.get_recent_actions(seconds=60)
        assert len(recent) == 1  # Only the new one
