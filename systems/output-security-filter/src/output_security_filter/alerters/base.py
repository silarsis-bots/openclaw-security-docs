"""Base class for alerters."""

from abc import ABC, abstractmethod

from output_security_filter.models import FilterResult


class BaseAlerter(ABC):
    """Abstract base class for alert notifications."""

    def __init__(self, name: str, enabled: bool = True) -> None:
        self.name = name
        self.enabled = enabled

    @abstractmethod
    async def alert(self, result: FilterResult) -> None:
        """Send an alert for a filter result."""
        pass

    async def __call__(self, result: FilterResult) -> None:
        """Allow alerter to be called directly."""
        if not self.enabled:
            return
        await self.alert(result)
