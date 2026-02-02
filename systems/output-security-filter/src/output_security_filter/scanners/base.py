"""Base class for all scanners."""

from abc import ABC, abstractmethod
from typing import List

from output_security_filter.models import Detection


class BaseScanner(ABC):
    """Abstract base class for content scanners."""

    def __init__(self, name: str, enabled: bool = True) -> None:
        self.name = name
        self.enabled = enabled

    @abstractmethod
    def scan(self, text: str) -> List[Detection]:
        """Scan text and return list of detections."""
        pass

    def __call__(self, text: str) -> List[Detection]:
        """Allow scanner to be called directly."""
        if not self.enabled:
            return []
        return self.scan(text)
