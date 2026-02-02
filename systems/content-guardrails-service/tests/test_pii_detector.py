"""Tests for PII detector."""

import pytest

from content_guardrails_service.pii_detector import PIIDetector
from content_guardrails_service.models import PIIType


class TestPIIDetector:
    """Tests for the PII detector."""

    @pytest.fixture
    def detector(self):
        return PIIDetector()

    def test_email_detection(self, detector):
        """Test email detection."""
        content = "Contact me at john.doe@example.com"
        matches = detector.detect(content)

        assert len(matches) >= 1
        assert any(m.type == PIIType.EMAIL for m in matches)

    def test_phone_detection(self, detector):
        """Test phone number detection."""
        content = "Call me at 555-123-4567"
        matches = detector.detect(content)

        assert any(m.type == PIIType.PHONE for m in matches)

    def test_credit_card_detection(self, detector):
        """Test credit card detection."""
        # Use a test credit card number (passes Luhn: 4532015112830366)
        content = "My card is 4532-0151-1283-0366"
        matches = detector.detect(content)

        assert any(m.type == PIIType.CREDIT_CARD for m in matches)

    def test_ssn_detection(self, detector):
        """Test SSN detection."""
        content = "My SSN is 123-45-6789"
        matches = detector.detect(content)

        assert any(m.type == PIIType.SSN for m in matches)

    def test_ip_address_detection(self, detector):
        """Test IP address detection."""
        content = "Server at 192.168.1.1"
        matches = detector.detect(content)

        assert any(m.type == PIIType.IP_ADDRESS for m in matches)

    def test_url_detection(self, detector):
        """Test URL detection."""
        content = "Visit https://example.com/page"
        matches = detector.detect(content)

        assert any(m.type == PIIType.URL for m in matches)

    def test_detect_by_type(self, detector):
        """Test detecting specific PII type."""
        content = "Email: test@example.com, Phone: 555-123-4567"

        emails = detector.detect_by_type(content, PIIType.EMAIL)
        assert len(emails) == 1

        phones = detector.detect_by_type(content, PIIType.PHONE)
        assert len(phones) == 1

    def test_has_pii(self, detector):
        """Test quick PII check."""
        assert detector.has_pii("Contact test@example.com") is True
        assert detector.has_pii("Hello world") is False

    def test_redact_pii(self, detector):
        """Test PII redaction."""
        content = "Email me at john@example.com please"
        redacted = detector.redact_pii(content)

        assert "john@example.com" not in redacted
        assert "[REDACTED]" in redacted

    def test_no_pii_in_clean_text(self, detector):
        """Test that clean text has no PII."""
        content = "The weather is nice today. I enjoy hiking."
        matches = detector.detect(content)

        assert len(matches) == 0

    def test_multiple_pii_types(self, detector):
        """Test detection of multiple PII types."""
        content = "Email: test@example.com, Phone: 555-123-4567, IP: 192.168.1.1"
        matches = detector.detect(content)

        types_found = {m.type for m in matches}
        assert PIIType.EMAIL in types_found
        assert PIIType.PHONE in types_found
        assert PIIType.IP_ADDRESS in types_found
