"""Tests for signature engine."""

import pytest
import tempfile
from pathlib import Path

from memory_integrity_system.signature_engine import SignatureEngine
from memory_integrity_system.models import VerificationStatus


class TestSignatureEngine:
    """Tests for the Ed25519 signature engine."""

    @pytest.fixture
    def temp_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            yield tmp

    @pytest.fixture
    def engine(self, temp_dir):
        return SignatureEngine(keys_dir=temp_dir)

    def test_key_generation(self, engine):
        """Test that keys are generated on init."""
        assert engine.private_key is not None
        assert engine.public_key is not None

    def test_key_persistence(self, temp_dir):
        """Test that keys are persisted and loaded."""
        # Create first engine (generates keys)
        engine1 = SignatureEngine(keys_dir=temp_dir)
        fingerprint1 = engine1.get_public_key_fingerprint()

        # Create second engine (should load same keys)
        engine2 = SignatureEngine(keys_dir=temp_dir)
        fingerprint2 = engine2.get_public_key_fingerprint()

        assert fingerprint1 == fingerprint2

    def test_sign_and_verify(self, engine):
        """Test signing and verifying content."""
        content = b"Test memory content"

        # Sign
        sign_result = engine.sign(content)
        assert sign_result.success
        assert sign_result.signature is not None

        # Verify
        verify_result = engine.verify(content, sign_result.signature)
        assert verify_result.status == VerificationStatus.VALID
        assert verify_result.valid is True

    def test_verify_tampered_content(self, engine):
        """Test that tampered content fails verification."""
        content = b"Original content"

        sign_result = engine.sign(content)
        assert sign_result.success

        # Verify with tampered content
        tampered = b"Tampered content"
        verify_result = engine.verify(tampered, sign_result.signature)
        assert verify_result.status == VerificationStatus.INVALID
        assert verify_result.valid is False

    def test_sign_and_verify_file(self, engine, temp_dir):
        """Test signing and verifying files."""
        # Create test file
        test_file = Path(temp_dir) / "test_memory.md"
        test_file.write_text("Memory content")

        # Sign file
        sign_result = engine.sign_file(str(test_file))
        assert sign_result.success

        # Check signature file created
        sig_file = Path(temp_dir) / "test_memory.md.sig"
        assert sig_file.exists()

        # Verify file
        verify_result = engine.verify_file(str(test_file))
        assert verify_result.status == VerificationStatus.VALID

    def test_verify_missing_signature(self, engine, temp_dir):
        """Test verification when signature is missing."""
        test_file = Path(temp_dir) / "unsigned.md"
        test_file.write_text("Content")

        verify_result = engine.verify_file(str(test_file))
        assert verify_result.status == VerificationStatus.MISSING

    def test_verify_nonexistent_file(self, engine):
        """Test verification of non-existent file."""
        verify_result = engine.verify_file("/nonexistent/file.md")
        assert verify_result.status == VerificationStatus.ERROR

    def test_signature_header(self, engine):
        """Test that signature includes header with metadata."""
        content = b"Test content"
        result = engine.sign(content)

        assert result.success
        # Signature format: header_b64.signature_b64
        sig_str = result.signature.decode()
        assert "." in sig_str

        parts = sig_str.split(".")
        assert len(parts) == 2

    def test_invalid_signature_format(self, engine):
        """Test verification with invalid signature format."""
        content = b"Test content"
        invalid_sig = b"invalid_signature_no_dot"

        result = engine.verify(content, invalid_sig)
        assert result.status == VerificationStatus.INVALID
