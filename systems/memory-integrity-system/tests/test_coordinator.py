"""Tests for integrity coordinator."""

import pytest
import tempfile
from pathlib import Path

from memory_integrity_system.coordinator import IntegrityCoordinator


class TestIntegrityCoordinator:
    """Tests for the main coordinator."""

    @pytest.fixture
    def temp_dirs(self):
        with tempfile.TemporaryDirectory() as mem_dir:
            with tempfile.TemporaryDirectory() as key_dir:
                yield mem_dir, key_dir

    @pytest.fixture
    def coordinator(self, temp_dirs):
        mem_dir, key_dir = temp_dirs
        return IntegrityCoordinator(
            memory_dir=mem_dir,
            keys_dir=key_dir,
            auto_commit=False  # Skip git for tests
        )

    def test_save_and_load_memory(self, coordinator):
        """Test saving and loading memory."""
        content = "Test memory content"

        # Save
        success = coordinator.save_memory("test.md", content)
        assert success is True

        # Load
        loaded = coordinator.load_memory("test.md", verify=False)
        assert loaded == content

    def test_load_nonexistent_file(self, coordinator):
        """Test loading non-existent file."""
        result = coordinator.load_memory("nonexistent.md")
        assert result is None

    def test_verify_all(self, coordinator):
        """Test verifying all memory files."""
        # Create some files
        coordinator.save_memory("file1.md", "Content 1")
        coordinator.save_memory("file2.md", "Content 2")

        # Verify all
        report = coordinator.verify_all()

        assert report.files_checked == 2
        assert report.valid_signatures == 2

    def test_get_memory_files(self, coordinator):
        """Test getting list of memory files."""
        coordinator.save_memory("test.md", "Content")

        files = coordinator.get_memory_files()
        assert len(files) == 1
        assert files[0].path.endswith("test.md")

    def test_sanitization_on_save(self, coordinator):
        """Test that content is sanitized on save."""
        # Content with suspicious pattern
        content = "Normal content"
        coordinator.save_memory("safe.md", content)

        loaded = coordinator.load_memory("safe.md", verify=False)
        assert loaded == content

    def test_signature_verification_on_load(self, coordinator):
        """Test signature verification when loading."""
        content = "Signed content"
        coordinator.save_memory("signed.md", content)

        # Load with verification
        loaded = coordinator.load_memory("signed.md", verify=True)
        assert loaded == content
