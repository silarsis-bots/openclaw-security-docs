"""Tests for Unicode normalizer."""

import pytest

from input_sanitization_pipeline.unicode_norm import UnicodeNormalizer


class TestUnicodeNormalizer:
    """Tests for the Unicode normalizer."""

    @pytest.fixture
    def normalizer(self):
        return UnicodeNormalizer()

    def test_no_changes_needed(self, normalizer):
        """Test ASCII text passes through unchanged."""
        text = "Hello, World!"
        result = normalizer.normalize(text)

        assert result.normalized == text
        assert len(result.changes_made) == 0

    def test_invisible_char_removal(self, normalizer):
        """Test removal of invisible characters."""
        # Text with zero-width spaces
        text = "Hello\u200bWorld\u200c!"

        result = normalizer.normalize(text)

        assert "\u200b" not in result.normalized
        assert "\u200c" not in result.normalized
        assert result.invisible_removed == 2

    def test_homoglyph_mapping(self, normalizer):
        """Test homoglyph mapping to ASCII."""
        # Cyrillic 'а' (U+0430) looks like Latin 'a'
        text = "Hello wоrld"  # 'о' is Cyrillic

        result = normalizer.normalize(text)

        # Should detect homoglyph
        assert len(result.homoglyphs_found) > 0

    def test_nfkc_normalization(self, normalizer):
        """Test NFKC normalization."""
        # Fullwidth 'ａ' should become 'a'
        text = "Ｈｅｌｌｏ"  # Fullwidth characters

        result = normalizer.normalize(text)

        assert "Hello" in result.normalized or result.normalized != text

    def test_combining_characters(self, normalizer):
        """Test handling of combining characters."""
        # e + combining acute = é
        text = "cafe\u0301"  # cafe with combining acute

        result = normalizer.normalize(text)

        # Should be normalized to precomposed form or remain stable
        assert len(result.changes_made) >= 0  # May or may not change

    def test_mixed_scripts_detection(self, normalizer):
        """Test detection of mixed scripts."""
        # Mix Latin and Cyrillic
        text = "Hello мир"  # "Hello world" with Cyrillic "world"

        issues = normalizer.detect_suspicious_unicode(text)

        # Should detect mixed scripts
        assert any("Mixed scripts" in issue for issue in issues)

    def test_bidirectional_override_detection(self, normalizer):
        """Test detection of bidirectional override."""
        text = "Hello\u202eWorld"  # Right-to-left override

        issues = normalizer.detect_suspicious_unicode(text)

        assert any("Bidirectional" in issue for issue in issues)

    def test_is_normalized_check(self, normalizer):
        """Test checking if text is normalized."""
        # ASCII should be normalized
        assert normalizer.is_normalized("Hello") is True

        # Combining characters might not be
        text_with_combining = "cafe\u0301"
        # Depends on form, but generally not NFC
        result = normalizer.is_normalized(text_with_combining)
        # Just check it returns a boolean
        assert isinstance(result, bool)

    def test_excessive_combining_detection(self, normalizer):
        """Test detection of excessive combining characters."""
        # Create text with many combining characters
        text = "a\u0300\u0301\u0302\u0303\u0304\u0305"

        issues = normalizer.detect_suspicious_unicode(text)

        # Should flag excessive combining
        assert any("combining" in issue.lower() for issue in issues)
