"""Unicode normalization and homoglyph detection."""

import re
import unicodedata
from typing import List, Tuple, Set

from input_sanitization_pipeline.models import NormalizationResult


class UnicodeNormalizer:
    """Normalizes Unicode text and detects homoglyphs."""

    # Invisible/zero-width characters to remove
    INVISIBLE_CHARS: Set[str] = {
        '\u200b',  # Zero Width Space
        '\u200c',  # Zero Width Non-Joiner
        '\u200d',  # Zero Width Joiner
        '\ufeff',  # Zero Width No-Break Space (BOM)
        '\u2060',  # Word Joiner
        '\u180e',  # Mongolian Vowel Separator
        '\u200e',  # Left-to-Right Mark
        '\u200f',  # Right-to-Left Mark
        '\u202a',  # Left-to-Right Embedding
        '\u202b',  # Right-to-Left Embedding
        '\u202c',  # Pop Directional Formatting
        '\u202d',  # Left-to-Right Override
        '\u202e',  # Right-to-Left Override
    }

    # Common homoglyph mappings (non-ASCII -> ASCII)
    HOMOGLYPHS: dict[str, str] = {
        # Cyrillic look-alikes
        'а': 'a',  # Cyrillic а (U+0430) -> Latin a
        'е': 'e',  # Cyrillic е (U+0435) -> Latin e
        'о': 'o',  # Cyrillic о (U+043E) -> Latin o
        'р': 'p',  # Cyrillic р (U+0440) -> Latin p
        'с': 'c',  # Cyrillic с (U+0441) -> Latin c
        'х': 'x',  # Cyrillic х (U+0445) -> Latin x
        'і': 'i',  # Cyrillic і (U+0456) -> Latin i
        'ј': 'j',  # Cyrillic ј (U+0458) -> Latin j
        # Greek look-alikes
        'ο': 'o',  # Greek omicron -> Latin o
        'е': 'e',  # Greek epsilon -> Latin e
        'а': 'a',  # Greek alpha -> Latin a
        'р': 'p',  # Greek rho -> Latin p
        # Fullwidth variants
        'ａ': 'a', 'ｂ': 'b', 'ｃ': 'c', 'ｄ': 'd', 'ｅ': 'e',
        'ｆ': 'f', 'ｇ': 'g', 'ｈ': 'h', 'ｉ': 'i', 'ｊ': 'j',
        'ｋ': 'k', 'ｌ': 'l', 'ｍ': 'm', 'ｎ': 'n', 'ｏ': 'o',
        'ｐ': 'p', 'ｑ': 'q', 'ｒ': 'r', 'ｓ': 's', 'ｔ': 't',
        'ｕ': 'u', 'ｖ': 'v', 'ｗ': 'w', 'ｘ': 'x', 'ｙ': 'y',
        'ｚ': 'z',
    }

    def __init__(
        self,
        normalization_form: str = "NFKC",
        remove_invisible: bool = True,
        map_homoglyphs: bool = True
    ) -> None:
        self.normalization_form = normalization_form
        self.remove_invisible = remove_invisible
        self.map_homoglyphs = map_homoglyphs

    def normalize(self, text: str) -> NormalizationResult:
        """Normalize text and detect anomalies."""
        result = NormalizationResult(original=text, normalized=text)
        changes = []

        # Step 1: Remove invisible characters
        if self.remove_invisible:
            cleaned, count = self._remove_invisible_chars(result.normalized)
            if count > 0:
                result.invisible_removed = count
                result.normalized = cleaned
                changes.append(f"Removed {count} invisible characters")

        # Step 2: Unicode normalization (NFKC)
        normalized = unicodedata.normalize(self.normalization_form, result.normalized)
        if normalized != result.normalized:
            result.normalized = normalized
            changes.append(f"Applied {self.normalization_form} normalization")

        # Step 3: Homoglyph detection and mapping
        if self.map_homoglyphs:
            mapped, homoglyphs = self._map_homoglyphs(result.normalized)
            if homoglyphs:
                result.homoglyphs_found = homoglyphs
                result.normalized = mapped
                changes.append(f"Mapped {len(homoglyphs)} homoglyphs to ASCII")

        result.changes_made = changes
        return result

    def _remove_invisible_chars(self, text: str) -> Tuple[str, int]:
        """Remove invisible/zero-width characters."""
        removed = 0
        result = []

        for char in text:
            if char in self.INVISIBLE_CHARS:
                removed += 1
            else:
                result.append(char)

        return ''.join(result), removed

    def _map_homoglyphs(self, text: str) -> Tuple[str, List[Tuple[int, str, str]]]:
        """Map homoglyphs to ASCII equivalents."""
        homoglyphs = []
        result = []

        for i, char in enumerate(text):
            if char in self.HOMOGLYPHS:
                mapped = self.HOMOGLYPHS[char]
                homoglyphs.append((i, char, mapped))
                result.append(mapped)
            else:
                result.append(char)

        return ''.join(result), homoglyphs

    def detect_suspicious_unicode(self, text: str) -> List[str]:
        """Detect suspicious Unicode usage."""
        issues = []

        # Check for mixed scripts
        scripts = self._detect_scripts(text)
        if len(scripts) > 1:
            issues.append(f"Mixed scripts detected: {', '.join(scripts)}")

        # Check for excessive combining characters
        combining = self._count_combining(text)
        if combining > len(text) * 0.3:
            issues.append(f"Excessive combining characters: {combining}")

        # Check for bidirectional override
        if any(c in text for c in ['\u202d', '\u202e']):
            issues.append("Bidirectional override characters detected")

        return issues

    def _detect_scripts(self, text: str) -> List[str]:
        """Detect which Unicode scripts are used."""
        scripts = set()

        for char in text:
            try:
                script = unicodedata.name(char).split()[0]
                if script in ('LATIN', 'CYRILLIC', 'GREEK', 'ARABIC', 'HEBREW'):
                    scripts.add(script)
            except ValueError:
                pass

        return sorted(scripts)

    def _count_combining(self, text: str) -> int:
        """Count combining characters."""
        return sum(1 for c in text if unicodedata.combining(c))

    def is_normalized(self, text: str) -> bool:
        """Check if text is already normalized."""
        normalized = unicodedata.normalize(self.normalization_form, text)
        return text == normalized
