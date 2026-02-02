"""Recursive decoding for multiple encoding schemes."""

import re
import base64
import binascii
from html import unescape
from typing import Optional, Tuple
from urllib.parse import unquote

from input_sanitization_pipeline.models import (
    DecodingResult, DecodingStep, EncodingType
)


class RecursiveDecoder:
    """Detects and recursively decodes encoded content."""

    # Encoding detection patterns
    PATTERNS = {
        EncodingType.BASE64: re.compile(
            r'^[A-Za-z0-9+/]{10,}={0,2}$'
        ),
        EncodingType.HEX: re.compile(
            r'^[0-9a-fA-F]{16,}$'
        ),
        EncodingType.URL: re.compile(
            r'%[0-9a-fA-F]{2}'
        ),
        EncodingType.HTML: re.compile(
            r'&(?:#[0-9]+|#x[0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]*);'
        ),
        EncodingType.UNICODE_ESCAPE: re.compile(
            r'(?:\\u[0-9a-fA-F]{4})+'
        ),
    }

    def __init__(self, max_depth: int = 5, detect_loops: bool = True) -> None:
        self.max_depth = max_depth
        self.detect_loops = detect_loops

    def decode(self, text: str) -> DecodingResult:
        """Recursively decode text through multiple encoding layers."""
        result = DecodingResult(original=text, decoded=text)
        seen = {text} if self.detect_loops else set()

        for level in range(self.max_depth):
            encoding = self._detect_encoding(result.decoded)

            if encoding is None:
                break

            decoded = self._decode_once(result.decoded, encoding)

            if decoded == result.decoded:
                break

            # Check for loops
            if self.detect_loops and decoded in seen:
                result.loop_detected = True
                break

            seen.add(decoded)

            # Record step
            step = DecodingStep(
                level=level + 1,
                encoding=encoding,
                input_preview=result.decoded[:50],
                output_preview=decoded[:50]
            )
            result.steps.append(step)

            result.decoded = decoded
            result.depth = level + 1

        return result

    def _detect_encoding(self, text: str) -> Optional[EncodingType]:
        """Detect the encoding type of text."""
        # Remove whitespace for detection
        clean = ''.join(text.split())

        if len(clean) < 10:
            return None

        # Check Base64 first (more specific than hex)
        if self.PATTERNS[EncodingType.BASE64].search(clean):
            if self._is_valid_base64(clean):
                return EncodingType.BASE64

        # Check hex (must be even length and only hex chars)
        if self.PATTERNS[EncodingType.HEX].search(clean):
            if len(clean) >= 16 and len(clean) % 2 == 0:
                # Verify it's actually all hex chars
                if all(c in '0123456789abcdefABCDEF' for c in clean):
                    return EncodingType.HEX

        # Check other encodings
        for encoding, pattern in self.PATTERNS.items():
            if encoding in (EncodingType.BASE64, EncodingType.HEX):
                continue  # Already checked above
            if pattern.search(clean):
                return encoding

        return None

    def _is_valid_base64(self, text: str) -> bool:
        """Validate if text is actually Base64 decodable."""
        try:
            # Check length is multiple of 4 (with padding)
            clean = text.rstrip('=')
            if len(clean) % 4 == 1:
                return False
            # Try decode
            base64.b64decode(text, validate=True)
            return True
        except Exception:
            return False

    def _decode_once(self, text: str, encoding: EncodingType) -> str:
        """Decode text once with the specified encoding."""
        try:
            if encoding == EncodingType.BASE64:
                return self._decode_base64(text)
            elif encoding == EncodingType.HEX:
                return self._decode_hex(text)
            elif encoding == EncodingType.URL:
                return unquote(text)
            elif encoding == EncodingType.HTML:
                return unescape(text)
            elif encoding == EncodingType.UNICODE_ESCAPE:
                return self._decode_unicode_escape(text)
        except Exception:
            pass

        return text

    def _decode_base64(self, text: str) -> str:
        """Decode Base64, trying both standard and URL-safe."""
        clean = ''.join(text.split())

        # Add padding if needed
        padding_needed = 4 - (len(clean) % 4)
        if padding_needed != 4:
            clean += '=' * padding_needed

        try:
            decoded = base64.b64decode(clean, validate=True)
            # Try UTF-8 first
            return decoded.decode('utf-8')
        except Exception:
            try:
                # Try URL-safe variant
                decoded = base64.urlsafe_b64decode(clean)
                return decoded.decode('utf-8')
            except Exception:
                return text

    def _decode_hex(self, text: str) -> str:
        """Decode hex string."""
        clean = ''.join(text.split())

        # Ensure even length
        if len(clean) % 2 != 0:
            clean = clean[:-1]

        try:
            decoded = binascii.unhexlify(clean)
            return decoded.decode('utf-8', errors='replace')
        except Exception:
            return text

    def _decode_unicode_escape(self, text: str) -> str:
        """Decode Unicode escape sequences."""
        try:
            return text.encode('utf-8').decode('unicode_escape')
        except Exception:
            return text

    def quick_check(self, text: str) -> bool:
        """Quick check if text might be encoded."""
        clean = ''.join(text.split())
        if len(clean) < 10:
            return False

        # Check if it looks like encoded content (not just plain text)
        # Must match pattern AND not be plain English words
        for encoding, pattern in self.PATTERNS.items():
            if pattern.search(clean):
                # Additional check: if it's mostly letters but has no vowels, might be encoded
                letters = [c for c in clean if c.isalpha()]
                if letters:
                    vowels = sum(1 for c in letters if c.lower() in 'aeiou')
                    if vowels == 0 or vowels / len(letters) < 0.1:
                        return True
                    # Has vowels but still matches encoding pattern
                    if encoding == EncodingType.BASE64 and '=' in clean:
                        return True
                    if encoding == EncodingType.HEX and len(clean) >= 20:
                        return True
                else:
                    return True

        return False
