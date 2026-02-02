"""Main sanitization pipeline that orchestrates all stages."""

import time
from typing import Optional

from input_sanitization_pipeline.models import (
    SanitizationResult, ThreatLevel
)
from input_sanitization_pipeline.decoders import RecursiveDecoder
from input_sanitization_pipeline.unicode_norm import UnicodeNormalizer
from input_sanitization_pipeline.threat_detector import ThreatDetector


class SanitizationPipeline:
    """Main pipeline for sanitizing input."""

    def __init__(
        self,
        max_decode_depth: int = 5,
        entropy_threshold: float = 4.5,
        block_on_critical: bool = True
    ) -> None:
        self.decoder = RecursiveDecoder(max_depth=max_decode_depth)
        self.normalizer = UnicodeNormalizer()
        self.threat_detector = ThreatDetector(
            entropy_threshold=entropy_threshold,
            block_on_critical=block_on_critical
        )

    def sanitize(self, text: str) -> SanitizationResult:
        """Run full sanitization pipeline on input."""
        start_time = time.time()

        # Stage 1: Recursive decoding
        decoding_result = self.decoder.decode(text)

        # Use decoded text for further processing if decoding occurred
        working_text = decoding_result.decoded if decoding_result.depth > 0 else text

        # Stage 2: Unicode normalization
        normalization_result = self.normalizer.normalize(working_text)
        working_text = normalization_result.normalized

        # Stage 3: Threat detection
        # Check both original and decoded versions
        decoded_chain = [decoding_result.decoded] if decoding_result.depth > 0 else None
        threat_result = self.threat_detector.detect(working_text, decoded_chain)

        # Calculate processing time
        processing_time = (time.time() - start_time) * 1000

        # Determine if blocked
        blocked = threat_result.recommended_action == "block"
        block_reason = None
        if blocked:
            block_reason = f"Critical threat detected: {threat_result.threats_found[0].pattern if threat_result.threats_found else 'unknown'}"

        return SanitizationResult(
            original_input=text,
            sanitized_output=working_text,
            decoding=decoding_result,
            normalization=normalization_result,
            threat=threat_result,
            processing_time_ms=round(processing_time, 2),
            blocked=blocked,
            block_reason=block_reason
        )

    def quick_check(self, text: str) -> bool:
        """Quick check - returns True if input is safe."""
        result = self.sanitize(text)
        return not result.blocked

    def is_safe(self, text: str) -> tuple[bool, Optional[str]]:
        """Check if text is safe, with reason if not."""
        result = self.sanitize(text)
        if result.blocked:
            return False, result.block_reason
        if result.threat.overall_level == ThreatLevel.HIGH:
            return False, f"High threat level: {result.threat.recommended_action}"
        return True, None
