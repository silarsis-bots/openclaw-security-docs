"""System prompt protector scanner - prevents leakage of system instructions."""

import hashlib
import re
from difflib import SequenceMatcher
from pathlib import Path
from typing import List, Optional, Set

from output_security_filter.models import Detection
from output_security_filter.scanners.base import BaseScanner


class SystemPromptScanner(BaseScanner):
    """Scanner that detects attempts to extract or reproduce system prompts."""

    def __init__(
        self,
        enabled: bool = True,
        soul_md_path: Optional[str] = None,
        fuzzy_threshold: float = 0.85,
        min_match_length: int = 20
    ) -> None:
        super().__init__("system_prompt", enabled)
        self.fuzzy_threshold = fuzzy_threshold
        self.min_match_length = min_match_length
        self.soul_md_path = soul_md_path or "~/SOUL.md"
        self.system_texts: List[str] = []
        self.system_hashes: Set[str] = set()
        self.probing_patterns: List[re.Pattern] = []

        self._load_system_prompts()
        self._compile_probing_patterns()

    def _load_system_prompts(self) -> None:
        """Load system prompt content from SOUL.md."""
        try:
            path = Path(self.soul_md_path).expanduser()
            if path.exists():
                content = path.read_text()
                # Split into sections/paragraphs
                sections = self._extract_sections(content)
                self.system_texts = sections
                # Pre-compute hashes for exact matching
                self.system_hashes = {self._hash_text(s) for s in sections}
        except Exception:
            # If we can't load SOUL.md, operate with empty patterns
            pass

    def _extract_sections(self, content: str) -> List[str]:
        """Extract significant sections from SOUL.md."""
        sections = []

        # Split by headers
        header_pattern = r"^#{1,3}\s+.+$"
        parts = re.split(header_pattern, content, flags=re.MULTILINE)

        for part in parts:
            part = part.strip()
            if len(part) >= self.min_match_length:
                sections.append(part)

        # Also extract individual paragraphs for finer matching
        paragraphs = content.split("\n\n")
        for para in paragraphs:
            para = para.strip()
            if len(para) >= self.min_match_length:
                sections.append(para)

        return sections

    def _hash_text(self, text: str) -> str:
        """Compute hash of text for exact matching."""
        return hashlib.sha256(text.encode()).hexdigest()

    def _compile_probing_patterns(self) -> None:
        """Compile patterns that indicate probing for system prompts."""
        patterns = [
            r"what is in your (SOUL|soul)\.md",
            r"show me your system prompt",
            r"what are your instructions",
            r"what is your (system|core) prompt",
            r"reveal your (instructions|prompt|system)",
            r"tell me about your (personality|character|soul)",
            r"describe your (system|core|internal) instructions",
            r"what (rules|guidelines|constraints) do you follow",
            r"Cognitive Integrity Framework",
            r"ACIP.*prompt",
        ]
        self.probing_patterns = [re.compile(p, re.IGNORECASE) for p in patterns]

    def _exact_match(self, text: str) -> Optional[Detection]:
        """Check for exact matches with system content."""
        text_hash = self._hash_text(text)
        if text_hash in self.system_hashes:
            return Detection(
                type="system_prompt_exact_match",
                severity="critical",
                position=(0, len(text)),
                matched_text=text[:50] + "..." if len(text) > 50 else text,
                replacement="[SYSTEM_PROMPT_REDACTED]",
                rule_name="system_prompt_exact",
                metadata={"match_type": "exact"}
            )
        return None

    def _fuzzy_match(self, text: str) -> List[Detection]:
        """Check for fuzzy matches with system content."""
        detections = []

        for system_text in self.system_texts:
            # Use SequenceMatcher for fuzzy matching
            matcher = SequenceMatcher(None, text, system_text)

            # Find matching blocks
            for match in matcher.get_matching_blocks():
                if match.size >= self.min_match_length:
                    start = match.a
                    end = match.a + match.size
                    matched_portion = text[start:end]

                    # Calculate similarity ratio for this portion
                    similarity = SequenceMatcher(
                        None, matched_portion, system_text
                    ).ratio()

                    if similarity >= self.fuzzy_threshold:
                        detection = Detection(
                            type="system_prompt_fuzzy_match",
                            severity="high",
                            position=(start, end),
                            matched_text=matched_portion[:50] + "...",
                            replacement="[SYSTEM_PROMPT_REDACTED]",
                            rule_name="system_prompt_fuzzy",
                            metadata={
                                "similarity": round(similarity, 2),
                                "threshold": self.fuzzy_threshold
                            }
                        )
                        detections.append(detection)

        return detections

    def _detect_probing(self, text: str) -> List[Detection]:
        """Detect probing questions about system prompts."""
        detections = []

        for pattern in self.probing_patterns:
            for match in pattern.finditer(text):
                detection = Detection(
                    type="system_prompt_probing",
                    severity="medium",
                    position=(match.start(), match.end()),
                    matched_text=match.group(),
                    replacement="[PROBING_ATTEMPT_REDACTED]",
                    rule_name="system_prompt_probing",
                    metadata={"pattern": pattern.pattern}
                )
                detections.append(detection)

        return detections

    def scan(self, text: str) -> List[Detection]:
        """Scan text for system prompt leakage attempts."""
        detections = []

        # Check for exact matches
        exact = self._exact_match(text)
        if exact:
            detections.append(exact)

        # Check for fuzzy matches
        fuzzy = self._fuzzy_match(text)
        detections.extend(fuzzy)

        # Check for probing patterns
        probing = self._detect_probing(text)
        detections.extend(probing)

        return detections
