"""Main coordinator for memory integrity operations."""

from datetime import datetime
from pathlib import Path
from typing import Optional

from memory_integrity_system.models import (
    IntegrityReport, VerificationStatus, MemoryFile
)
from memory_integrity_system.signature_engine import SignatureEngine
from memory_integrity_system.git_integration import GitIntegration
from memory_integrity_system.sanitizer import MemorySanitizer


class IntegrityCoordinator:
    """Main entry point for memory integrity operations."""

    def __init__(
        self,
        memory_dir: str = "~/.openclaw/workspace/memory",
        keys_dir: str = "~/.openclaw/keys",
        auto_commit: bool = True,
        require_verification: bool = True
    ) -> None:
        self.memory_dir = Path(memory_dir).expanduser()
        self.memory_dir.mkdir(parents=True, exist_ok=True)

        self.signature_engine = SignatureEngine(keys_dir)
        self.git = GitIntegration(memory_dir)
        self.sanitizer = MemorySanitizer()

        self.auto_commit = auto_commit
        self.require_verification = require_verification

    def save_memory(self, filename: str, content: str) -> bool:
        """Save memory file with signature and git commit."""
        try:
            # Sanitize content
            sanitization = self.sanitizer.sanitize(content)
            if not sanitization.safe:
                # Log anomalies but still save (with warning)
                pass

            # Write file
            file_path = self.memory_dir / filename
            file_path.write_text(content, encoding="utf-8")

            # Sign file
            result = self.signature_engine.sign_file(str(file_path))
            if not result.success:
                raise RuntimeError(f"Signing failed: {result.error}")

            # Git commit
            if self.auto_commit:
                self.git.commit_memory(f"Update: {filename}")

            return True
        except Exception as e:
            # Log error
            return False

    def load_memory(self, filename: str, verify: bool = True) -> Optional[str]:
        """Load memory file with optional verification."""
        file_path = self.memory_dir / filename

        if not file_path.exists():
            return None

        try:
            # Verify signature if required
            if verify and self.require_verification:
                verification = self.signature_engine.verify_file(str(file_path))
                if verification.status != VerificationStatus.VALID:
                    raise RuntimeError(
                        f"Signature verification failed: {verification.error}"
                    )

            # Read content
            content = file_path.read_text(encoding="utf-8")

            # Sanitize on load
            sanitization = self.sanitizer.sanitize(content)
            if not sanitization.safe:
                # Log anomalies
                pass

            return content
        except Exception as e:
            # Log error
            return None

    def verify_all(self) -> IntegrityReport:
        """Verify all memory files."""
        report = IntegrityReport()

        # Find all .md files
        md_files = list(self.memory_dir.glob("*.md"))

        for md_file in md_files:
            report.files_checked += 1

            verification = self.signature_engine.verify_file(str(md_file))

            if verification.status == VerificationStatus.VALID:
                report.valid_signatures += 1
            elif verification.status == VerificationStatus.INVALID:
                report.invalid_signatures += 1
            elif verification.status == VerificationStatus.MISSING:
                report.missing_signatures += 1

            report.details.append({
                "file": md_file.name,
                "status": verification.status.value,
                "error": verification.error
            })

        return report

    def get_memory_files(self) -> list[MemoryFile]:
        """Get list of all memory files with metadata."""
        files = []

        for md_file in self.memory_dir.glob("*.md"):
            stat = md_file.stat()
            files.append(MemoryFile(
                path=str(md_file),
                content=md_file.read_text(encoding="utf-8"),
                signature_path=str(md_file) + ".sig",
                last_modified=datetime.fromtimestamp(stat.st_mtime)
            ))

        return files
