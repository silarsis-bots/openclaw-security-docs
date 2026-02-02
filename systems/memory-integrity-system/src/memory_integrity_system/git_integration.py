"""Git integration for memory file version control."""

import subprocess
from datetime import datetime
from pathlib import Path
from typing import Optional, List


class GitIntegration:
    """Manages git operations for memory files."""

    def __init__(self, memory_dir: str = "~/.openclaw/workspace/memory") -> None:
        self.memory_dir = Path(memory_dir).expanduser()
        self.memory_dir.mkdir(parents=True, exist_ok=True)

        self._ensure_git_repo()

    def _ensure_git_repo(self) -> None:
        """Ensure memory directory is a git repo."""
        git_dir = self.memory_dir / ".git"
        if not git_dir.exists():
            self._run_git(["init"])
            self._run_git(["config", "user.email", "agent@openclaw.local"])
            self._run_git(["config", "user.name", "OpenClaw Agent"])

    def _run_git(self, args: List[str], cwd: Optional[Path] = None) -> str:
        """Run git command and return output."""
        cmd = ["git"] + args
        working_dir = cwd or self.memory_dir

        result = subprocess.run(
            cmd,
            cwd=working_dir,
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            raise RuntimeError(f"Git command failed: {result.stderr}")

        return result.stdout.strip()

    def commit_memory(self, message: Optional[str] = None) -> str:
        """Commit all memory file changes."""
        # Stage all .md and .sig files
        self._run_git(["add", "*.md", "*.sig"])

        # Check if there are changes to commit
        status = self._run_git(["status", "--porcelain"])
        if not status:
            return "No changes to commit"

        # Create commit message
        if not message:
            date_str = datetime.now().strftime("%Y-%m-%d %H:%M")
            message = f"Memory update: {date_str}"

        # Commit
        self._run_git(["commit", "-m", message])

        # Return commit hash
        return self._run_git(["rev-parse", "HEAD"])

    def get_last_commit(self) -> Optional[str]:
        """Get hash of last commit."""
        try:
            return self._run_git(["rev-parse", "HEAD"])
        except RuntimeError:
            return None

    def get_commit_history(self, limit: int = 10) -> List[dict]:
        """Get recent commit history."""
        try:
            log = self._run_git([
                "log",
                f"-{limit}",
                "--format=%H|%ai|%s"
            ])

            commits = []
            for line in log.split("\n"):
                if "|" in line:
                    parts = line.split("|", 2)
                    commits.append({
                        "hash": parts[0],
                        "date": parts[1],
                        "message": parts[2]
                    })
            return commits
        except RuntimeError:
            return []

    def verify_history(self) -> bool:
        """Verify git history integrity."""
        try:
            # Check for corruption
            self._run_git(["fsck", "--full"])
            return True
        except RuntimeError:
            return False

    def get_file_history(self, file_path: str) -> List[dict]:
        """Get commit history for a specific file."""
        path = Path(file_path)
        if not path.is_absolute():
            path = self.memory_dir / path

        try:
            log = self._run_git([
                "log",
                "-10",
                "--format=%H|%ai|%s",
                "--",
                str(path)
            ])

            commits = []
            for line in log.split("\n"):
                if "|" in line:
                    parts = line.split("|", 2)
                    commits.append({
                        "hash": parts[0],
                        "date": parts[1],
                        "message": parts[2]
                    })
            return commits
        except RuntimeError:
            return []

    def restore_file(self, file_path: str, commit_hash: str) -> bool:
        """Restore a file from a specific commit."""
        try:
            self._run_git(["checkout", commit_hash, "--", file_path])
            return True
        except RuntimeError:
            return False
