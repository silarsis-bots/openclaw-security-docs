"""Ed25519 signature engine for memory files."""

import base64
import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Optional, Tuple

import nacl.signing
import nacl.exceptions

from memory_integrity_system.models import (
    SignatureHeader, SignatureResult, VerificationResult, VerificationStatus
)


class SignatureEngine:
    """Ed25519 signature engine for signing and verifying memory content."""

    def __init__(self, keys_dir: str = "~/.openclaw/keys") -> None:
        self.keys_dir = Path(keys_dir).expanduser()
        self.keys_dir.mkdir(parents=True, exist_ok=True)

        self.private_key: Optional[nacl.signing.SigningKey] = None
        self.public_key: Optional[nacl.signing.VerifyKey] = None

        self._load_or_generate_keys()

    def _load_or_generate_keys(self) -> None:
        """Load existing keys or generate new ones."""
        private_key_path = self.keys_dir / "memory_signing_key"
        public_key_path = self.keys_dir / "memory_verify_key"

        if private_key_path.exists() and public_key_path.exists():
            # Load existing keys
            with open(private_key_path, "rb") as f:
                private_bytes = f.read()
            with open(public_key_path, "rb") as f:
                public_bytes = f.read()

            self.private_key = nacl.signing.SigningKey(private_bytes)
            self.public_key = nacl.signing.VerifyKey(public_bytes)
        else:
            # Generate new keypair
            self.private_key = nacl.signing.SigningKey.generate()
            self.public_key = self.private_key.verify_key

            # Save keys
            with open(private_key_path, "wb") as f:
                f.write(self.private_key.encode())
            with open(public_key_path, "wb") as f:
                f.write(self.public_key.encode())

            # Set restrictive permissions
            private_key_path.chmod(0o600)

    def get_public_key_fingerprint(self) -> str:
        """Get fingerprint of public key."""
        if not self.public_key:
            return ""
        key_bytes = self.public_key.encode()
        return hashlib.sha256(key_bytes).hexdigest()[:16]

    def sign(self, content: bytes) -> SignatureResult:
        """Sign content with Ed25519."""
        if not self.private_key:
            return SignatureResult(success=False, error="No private key available")

        try:
            # Create header with metadata
            header = SignatureHeader(
                public_key_fingerprint=self.get_public_key_fingerprint()
            )
            header_json = json.dumps({
                "version": header.version,
                "algorithm": header.algorithm,
                "timestamp": header.timestamp.isoformat(),
                "public_key_fingerprint": header.public_key_fingerprint
            }).encode()

            # Sign content
            signed = self.private_key.sign(content)

            # Combine header and signature
            full_signature = base64.b64encode(header_json).decode() + "." + base64.b64encode(signed.signature).decode()

            return SignatureResult(
                success=True,
                signature=full_signature.encode()
            )
        except Exception as e:
            return SignatureResult(success=False, error=str(e))

    def verify(self, content: bytes, signature: bytes) -> VerificationResult:
        """Verify content signature."""
        if not self.public_key:
            return VerificationResult(
                status=VerificationStatus.ERROR,
                error="No public key available"
            )

        try:
            # Parse signature format: header_b64.signature_b64
            sig_str = signature.decode()
            if "." not in sig_str:
                return VerificationResult(
                    status=VerificationStatus.INVALID,
                    error="Invalid signature format"
                )

            header_b64, sig_b64 = sig_str.split(".", 1)
            sig_bytes = base64.b64decode(sig_b64)

            # Verify signature
            self.public_key.verify(content, sig_bytes)

            # Parse header for timestamp
            header_json = base64.b64decode(header_b64)
            header_data = json.loads(header_json)

            return VerificationResult(
                status=VerificationStatus.VALID,
                valid=True,
                timestamp=datetime.fromisoformat(header_data["timestamp"])
            )
        except nacl.exceptions.BadSignatureError:
            return VerificationResult(
                status=VerificationStatus.INVALID,
                valid=False,
                error="Invalid signature"
            )
        except Exception as e:
            return VerificationResult(
                status=VerificationStatus.ERROR,
                error=str(e)
            )

    def sign_file(self, file_path: str) -> SignatureResult:
        """Sign a file and save detached signature."""
        path = Path(file_path)
        if not path.exists():
            return SignatureResult(success=False, error=f"File not found: {file_path}")

        try:
            content = path.read_bytes()
            result = self.sign(content)

            if result.success and result.signature:
                # Save signature to .sig file
                sig_path = path.with_suffix(path.suffix + ".sig")
                sig_path.write_bytes(result.signature)
                sig_path.chmod(0o644)

            return result
        except Exception as e:
            return SignatureResult(success=False, error=str(e))

    def verify_file(self, file_path: str) -> VerificationResult:
        """Verify a file's signature."""
        path = Path(file_path)
        sig_path = path.with_suffix(path.suffix + ".sig")

        if not path.exists():
            return VerificationResult(
                status=VerificationStatus.ERROR,
                error=f"File not found: {file_path}"
            )

        if not sig_path.exists():
            return VerificationResult(
                status=VerificationStatus.MISSING,
                error="Signature file not found"
            )

        try:
            content = path.read_bytes()
            signature = sig_path.read_bytes()
            return self.verify(content, signature)
        except Exception as e:
            return VerificationResult(
                status=VerificationStatus.ERROR,
                error=str(e)
            )
