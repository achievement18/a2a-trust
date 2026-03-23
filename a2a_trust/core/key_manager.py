"""
Key Manager — RSA key pair generation and storage for Agent signing.

Handles the lifecycle of signing keys used for Agent Card signatures
and JWT token signing.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple

# Use cryptography library for RSA
try:
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.backends import default_backend
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


@dataclass
class KeyPair:
    """An RSA key pair with metadata."""
    key_id: str
    created_at: float
    expires_at: Optional[float]
    private_pem: bytes
    public_pem: bytes
    
    @property
    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        return time.time() > self.expires_at


class KeyManager:
    """
    Manages RSA key pairs for Agent signing operations.
    
    Stores keys in a local directory with JSON metadata.
    
    Usage:
        km = KeyManager("~/.a2a-trust/keys")
        key = km.generate_key("agent-001", validity_days=365)
        private, public = km.get_key("agent-001")
    """
    
    def __init__(self, key_dir: str = "~/.a2a-trust/keys"):
        self.key_dir = Path(key_dir).expanduser()
        self.key_dir.mkdir(parents=True, exist_ok=True)
    
    def generate_key(
        self,
        key_id: str,
        validity_days: Optional[int] = None,
        key_size: int = 2048,
    ) -> KeyPair:
        """
        Generate a new RSA key pair.
        
        Args:
            key_id: Unique identifier for this key
            validity_days: How many days until key expires (None = never)
            key_size: RSA key size in bits (default 2048)
        """
        if not HAS_CRYPTO:
            raise ImportError("cryptography library required: pip install cryptography")
        
        # Generate private key
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=default_backend(),
        )
        
        # Serialize keys
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        
        # Calculate expiry
        now = time.time()
        expires_at = None
        if validity_days is not None:
            expires_at = now + (validity_days * 86400)
        
        key_pair = KeyPair(
            key_id=key_id,
            created_at=now,
            expires_at=expires_at,
            private_pem=private_pem,
            public_pem=public_pem,
        )
        
        # Save to disk
        self._save_key(key_pair)
        
        return key_pair
    
    def get_key(self, key_id: str) -> Optional[KeyPair]:
        """Load a key pair by ID."""
        meta_path = self.key_dir / key_id / "meta.json"
        private_path = self.key_dir / key_id / "private.pem"
        public_path = self.key_dir / key_id / "public.pem"
        
        if not meta_path.exists():
            return None
        
        with open(meta_path, "r") as f:
            meta = json.load(f)
        
        with open(private_path, "rb") as f:
            private_pem = f.read()
        
        with open(public_path, "rb") as f:
            public_pem = f.read()
        
        return KeyPair(
            key_id=meta["key_id"],
            created_at=meta["created_at"],
            expires_at=meta.get("expires_at"),
            private_pem=private_pem,
            public_pem=public_pem,
        )
    
    def list_keys(self) -> list[dict]:
        """List all available keys."""
        keys = []
        for key_dir in self.key_dir.iterdir():
            if key_dir.is_dir():
                meta_path = key_dir / "meta.json"
                if meta_path.exists():
                    with open(meta_path, "r") as f:
                        keys.append(json.load(f))
        return keys
    
    def revoke_key(self, key_id: str) -> bool:
        """Delete a key pair."""
        key_path = self.key_dir / key_id
        if not key_path.exists():
            return False
        
        import shutil
        shutil.rmtree(key_path)
        return True
    
    def export_public_key(self, key_id: str) -> Optional[str]:
        """Export public key as PEM string."""
        key = self.get_key(key_id)
        if key is None:
            return None
        return key.public_pem.decode()
    
    def _save_key(self, key_pair: KeyPair):
        """Save key pair to disk."""
        key_dir = self.key_dir / key_pair.key_id
        key_dir.mkdir(parents=True, exist_ok=True)
        
        # Save metadata
        meta = {
            "key_id": key_pair.key_id,
            "created_at": key_pair.created_at,
            "expires_at": key_pair.expires_at,
        }
        with open(key_dir / "meta.json", "w") as f:
            json.dump(meta, f, indent=2)
        
        # Save private key
        with open(key_dir / "private.pem", "wb") as f:
            f.write(key_pair.private_pem)
        
        # Save public key
        with open(key_dir / "public.pem", "wb") as f:
            f.write(key_pair.public_pem)
