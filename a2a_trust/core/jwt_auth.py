"""
JWT Authentication for A2A Agent-to-Agent communication.

Provides JWT token creation and verification for authenticating
agents in an A2A network. Uses RSA signatures for agent identity.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .key_manager import KeyManager


def _b64url_encode(data: bytes) -> str:
    """Base64 URL-safe encode without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    """Base64 URL-safe decode with padding restoration."""
    padding = 4 - len(s) % 4
    s += "=" * padding
    return base64.urlsafe_b64decode(s)


@dataclass
class JWTPayload:
    """JWT token payload (claims)."""
    iss: str          # Issuer (agent identifier)
    sub: str          # Subject (task ID or target)
    aud: str          # Audience (target agent)
    iat: float        # Issued at (unix timestamp)
    exp: float        # Expiration (unix timestamp)
    capabilities: List[str] = field(default_factory=list)
    extra: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dict for encoding."""
        data = {
            "iss": self.iss,
            "sub": self.sub,
            "aud": self.aud,
            "iat": self.iat,
            "exp": self.exp,
            "capabilities": self.capabilities,
        }
        data.update(self.extra)
        return data
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "JWTPayload":
        """Deserialize from dict."""
        return cls(
            iss=data["iss"],
            sub=data["sub"],
            aud=data["aud"],
            iat=data["iat"],
            exp=data["exp"],
            capabilities=data.get("capabilities", []),
            extra={k: v for k, v in data.items() if k not in 
                   {"iss", "sub", "aud", "iat", "exp", "capabilities"}},
        )


@dataclass
class JWTToken:
    """A decoded JWT token with verification status."""
    header: Dict[str, Any]
    payload: JWTPayload
    signature: bytes
    raw_token: str
    
    @property
    def is_expired(self) -> bool:
        return time.time() > self.payload.exp
    
    @property
    def issuer(self) -> str:
        return self.payload.iss


class JWTAuth:
    """
    Creates and verifies JWT tokens for A2A agent authentication.
    
    Usage:
        auth = JWTAuth(key_manager)
        
        # Create token
        token = auth.create_token(
            issuer="agent:research-001",
            audience="agent:summarizer-001",
            task_id="task-abc",
            validity_seconds=300,
        )
        
        # Verify token
        result = auth.verify(token)
        if result.is_valid:
            print(f"Authenticated: {result.payload.iss}")
    """
    
    def __init__(self, key_manager: Optional[KeyManager] = None):
        self.key_manager = key_manager or KeyManager()
    
    def create_token(
        self,
        issuer: str,
        audience: str,
        task_id: str,
        key_id: str,
        validity_seconds: int = 300,
        capabilities: Optional[List[str]] = None,
        extra_claims: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Create a JWT token for agent authentication.
        
        Args:
            issuer: Issuing agent identifier (e.g., "agent:research-001")
            audience: Target agent identifier
            task_id: Associated task ID
            key_id: Signing key ID
            validity_seconds: Token validity duration
            capabilities: Optional list of capabilities to include
            extra_claims: Optional additional claims
        
        Returns:
            Encoded JWT string
        """
        key = self.key_manager.get_key(key_id)
        if key is None:
            raise ValueError(f"Key not found: {key_id}")
        
        now = time.time()
        
        # Build header
        header = {"alg": "RS256", "typ": "JWT", "kid": key_id}
        
        # Build payload
        payload = JWTPayload(
            iss=issuer,
            sub=task_id,
            aud=audience,
            iat=now,
            exp=now + validity_seconds,
            capabilities=capabilities or [],
            extra=extra_claims or {},
        )
        
        # Encode
        header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
        payload_b64 = _b64url_encode(json.dumps(payload.to_dict(), separators=(",", ":")).encode())
        
        signing_input = f"{header_b64}.{payload_b64}"
        
        # Sign
        signature = self._sign(signing_input.encode(), key.private_pem)
        signature_b64 = _b64url_encode(signature)
        
        return f"{header_b64}.{payload_b64}.{signature_b64}"
    
    def verify(
        self,
        token: str,
        expected_audience: Optional[str] = None,
        trusted_keys: Optional[Dict[str, str]] = None,
    ) -> "TokenVerificationResult":
        """
        Verify a JWT token.
        
        Args:
            token: The JWT token string
            expected_audience: Expected audience (optional)
            trusted_keys: Optional dict of key_id -> public_pem
        
        Returns:
            TokenVerificationResult with is_valid and payload
        """
        parts = token.split(".")
        if len(parts) != 3:
            return TokenVerificationResult(
                is_valid=False,
                payload=None,
                errors=["Invalid JWT format"],
            )
        
        header_b64, payload_b64, signature_b64 = parts
        
        # Decode header
        try:
            header = json.loads(_b64url_decode(header_b64))
        except Exception as e:
            return TokenVerificationResult(
                is_valid=False, payload=None, errors=[f"Invalid header: {e}"]
            )
        
        # Decode payload
        try:
            payload_data = json.loads(_b64url_decode(payload_b64))
            payload = JWTPayload.from_dict(payload_data)
        except Exception as e:
            return TokenVerificationResult(
                is_valid=False, payload=None, errors=[f"Invalid payload: {e}"]
            )
        
        errors = []
        
        # Check expiry
        if payload.exp < time.time():
            errors.append("Token expired")
        
        # Check audience
        if expected_audience and payload.aud != expected_audience:
            errors.append(f"Audience mismatch: expected {expected_audience}, got {payload.aud}")
        
        # Get public key
        key_id = header.get("kid")
        public_pem = None
        
        if trusted_keys and key_id in trusted_keys:
            public_pem = trusted_keys[key_id]
        else:
            key = self.key_manager.get_key(key_id)
            if key:
                public_pem = key.public_pem
        
        if public_pem is None:
            return TokenVerificationResult(
                is_valid=False, payload=payload, errors=[f"Unknown key: {key_id}"]
            )
        
        # Verify signature
        signing_input = f"{header_b64}.{payload_b64}"
        signature = _b64url_decode(signature_b64)
        
        is_valid = self._verify(signing_input.encode(), signature, public_pem)
        
        if not is_valid:
            errors.append("Signature verification failed")
        
        return TokenVerificationResult(
            is_valid=is_valid and len(errors) == 0,
            payload=payload,
            errors=errors,
        )
    
    def _sign(self, data: bytes, private_pem: bytes) -> bytes:
        """Sign data with private key."""
        try:
            from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
            
            private_key = load_pem_private_key(private_pem, None)
            return private_key.sign(data, rsa_padding.PKCS1v15(), hashes.SHA256())
        except ImportError:
            # Fallback for testing
            return hmac.new(private_pem, data, hashlib.sha256).digest()
    
    def _verify(self, data: bytes, signature: bytes, public_pem: bytes) -> bool:
        """Verify signature with public key."""
        try:
            from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.serialization import load_pem_public_key
            
            public_key = load_pem_public_key(public_pem)
            public_key.verify(signature, data, rsa_padding.PKCS1v15(), hashes.SHA256())
            return True
        except ImportError:
            # Fallback for testing
            expected = hmac.new(public_pem, data, hashlib.sha256).digest()
            return signature == expected
        except Exception:
            return False


@dataclass
class TokenVerificationResult:
    """Result of verifying a JWT token."""
    is_valid: bool
    payload: Optional[JWTPayload]
    errors: List[str]
