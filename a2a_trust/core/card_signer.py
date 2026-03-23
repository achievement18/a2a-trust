"""
Agent Card Signer — Sign and verify A2A Agent Card authenticity.

Agent Cards are the self-declared metadata about an agent (name, capabilities,
endpoint). This module adds cryptographic signatures so other agents can verify
that the card hasn't been tampered with and was issued by a trusted party.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

from .key_manager import KeyManager


@dataclass
class AgentCard:
    """
    A2A Agent Card with optional signature.
    
    This extends the standard A2A Agent Card with trust metadata.
    """
    name: str
    url: str
    version: str = "1.0"
    description: Optional[str] = None
    capabilities: List[str] = field(default_factory=list)
    provider: Optional[Dict[str, str]] = None  # {"name": "...", "url": "..."}
    endpoints: Optional[Dict[str, str]] = None  # {"rpc": "...", "sse": "..."}
    
    # Trust extension
    signature: Optional[Dict[str, str]] = None
    
    def to_signable_dict(self) -> Dict[str, Any]:
        """Return dict without signature fields for signing."""
        data = asdict(self)
        data.pop("signature", None)
        return data
    
    def to_json(self, include_signature: bool = True) -> str:
        """Serialize to JSON."""
        data = asdict(self)
        if not include_signature:
            data.pop("signature", None)
        return json.dumps(data, sort_keys=True, separators=(",", ":"))
    
    @classmethod
    def from_json(cls, json_str: str) -> "AgentCard":
        """Deserialize from JSON."""
        return cls(**json.loads(json_str))


class CardSigner:
    """
    Signs and verifies Agent Cards.
    
    Usage:
        signer = CardSigner(key_manager)
        
        # Sign a card
        card = AgentCard(name="Research Agent", url="https://...", capabilities=["search"])
        signed_card = signer.sign(card, key_id="my-key")
        
        # Verify a card
        result = signer.verify(signed_card)
        print(result.is_valid, result.issuer, result.errors)
    """
    
    def __init__(self, key_manager: Optional[KeyManager] = None):
        self.key_manager = key_manager or KeyManager()
    
    def sign(
        self,
        card: AgentCard,
        key_id: str,
        issuer: Optional[str] = None,
    ) -> AgentCard:
        """
        Sign an Agent Card.
        
        Args:
            card: The Agent Card to sign
            key_id: Key ID to use for signing (must exist in KeyManager)
            issuer: Optional issuer identifier (e.g., "did:example:org1")
        
        Returns:
            AgentCard with signature field populated
        """
        key = self.key_manager.get_key(key_id)
        if key is None:
            raise ValueError(f"Key not found: {key_id}")
        
        if key.is_expired:
            raise ValueError(f"Key expired: {key_id}")
        
        # Build signable payload
        signable = card.to_signable_dict()
        signable["_signer"] = issuer or key_id
        signable["_timestamp"] = time.time()
        
        payload = json.dumps(signable, sort_keys=True, separators=(",", ":")).encode()
        
        # Compute hash
        payload_hash = hashlib.sha256(payload).digest()
        
        # Sign hash
        if not HAS_CRYPTO:
            # Fallback for testing without cryptography library
            import hmac
            signature = hmac.new(key.private_pem, payload_hash, hashlib.sha256).digest()
        else:
            from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
            from cryptography.hazmat.primitives import hashes
            
            private_key = serialization.load_pem_private_key(key.private_pem, None)
            signature = private_key.sign(
                payload_hash,
                rsa_padding.PKCS1v15(),
                hashes.SHA256(),
            )
        
        # Return card with signature
        signed_card = AgentCard(
            **card.to_signable_dict(),
            signature={
                "algorithm": "RS256",
                "key_id": key_id,
                "issuer": issuer or key_id,
                "timestamp": str(signable["_timestamp"]),
                "value": base64.b64encode(signature).decode(),
            },
        )
        
        return signed_card
    
    def verify(
        self,
        card: AgentCard,
        trusted_keys: Optional[Dict[str, str]] = None,
    ) -> "VerificationResult":
        """
        Verify an Agent Card's signature.
        
        Args:
            card: The signed Agent Card to verify
            trusted_keys: Optional dict mapping key_id -> public_pem
        
        Returns:
            VerificationResult with is_valid, issuer, and any errors
        """
        errors = []
        
        # Check signature exists
        if card.signature is None:
            return VerificationResult(
                is_valid=False,
                issuer=None,
                errors=["No signature found on card"],
            )
        
        sig = card.signature
        key_id = sig.get("key_id")
        algorithm = sig.get("algorithm")
        signature_b64 = sig.get("value")
        issuer = sig.get("issuer")
        
        # Validate algorithm
        if algorithm not in ("RS256", "HS256"):
            errors.append(f"Unsupported algorithm: {algorithm}")
        
        # Get public key
        public_pem = None
        if trusted_keys and key_id in trusted_keys:
            public_pem = trusted_keys[key_id]
        else:
            key = self.key_manager.get_key(key_id)
            if key:
                public_pem = key.public_pem
        
        if public_pem is None:
            return VerificationResult(
                is_valid=False,
                issuer=issuer,
                errors=[f"Unknown key: {key_id}"],
            )
        
        # Rebuild signable payload
        signable = card.to_signable_dict()
        try:
            signable["_signer"] = sig.get("issuer", key_id)
            signable["_timestamp"] = float(sig.get("timestamp", 0))
        except ValueError:
            errors.append("Invalid timestamp in signature")
            return VerificationResult(is_valid=False, issuer=issuer, errors=errors)
        
        payload = json.dumps(signable, sort_keys=True, separators=(",", ":")).encode()
        payload_hash = hashlib.sha256(payload).digest()
        
        # Verify signature
        signature = base64.b64decode(signature_b64)
        
        try:
            if not HAS_CRYPTO:
                import hmac
                expected = hmac.new(public_pem, payload_hash, hashlib.sha256).digest()
                if signature == expected:
                    return VerificationResult(is_valid=True, issuer=issuer, errors=[])
                else:
                    return VerificationResult(is_valid=False, issuer=issuer, errors=["Signature mismatch"])
            
            from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
            from cryptography.hazmat.primitives import hashes
            
            public_key = serialization.load_pem_public_key(public_pem)
            public_key.verify(
                signature,
                payload_hash,
                rsa_padding.PKCS1v15(),
                hashes.SHA256(),
            )
            
            return VerificationResult(is_valid=True, issuer=issuer, errors=[])
            
        except Exception as e:
            errors.append(f"Signature verification failed: {e}")
            return VerificationResult(is_valid=False, issuer=issuer, errors=errors)


@dataclass
class VerificationResult:
    """Result of verifying an Agent Card signature."""
    is_valid: bool
    issuer: Optional[str]
    errors: List[str]
    
    @property
    def is_trusted(self) -> bool:
        """Convenience property for valid and no errors."""
        return self.is_valid and len(self.errors) == 0


# Import check
try:
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False
