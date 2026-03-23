"""
a2a-trust — Agent Card Signing, JWT Auth & Trust Scoring for A2A.

This package provides trust and authentication mechanisms for the
Agent-to-Agent (A2A) protocol:

- Agent Card signing and verification
- JWT-based agent identity authentication
- Trust score calculation based on multiple factors

Basic Usage:
    from a2a_trust import KeyManager, CardSigner, JWTAuth, TrustScoreCalculator
    
    # Setup
    km = KeyManager("~/.a2a-trust/keys")
    km.generate_key("my-agent", validity_days=365)
    
    # Sign an Agent Card
    signer = CardSigner(km)
    signed_card = signer.sign(card, key_id="my-agent")
    
    # Create JWT token
    auth = JWTAuth(km)
    token = auth.create_token(
        issuer="agent:research-001",
        audience="agent:summarizer-001",
        task_id="task-123",
        key_id="my-agent",
    )
"""

__version__ = "0.1.0"

from .core.key_manager import KeyManager, KeyPair
from .core.card_signer import CardSigner, AgentCard, VerificationResult
from .core.jwt_auth import JWTAuth, JWTPayload, TokenVerificationResult
from .core.trust_score import TrustScoreCalculator, AgentTrustProfile

__all__ = [
    "KeyManager",
    "KeyPair",
    "CardSigner",
    "AgentCard",
    "VerificationResult",
    "JWTAuth",
    "JWTPayload",
    "TokenVerificationResult",
    "TrustScoreCalculator",
    "AgentTrustProfile",
]
