"""
Trust Score Calculator — Evaluate Agent Trustworthiness.

Computes a trust score for agents based on multiple factors:
- Card signature validity
- Key trust status
- Historical performance
- Third-party endorsements (optional)
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .card_signer import AgentCard, VerificationResult


@dataclass
class AgentTrustProfile:
    """Trust profile for an agent."""
    agent_id: str              # Unique agent identifier (url or DID)
    card_url: Optional[str]    # Agent Card URL
    score: float               # 0.0 - 1.0
    factors: Dict[str, float]  # Individual factor scores
    last_updated: float
    history: List[Dict[str, Any]] = field(default_factory=list)
    
    @property
    def trust_level(self) -> str:
        """Human-readable trust level."""
        if self.score >= 0.9:
            return "EXCELLENT"
        elif self.score >= 0.7:
            return "GOOD"
        elif self.score >= 0.5:
            return "MODERATE"
        elif self.score >= 0.3:
            return "LOW"
        else:
            return "UNTRUSTED"


@dataclass
class TrustFactor:
    """A single factor in trust score calculation."""
    name: str
    weight: float  # 0.0 - 1.0
    score: float   # 0.0 - 1.0
    description: str


class TrustScoreCalculator:
    """
    Calculates trust scores for A2A agents.
    
    Usage:
        calc = TrustScoreCalculator()
        
        # Calculate score from verification result
        profile = calc.calculate(
            agent_id="https://agent.example.com/card",
            card=signed_card,
            verification=verify_result,
        )
        
        print(f"Trust: {profile.score:.2f} ({profile.trust_level})")
    """
    
    # Default weights for trust factors
    DEFAULT_WEIGHTS = {
        "signature_valid": 0.35,      # Card signature is valid
        "key_trusted": 0.25,          # Signing key is in trust list
        "card_complete": 0.15,        # Card has all required fields
        "capabilities_match": 0.10,   # Claimed capabilities match observed
        "uptime": 0.10,               # Historical uptime
        "endorsements": 0.05,         # Third-party endorsements
    }
    
    def __init__(
        self,
        weights: Optional[Dict[str, float]] = None,
        storage_dir: str = "~/.a2a-trust/profiles",
    ):
        self.weights = weights or self.DEFAULT_WEIGHTS
        self.storage_dir = Path(storage_dir).expanduser()
        self.storage_dir.mkdir(parents=True, exist_ok=True)
    
    def calculate(
        self,
        agent_id: str,
        card: AgentCard,
        verification: Optional[VerificationResult] = None,
        trusted_keys: Optional[List[str]] = None,
        historical_data: Optional[Dict[str, Any]] = None,
    ) -> AgentTrustProfile:
        """
        Calculate trust score for an agent.
        
        Args:
            agent_id: Unique agent identifier
            card: Agent Card to evaluate
            verification: Card verification result (if verified)
            trusted_keys: List of trusted key IDs
            historical_data: Historical performance data
        
        Returns:
            AgentTrustProfile with computed score
        """
        factors = {}
        
        # 1. Signature validity
        if verification is not None:
            factors["signature_valid"] = 1.0 if verification.is_valid else 0.0
        else:
            factors["signature_valid"] = 0.0
        
        # 2. Key trust status
        if verification and verification.issuer:
            is_trusted = trusted_keys and verification.issuer in trusted_keys
            factors["key_trusted"] = 1.0 if is_trusted else 0.3
        else:
            factors["key_trusted"] = 0.0
        
        # 3. Card completeness
        completeness = self._calculate_completeness(card)
        factors["card_complete"] = completeness
        
        # 4. Capabilities match (placeholder - needs runtime observation)
        factors["capabilities_match"] = historical_data.get("cap_match", 0.5) if historical_data else 0.5
        
        # 5. Uptime
        if historical_data and "uptime_pct" in historical_data:
            factors["uptime"] = historical_data["uptime_pct"] / 100.0
        else:
            factors["uptime"] = 0.5  # Unknown, neutral score
        
        # 6. Endorsements
        if historical_data and "endorsement_count" in historical_data:
            endorsements = min(historical_data["endorsement_count"] / 5.0, 1.0)
            factors["endorsements"] = endorsements
        else:
            factors["endorsements"] = 0.0
        
        # Calculate weighted score
        score = 0.0
        total_weight = 0.0
        for factor_name, weight in self.weights.items():
            score += factors.get(factor_name, 0.0) * weight
            total_weight += weight
        
        # Normalize
        if total_weight > 0:
            score = score / total_weight
        
        # Load or create profile
        profile = self._load_profile(agent_id)
        if profile:
            # Update existing profile
            profile.score = score
            profile.factors = factors
            profile.last_updated = time.time()
            profile.history.append({
                "timestamp": time.time(),
                "score": score,
                "factors": factors,
            })
            # Keep last 100 history entries
            profile.history = profile.history[-100:]
        else:
            profile = AgentTrustProfile(
                agent_id=agent_id,
                card_url=card.url,
                score=score,
                factors=factors,
                last_updated=time.time(),
                history=[{
                    "timestamp": time.time(),
                    "score": score,
                    "factors": factors,
                }],
            )
        
        # Save profile
        self._save_profile(profile)
        
        return profile
    
    def get_profile(self, agent_id: str) -> Optional[AgentTrustProfile]:
        """Get stored trust profile for an agent."""
        return self._load_profile(agent_id)
    
    def list_profiles(self, min_score: float = 0.0) -> List[AgentTrustProfile]:
        """List all profiles with score >= min_score."""
        profiles = []
        for path in self.storage_dir.glob("*.json"):
            profile = self._load_profile(path.stem)
            if profile and profile.score >= min_score:
                profiles.append(profile)
        return sorted(profiles, key=lambda p: p.score, reverse=True)
    
    def _calculate_completeness(self, card: AgentCard) -> float:
        """Calculate how complete an Agent Card is."""
        score = 0.0
        checks = 0
        
        if card.name:
            score += 1.0
        checks += 1
        
        if card.url:
            score += 1.0
        checks += 1
        
        if card.description:
            score += 1.0
        checks += 1
        
        if card.capabilities:
            score += 1.0
        checks += 1
        
        if card.provider:
            score += 1.0
        checks += 1
        
        if card.endpoints:
            score += 1.0
        checks += 1
        
        return score / checks if checks > 0 else 0.0
    
    def _load_profile(self, agent_id: str) -> Optional[AgentTrustProfile]:
        """Load profile from disk."""
        # Sanitize agent_id for filename
        safe_id = agent_id.replace("://", "_").replace("/", "_")
        path = self.storage_dir / f"{safe_id}.json"
        
        if not path.exists():
            return None
        
        try:
            with open(path, "r") as f:
                data = json.load(f)
            return AgentTrustProfile(**data)
        except Exception:
            return None
    
    def _save_profile(self, profile: AgentTrustProfile):
        """Save profile to disk."""
        safe_id = profile.agent_id.replace("://", "_").replace("/", "_")
        path = self.storage_dir / f"{safe_id}.json"
        
        with open(path, "w") as f:
            json.dump({
                "agent_id": profile.agent_id,
                "card_url": profile.card_url,
                "score": profile.score,
                "factors": profile.factors,
                "last_updated": profile.last_updated,
                "history": profile.history[-20:],  # Keep last 20 in storage
            }, f, indent=2)
