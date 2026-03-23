"""Tests for a2a-trust core modules."""

import os
import tempfile
import time
import pytest
from a2a_trust import (
    KeyManager, CardSigner, AgentCard, VerificationResult,
    JWTAuth, JWTPayload, TrustScoreCalculator,
)


@pytest.fixture
def key_manager():
    """Create a temporary key manager."""
    with tempfile.TemporaryDirectory() as tmpdir:
        km = KeyManager(key_dir=tmpdir)
        yield km


class TestKeyManager:
    def test_generate_key(self, key_manager):
        key = key_manager.generate_key("test-key", validity_days=365)
        assert key.key_id == "test-key"
        assert key.private_pem.startswith(b"-----BEGIN")
        assert key.public_pem.startswith(b"-----BEGIN")
    
    def test_get_key(self, key_manager):
        key_manager.generate_key("test-key")
        key = key_manager.get_key("test-key")
        assert key is not None
        assert key.key_id == "test-key"
    
    def test_get_missing_key(self, key_manager):
        key = key_manager.get_key("nonexistent")
        assert key is None
    
    def test_list_keys(self, key_manager):
        key_manager.generate_key("key-1")
        key_manager.generate_key("key-2")
        keys = key_manager.list_keys()
        assert len(keys) == 2
    
    def test_key_expiry(self, key_manager):
        key = key_manager.generate_key("expiring", validity_days=0)
        # Key should be expired immediately (0 days)
        assert key.is_expired
    
    def test_revoke_key(self, key_manager):
        key_manager.generate_key("revoke-me")
        assert key_manager.revoke_key("revoke-me")
        assert key_manager.get_key("revoke-me") is None


class TestCardSigner:
    def test_sign_card(self, key_manager):
        key_manager.generate_key("signing-key")
        signer = CardSigner(key_manager)
        
        card = AgentCard(
            name="Test Agent",
            url="https://test.example.com",
            capabilities=["search", "summarize"],
        )
        signed = signer.sign(card, key_id="signing-key")
        
        assert signed.signature is not None
        assert signed.signature["algorithm"] == "RS256"
        assert signed.signature["key_id"] == "signing-key"
    
    def test_verify_valid_card(self, key_manager):
        key_manager.generate_key("signing-key")
        signer = CardSigner(key_manager)
        
        card = AgentCard(
            name="Test Agent",
            url="https://test.example.com",
            capabilities=["search"],
        )
        signed = signer.sign(card, key_id="signing-key")
        
        result = signer.verify(signed)
        assert result.is_valid
    
    def test_verify_tampered_card(self, key_manager):
        key_manager.generate_key("signing-key")
        signer = CardSigner(key_manager)
        
        card = AgentCard(
            name="Test Agent",
            url="https://test.example.com",
            capabilities=["search"],
        )
        signed = signer.sign(card, key_id="signing-key")
        
        # Tamper with the card
        signed.name = "Tampered Agent"
        
        result = signer.verify(signed)
        assert not result.is_valid
    
    def test_verify_unsigned_card(self, key_manager):
        signer = CardSigner(key_manager)
        card = AgentCard(name="Unsigned", url="https://example.com")
        result = signer.verify(card)
        assert not result.is_valid


class TestJWTAuth:
    def test_create_token(self, key_manager):
        key_manager.generate_key("auth-key")
        auth = JWTAuth(key_manager)
        
        token = auth.create_token(
            issuer="agent:001",
            audience="agent:002",
            task_id="task-123",
            key_id="auth-key",
        )
        assert isinstance(token, str)
        assert token.count(".") == 2
    
    def test_verify_token(self, key_manager):
        key_manager.generate_key("auth-key")
        auth = JWTAuth(key_manager)
        
        token = auth.create_token(
            issuer="agent:001",
            audience="agent:002",
            task_id="task-123",
            key_id="auth-key",
        )
        
        result = auth.verify(token)
        assert result.is_valid
        assert result.payload.iss == "agent:001"
        assert result.payload.sub == "task-123"
    
    def test_verify_expired_token(self, key_manager):
        key_manager.generate_key("auth-key")
        auth = JWTAuth(key_manager)
        
        token = auth.create_token(
            issuer="agent:001",
            audience="agent:002",
            task_id="task-123",
            key_id="auth-key",
            validity_seconds=-1,  # Already expired
        )
        
        result = auth.verify(token)
        assert not result.is_valid
        assert any("expired" in e.lower() for e in result.errors)
    
    def test_verify_wrong_audience(self, key_manager):
        key_manager.generate_key("auth-key")
        auth = JWTAuth(key_manager)
        
        token = auth.create_token(
            issuer="agent:001",
            audience="agent:002",
            task_id="task-123",
            key_id="auth-key",
        )
        
        result = auth.verify(token, expected_audience="agent:999")
        assert not result.is_valid


class TestTrustScore:
    def test_calculate_score(self, key_manager):
        key_manager.generate_key("trusted-key")
        
        calculator = TrustScoreCalculator(
            storage_dir=os.path.join(tempfile.mkdtemp(), "profiles")
        )
        
        card = AgentCard(
            name="Test Agent",
            url="https://test.example.com",
            description="A test agent",
            capabilities=["search"],
            provider={"name": "Test Co"},
            endpoints={"rpc": "https://test.example.com/rpc"},
        )
        
        from a2a_trust import VerificationResult
        verification = VerificationResult(is_valid=True, issuer="trusted-key", errors=[])
        
        profile = calculator.calculate(
            agent_id="https://test.example.com",
            card=card,
            verification=verification,
            trusted_keys=["trusted-key"],
        )
        
        assert profile.score > 0.5
        assert profile.trust_level in ["MODERATE", "GOOD", "EXCELLENT"]
    
    def test_untrusted_agent_lower_score(self, key_manager):
        calculator = TrustScoreCalculator(
            storage_dir=os.path.join(tempfile.mkdtemp(), "profiles")
        )
        
        card = AgentCard(name="Unknown", url="https://unknown.com")
        
        verification = VerificationResult(is_valid=False, issuer="unknown-key", errors=["bad sig"])
        
        profile = calculator.calculate(
            agent_id="https://unknown.com",
            card=card,
            verification=verification,
            trusted_keys=[],
        )
        
        assert profile.score < 0.5
