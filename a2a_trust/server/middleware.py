"""
A2A Trust Middleware — Authentication and verification for A2A messages.

Provides middleware that can be integrated with any A2A server to:
- Verify incoming JWT tokens
- Validate Agent Card signatures
- Check trust scores before processing requests
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from ..core.jwt_auth import JWTAuth, TokenVerificationResult
from ..core.card_signer import CardSigner, VerificationResult
from ..core.trust_score import TrustScoreCalculator


@dataclass
class AuthContext:
    """Authentication context extracted from a request."""
    is_authenticated: bool
    agent_id: Optional[str]          # Authenticated agent ID
    task_id: Optional[str]           # Associated task
    capabilities: List[str]          # Granted capabilities
    token_result: Optional[TokenVerificationResult]
    errors: List[str]


class A2ATrustMiddleware:
    """
    Middleware for A2A message authentication and trust verification.
    
    Usage:
        middleware = A2ATrustMiddleware(
            jwt_auth=jwt_auth,
            card_signer=card_signer,
            trust_calculator=trust_calculator,
            min_trust_score=0.5,
        )
        
        # In your A2A request handler:
        auth_ctx = middleware.authenticate(request_message)
        if not auth_ctx.is_authenticated:
            return error_response(auth_ctx.errors)
    """
    
    def __init__(
        self,
        jwt_auth: JWTAuth,
        card_signer: Optional[CardSigner] = None,
        trust_calculator: Optional[TrustScoreCalculator] = None,
        min_trust_score: float = 0.0,
        require_authentication: bool = True,
    ):
        self.jwt_auth = jwt_auth
        self.card_signer = card_signer
        self.trust_calculator = trust_calculator
        self.min_trust_score = min_trust_score
        self.require_authentication = require_authentication
        self.trusted_keys: Dict[str, str] = {}
    
    def add_trusted_key(self, key_id: str, public_pem: str):
        """Add a trusted public key."""
        self.trusted_keys[key_id] = public_pem
    
    def authenticate(
        self,
        message: Dict[str, Any],
        expected_audience: Optional[str] = None,
    ) -> AuthContext:
        """
        Authenticate an A2A message.
        
        Extracts and validates JWT token from message metadata.
        
        Args:
            message: A2A JSON-RPC message
            expected_audience: Expected audience for the token
        
        Returns:
            AuthContext with authentication result
        """
        errors = []
        
        # Extract token from metadata
        metadata = message.get("params", {}).get("metadata", {})
        auth_header = metadata.get("authorization", "")
        
        if not auth_header.startswith("Bearer "):
            if self.require_authentication:
                return AuthContext(
                    is_authenticated=False,
                    agent_id=None,
                    task_id=None,
                    capabilities=[],
                    token_result=None,
                    errors=["Missing or invalid authorization header"],
                )
            else:
                return AuthContext(
                    is_authenticated=True,
                    agent_id="anonymous",
                    task_id=metadata.get("task_id"),
                    capabilities=[],
                    token_result=None,
                    errors=[],
                )
        
        token = auth_header[7:]  # Remove "Bearer " prefix
        
        # Verify JWT
        result = self.jwt_auth.verify(
            token,
            expected_audience=expected_audience,
            trusted_keys=self.trusted_keys if self.trusted_keys else None,
        )
        
        if not result.is_valid:
            return AuthContext(
                is_authenticated=False,
                agent_id=result.payload.iss if result.payload else None,
                task_id=result.payload.sub if result.payload else None,
                capabilities=[],
                token_result=result,
                errors=result.errors,
            )
        
        # Check trust score if calculator is configured
        if self.trust_calculator and result.payload:
            profile = self.trust_calculator.get_profile(result.payload.iss)
            if profile and profile.score < self.min_trust_score:
                return AuthContext(
                    is_authenticated=False,
                    agent_id=result.payload.iss,
                    task_id=result.payload.sub,
                    capabilities=result.payload.capabilities,
                    token_result=result,
                    errors=[f"Trust score too low: {profile.score:.2f} < {self.min_trust_score}"],
                )
        
        return AuthContext(
            is_authenticated=True,
            agent_id=result.payload.iss,
            task_id=result.payload.sub,
            capabilities=result.payload.capabilities,
            token_result=result,
            errors=[],
        )
    
    def create_auth_header(
        self,
        issuer: str,
        audience: str,
        task_id: str,
        key_id: str,
        capabilities: Optional[List[str]] = None,
    ) -> Dict[str, str]:
        """
        Create authorization header for outgoing A2A messages.
        
        Returns:
            Dict to be added to message metadata
        """
        token = self.jwt_auth.create_token(
            issuer=issuer,
            audience=audience,
            task_id=task_id,
            key_id=key_id,
            capabilities=capabilities,
        )
        
        return {"authorization": f"Bearer {token}"}


def auth_required(middleware: A2ATrustMiddleware):
    """
    Decorator for A2A handlers that require authentication.
    
    Usage:
        @auth_required(middleware)
        def handle_message(self, message, auth_ctx):
            # auth_ctx is guaranteed to be authenticated
            print(f"Authenticated as: {auth_ctx.agent_id}")
    """
    def decorator(func: Callable) -> Callable:
        def wrapper(self, message: Dict[str, Any], *args, **kwargs):
            auth_ctx = middleware.authenticate(message)
            if not auth_ctx.is_authenticated:
                return {
                    "jsonrpc": "2.0",
                    "error": {
                        "code": -32001,
                        "message": "Authentication required",
                        "data": {"errors": auth_ctx.errors},
                    },
                }
            return func(self, message, auth_ctx=auth_ctx, *args, **kwargs)
        return wrapper
    return decorator
