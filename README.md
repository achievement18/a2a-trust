# 🔐 a2a-trust

**Agent Card Signing, JWT Auth & Trust Scoring for A2A**

A trust layer for the Agent-to-Agent (A2A) protocol. Verify agent identities, sign capability claims, and calculate trust scores — all cryptographically.

## ✨ Features

- **Agent Card Signing** — RSA-sign agent metadata to prove authenticity
- **JWT Authentication** — Token-based agent-to-agent authentication
- **Trust Scoring** — Compute trust scores from multiple factors (signature, history, endorsements)
- **Middleware** — Drop-in authentication middleware for A2A servers

## 🚀 Quick Start

```bash
pip install a2a-trust
pip install a2a-trust[crypto]  # With RSA support
```

### 1. Generate Keys

```python
from a2a_trust import KeyManager

km = KeyManager("~/.a2a-trust/keys")
km.generate_key("my-agent", validity_days=365)
```

### 2. Sign an Agent Card

```python
from a2a_trust import CardSigner, AgentCard

signer = CardSigner(km)

card = AgentCard(
    name="Research Agent",
    url="https://agent.example.com/card",
    capabilities=["search", "summarize"],
)

signed_card = signer.sign(card, key_id="my-agent")
```

### 3. Verify a Card

```python
result = signer.verify(signed_card)
if result.is_valid:
    print(f"Verified! Issuer: {result.issuer}")
```

### 4. JWT Authentication

```python
from a2a_trust import JWTAuth

auth = JWTAuth(km)

# Create token
token = auth.create_token(
    issuer="agent:research-001",
    audience="agent:summarizer-001",
    task_id="task-123",
    key_id="my-agent",
)

# Verify token
result = auth.verify(token)
print(f"Authenticated: {result.payload.iss}")
```

### 5. Trust Scoring

```python
from a2a_trust import TrustScoreCalculator

calc = TrustScoreCalculator()
profile = calc.calculate(
    agent_id="https://agent.example.com",
    card=signed_card,
    verification=result,
    trusted_keys=["my-agent"],
)

print(f"Trust: {profile.score:.2f} ({profile.trust_level})")
```

## 🔒 Trust Factors

| Factor | Weight | Description |
|--------|--------|-------------|
| `signature_valid` | 35% | Card has valid RSA signature |
| `key_trusted` | 25% | Signing key is in trust list |
| `card_complete` | 15% | Card has all required fields |
| `capabilities_match` | 10% | Claimed caps match observed |
| `uptime` | 10% | Historical availability |
| `endorsements` | 5% | Third-party endorsements |

## 🏗️ Architecture

```
┌─────────────────────────────────────────┐
│           A2A Message                   │
│  {                                      │
│    "params": {                          │
│      "metadata": {                      │
│        "authorization": "Bearer eyJ..." │ ◄── JWT token
│      }                                  │
│    }                                    │
│  }                                      │
└──────────────────┬──────────────────────┘
                   │
                   ▼
┌──────────────────────────────────────────┐
│          A2ATrustMiddleware              │
│  1. Extract & verify JWT                 │
│  2. Check agent trust score              │
│  3. Return AuthContext                   │
└──────────────────────────────────────────┘
                   │
                   ▼
┌──────────────────────────────────────────┐
│          Trust Score Pipeline            │
│  signature_valid → key_trusted →         │
│  card_complete → uptime → endorsements   │
└──────────────────────────────────────────┘
```

## 📄 License

MIT
