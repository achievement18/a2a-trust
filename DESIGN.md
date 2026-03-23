# A2A Trust & Auth Protocol — 技术方案

## 项目名称
**a2a-trust** — Agent Card Signing, JWT Auth & Trust Scoring for A2A

## 核心问题

A2A 协议中，Agent Card（Agent 元数据）是**自声明**的：
- 任何 Agent 都可以声称自己是 "GPT-4 级别"
- 没有机制验证 Agent 的能力声明是否真实
- 没有可信的 Agent 身份认证机制

## 解决方案

### 1. Agent Card 签名验证

Agent Card 使用发布者的私钥签名，验证者使用公钥验证：

```json
{
  "name": "Research Agent",
  "url": "https://agent.example.com",
  "capabilities": ["search", "summarize"],
  "signature": {
    "algorithm": "RS256",
    "key_id": "key-2026-03",
    "value": "base64-signature..."
  }
}
```

### 2. JWT Agent 身份认证

Agent 间通信使用 JWT 令牌：

```json
{
  "header": { "alg": "RS256", "typ": "JWT", "kid": "key-2026-03" },
  "payload": {
    "iss": "agent:research-001",
    "sub": "task:abc123",
    "aud": "agent:summarizer-001",
    "exp": 1774255000,
    "capabilities": ["search"]
  }
}
```

### 3. 可信度评分

基于以下因素计算 Agent 可信度：
- 卡片签名有效性
- 签名密钥是否在信任列表
- Agent 运行时长 / 历史任务完成率
- 第三方背书（可选）

## 目录结构

```
a2a-trust/
├── README.md
├── pyproject.toml
├── a2a_trust/
│   ├── __init__.py
│   ├── core/
│   │   ├── card_signer.py      # Agent Card 签名/验签
│   │   ├── jwt_auth.py         # JWT 令牌生成/验证
│   │   ├── trust_score.py      # 可信度评分
│   │   └── key_manager.py      # 密钥管理
│   └── server/
│       ├── middleware.py        # 认证中间件
│       ├── web.py              # 信任仪表板
│       └── templates/          # 信任管理 UI
├── examples/
└── tests/
```
