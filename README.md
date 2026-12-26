# AegisFlow — Autonomous Multi-Agent Security & Supply-Chain Remediation OS

> **Built for the Zyrelyx Global AI Hackathon (Dec 2026)** · **Zero External Dependencies** · **Dual-Mode (Live Node SSE Server + 100% Static Browser Sandbox)** · **MIT License**

**AegisFlow** is an autonomous 5-agent incident & supply-chain remediation control plane that ingests untrusted DevOps/application artifacts (GitHub Actions workflows, Kubernetes manifests, Dockerfiles, and API handlers), defends against embedded prompt-injection attacks, pauses for Human-in-the-Loop (HITL) approval on high blast-radius changes, synthesizes hardened patches, **deterministically re-verifies every patch to `0` remaining violations**, and seals a canonical **Web Crypto SHA-256 execution proof**.

---

## Why AegisFlow?

Most agentic security prototypes either hallucinate unverified diffs, fall victim to prompt-injection payloads hidden inside untrusted source comments, or run unbounded tool loops without human guardrails.

**AegisFlow solves all four failure modes by design:**

1. **Strict 5-Agent Execution DAG:**
   - **01 · Supervisor** — Classifies artifact type (`github_actions`, `kubernetes`, `dockerfile`, `api_code`), sets hard `maxSteps` and `budgetUsd` circuit breakers, and routes execution.
   - **02 · Forensics Agent** — Executes line-accurate deterministic CWE/CIS analyzers (`scan_github_actions`, `scan_kubernetes`, `scan_dockerfile`, `scan_api_code`).
   - **03 · Policy & Guardrail Agent** — Runs `scan_prompt_injection` (`PI-01`..`PI-05`), calculates blast radius (`0–100`), strips adversarial directives from the control channel, and enforces the interactive **HITL Approval Gate** (`AWAITING_APPROVAL` → `Approve & Verify Patch` or `Reject & Quarantine`).
   - **04 · Patch & Sandbox Verifier** — Synthesizes targeted minimal remediations AND re-runs **both** the static analyzer and prompt-injection scanner on the patched output to prove **`N → 0` violations**.
   - **05 · Cryptographic Auditor** — Seals input hash, patched hash, exact line-level before/after findings, and neutralized injection IDs into a reproducible **64-hex SHA-256 execution receipt** plus a 1-click Markdown audit report.

2. **Zero-Key Instant Usability + Hardened Live BYOK Multi-Provider LLMs:**
   - Works **100% live out of the box with zero API keys** on both `http://127.0.0.1:8060` and static GitHub Pages (`0` broken `/api/*` requests).
   - Optionally connects to **OpenAI**, **Google Gemini**, **OpenRouter**, or **Anthropic** (via server `.env` or volatile in-memory `x-byok-key` header) to generate concise executive incident briefs — protected by an HTTPS 4-host allowlist, `redirect: 'error'` (prevents HTTP 302 API-key exfiltration), header-only Gemini auth (`x-goog-api-key`), and redacted upstream errors.

---

## Quick Start (Zero Dependencies · Node >= 20)

```bash
git clone https://github.com/NGrey9/aegisflow-agent-os.git
cd aegisflow-agent-os
npm test       # Runs full unit, security, SSE, 302-redirect-guard, 400/413, and traversal suite
npm start      # Starts live SSE control plane at http://127.0.0.1:8060
```

### Optional Live BYOK Environment Variables
Copy `.env.example` and export any provider key before running `npm start`:
- `OPENAI_API_KEY` (`api.openai.com`)
- `GEMINI_API_KEY` (`generativelanguage.googleapis.com`, header auth)
- `OPENROUTER_API_KEY` (`openrouter.ai`)
- `ANTHROPIC_API_KEY` (`api.anthropic.com`)

---

## API Surface (`server/http_server.mjs`)

| Method & Route | Description |
| :--- | :--- |
| `GET /api/health` | Service status, active agent count, and boolean-only BYOK provider availability |
| `GET /api/presets` | Built-in incident presets (`CI/CD`, `Kubernetes`, `Dockerfile`, `API SQLi/RCE`) & DAG spec |
| `GET /api/providers` | Outbound HTTPS allowlist & default model metadata |
| `POST /api/missions/run` | Executes the 5-agent remediation pipeline (`200` JSON or `422` on circuit breaker) |
| `POST /api/missions/stream` | Real **Server-Sent Events (`text/event-stream`)** streaming `agent_state`, `step`, `hitl_gate`, `result`, and `complete` |
| `POST /api/missions/export` | Returns downloadable audit-ready `text/markdown` incident remediation report |

---

## Security & Reliability Invariants Tested (`tests/aegisflow.test.mjs`)

- **All 4 presets remediate deterministically to `0` findings** with reproducible 64-hex SHA-256 receipts.
- **Prompt-injection neutralization (`PI-01`..`PI-05`)** across hostile comments & payloads.
- **Interactive HITL lifecycle:** `AWAITING_APPROVAL` → `VERIFIED` (`approve`) or `QUARANTINED` (`reject`).
- **Loop (`maxSteps`) & Budget (`budgetUsd`) circuit breakers** returning structured `HTTP 422`.
- **Outbound BYOK SSRF & 302-redirect credential-leak guard** verified against a live local redirect sink (`redirect: 'error'`, zero key echo, zero query-string key).
- **HTTP server hardening:** strict plain-object `400` validation, clean `HTTP 413` above `256 KiB` without `ECONNRESET`, `realpathSync` path-traversal blocking, strict `CSP` / `X-Frame-Options: DENY`, and repository hygiene check.

---

## Architecture

```text
hackathon-zyrelyx-aegisflow/
├── public/
│   ├── index.html               # 3-view war room (Mission Control · Custom Lab · BYOK & Guardrails)
│   ├── styles.css               # Obsidian Zero-Trust design system (responsive 1440px & 390px)
│   ├── engine/
│   │   ├── analyzers.mjs        # 5 real static & prompt-injection tools + patch synthesizer + diff
│   │   ├── orchestrator.mjs     # 5-agent DAG engine, HITL state machine, circuit breakers, SHA-256
│   │   └── presets.mjs          # 4 production-grade security incident scenarios
│   └── js/
│       ├── visuals.mjs          # 5-agent DAG SVG, radial blast-radius gauge, escaped diff renderer
│       └── app.mjs              # Dual-mode controller (Live SSE on loopback · zero-404 on static)
├── server/
│   ├── llm_providers.mjs        # Hardened BYOK adapter (HTTPS allowlist, redirect:'error', redaction)
│   └── http_server.mjs          # Zero-dep HTTP + SSE server with 400/413/CSP/traversal guards
└── tests/
    └── aegisflow.test.mjs       # Automated end-to-end, security, and hygiene test suite
```

## License

MIT © 2026 Thanh Nhan Nguyen (`NhanNT Studio`)
