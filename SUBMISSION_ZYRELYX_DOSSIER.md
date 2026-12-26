# Zyrelyx Global AI Hackathon — Submission Dossier (`AegisFlow`)

> **Action Reminder Before Submitting on Devpost:** Please open `https://zyrelyx-global-ai-hackathon.devpost.com/rules` in your browser and confirm final eligibility, team size, and submission checklist details directly on Devpost prior to clicking Submit.

---

## 1. Devpost Submission Copy-Paste Pack

- **Project Name:** `AegisFlow — Autonomous Multi-Agent Security & Remediation OS`
- **Tagline (<= 140 chars):** `5-agent autonomous DevSecOps orchestrator with prompt-injection defense, HITL approval gates, deterministic patch verification & SHA-256 proofs.`
- **GitHub Repository:** `https://github.com/NGrey9/aegisflow-agent-os`
- **Live Zero-Key Interactive Demo (GitHub Pages):** `https://ngrey9.github.io/aegisflow-agent-os/` *(or local `npm start` → `http://127.0.0.1:8060`)*
- **Built With:** `node.js`, `javascript`, `web-crypto-api`, `server-sent-events`, `svg`, `html5`, `css3`, `openai-api`, `gemini-api`, `anthropic-api`, `openrouter`

### Inspiration
Engineering teams increasingly connect AI coding and ops agents to CI/CD pipelines, Kubernetes clusters, and production repositories — yet unguarded agents suffer from three critical production risks:
1. **Unverified hallucinated fixes** that leave security flaws open or break configs.
2. **Indirect prompt injection** hidden inside untrusted pull requests, YAML comments, or source files.
3. **Runaway tool loops & irreversible high-blast actions** without human oversight or cryptographic auditability.

### What It Does
**AegisFlow** is a zero-dependency autonomous 5-agent remediation control plane (`Supervisor → Forensics → Policy Guard → Patch Verifier → Auditor`) that detects real CWE/CIS violations across **GitHub Actions YAML**, **Kubernetes Deployments**, **Dockerfiles**, and **API handlers**, blocks adversarial prompt-injection payloads (`PI-01`..`PI-05`), pauses high blast-radius changes at an interactive **Human-in-the-Loop (HITL) Approval Gate**, synthesizes hardened diffs, **deterministically re-verifies every patch to `0` findings**, and seals a reproducible **SHA-256 execution receipt** + downloadable Markdown audit report.

### How We Built It
- **Shared Isomorphic 5-Agent Engine (`public/engine/`):** Runs identically inside Node.js (`POST /api/missions/stream` live SSE) and directly inside the browser (100% zero-key static GitHub Pages mode with zero 404 probes) using standard Web Crypto SHA-256.
- **Hardened BYOK Multi-Provider LLM Adapter (`server/llm_providers.mjs`):** Optional executive synthesis via OpenAI, Gemini, OpenRouter, or Anthropic protected by a strict 4-host HTTPS allowlist, `redirect: 'error'` (blocking 302 credential exfiltration), header-only Gemini auth, and redacted errors.
- **Zero-Trust HTTP/SSE Server (`server/http_server.mjs`):** Enforces strict plain-object `400` validation, `256 KiB` body cap returning clean `HTTP 413`, `realpathSync` path-traversal protection, and strict CSP/framing headers.

### Challenges We Ran Into
Ensuring that our automated patch synthesizer never re-triggers scanner heuristics (such as GitHub Actions safe `env:` variable binding vs unsafe shell interpolation) and verifying that HTTP `302` redirects can never silently forward BYOK API headers to untrusted hosts — both verified via automated live tests in `tests/aegisflow.test.mjs`.

### Accomplishments We're Proud Of
- **Zero external runtime dependencies** — clones and runs in under 2 seconds on Node 20+.
- **100% deterministic verification loop (`N → 0` violations)** across all 4 real-world incident presets plus arbitrary user-pasted artifacts in the Custom Mission Lab.
- **Real cryptographic auditability:** Every verified or quarantined mission produces a reproducible Web-Crypto SHA-256 execution proof and exportable `.md` audit report.

---

## 2. Under-3-Minute Demo Video Script (`2:35` target)

| Time | Screen / Action | Narration |
| :--- | :--- | :--- |
| `0:00 – 0:25` | **Mission Control (CI/CD Supply Chain preset)** | "Meet **AegisFlow** — an autonomous 5-agent security & supply-chain remediation OS. Right on load, AegisFlow audited a compromised GitHub Actions release pipeline, detected 5 real CWE violations, blocked an embedded prompt-injection payload, remediated the file to `0` findings, and sealed a SHA-256 proof." |
| `0:25 – 0:55` | **5-Agent DAG SVG + Waterfall + Unified Diff** | "Every run follows a strict 5-agent DAG: Supervisor sets loop/budget caps, Forensics runs deterministic static analysis, Policy Guard neutralizes prompt injections, Patch Verifier synthesizes the fix and re-scans to prove `5 → 0` violations, and Auditor seals the SHA-256 receipt." |
| `0:55 – 1:30` | **Toggle `Pause at HITL Gate` → Switch to `K8s Priv-Esc` → Click `Approve & Verify Patch`** | "For high blast-radius production manifests, enabling the Human-in-the-Loop gate pauses execution right at Policy Guard (`Blast Radius 100/100`). An operator inspects the CWE/CIS findings and either quarantines or approves — watching the DAG complete and verify `6 → 0` in milliseconds." |
| `1:30 – 2:05` | **Switch to `Custom Lab` → Click `Inject Adversarial Prompt` → Click `Run Autonomous Remediation`** | "In the Custom Lab, paste any Dockerfile, YAML, or API handler. Clicking *Inject Adversarial Prompt* inserts a live credential-exfiltration attack comment. Policy Guard immediately intercepts `PI-01`/`PI-02`, strips the hostile directive, and proves `0` residual issues." |
| `2:05 – 2:35` | **Switch to `BYOK & Guardrails` → Click `Export Audit .md` → Show `npm test` passing** | "AegisFlow works 100% zero-key out of the box, supports optional BYOK OpenAI/Gemini/OpenRouter/Anthropic synthesis with `redirect: 'error'` SSRF hardening, exports audit-ready Markdown reports, and ships with full automated security tests." |
