# SecAgent

**SecAgent** is an interactive AI Agent CLI for **Authorized Pentesting & Bug Bounty Assessments**. It combines a provider-agnostic ReAct agent (`LiteLLM`) with deterministic **Programmatic Scope Gate** validation (`scope.yaml`), **Tiered Human-in-the-Loop (HITL) Approval**, **Hybrid Docker/Local Execution**, and **SQLite + Markdown/JSON Reporting**.

## Key Features

- **Programmatic Scope Gate (`scope.yaml`)**: Deterministically validates domains, wildcards (`*.example.com`), URLs, IPs, and CIDRs before any command executes. Out-of-scope rules always override in-scope rules (`deny-override`).
- **Tiered HITL Approval**:
  - **Tier 0 (Passive / Read-Only)**: `dig`, `whois`, `subfinder`, `httpx`, read-only `curl` — auto-executed when in scope (unless `--strict-approval` is enabled).
  - **Tier 1 (Active Scanning)**: `nmap`, `nuclei`, `ffuf`, mutating `curl` — requires explicit operator confirmation (`[y/N/edit]`).
  - **Tier 2 (Custom Shell)**: `run_shell` — always requires explicit confirmation and re-validates scope if edited.
- **Hybrid Execution Engine**: Runs commands inside an isolated Docker sandbox (`secagent-sandbox:latest`) by default, with seamless fallback to `--executor local`.
- **Token-Efficient Artifacts & Audit Trail**: Full raw command output is saved to `engagements/<name>/artifacts/`, while compact summaries are returned to the LLM and every action is audited in SQLite (`session.db`).
- **Provider-Agnostic LLM (`LiteLLM`)**: Works with Google Gemini (default), OpenAI, Anthropic Claude, OpenRouter, and local Ollama.

## Quickstart

```bash
# 1. Install in editable mode
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 2. Configure your LLM API key
cp .env.example .env
# Edit .env and set GEMINI_API_KEY (or OPENAI_API_KEY / ANTHROPIC_API_KEY / OLLAMA_API_BASE)

# 3. (Optional) Build the isolated Docker pentest sandbox
docker build -t secagent-sandbox:latest .

# 4. Initialize an engagement
SecAgent init acme-bounty --domain "*.acme.example.com" --exclude "payments.acme.example.com"

# 5. Verify scope deterministically
SecAgent check acme-bounty api.acme.example.com
SecAgent check acme-bounty payments.acme.example.com

# 6. Start the interactive AI agent
SecAgent run acme-bounty

# 7. Resume a previous session or export reports
SecAgent resume acme-bounty
SecAgent report acme-bounty
```

## Running Tests

```bash
pytest -v
```
