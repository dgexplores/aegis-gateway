# AEGIS — an inspectable gateway for AI applications

**Put tenant access, request screening, recognized-PII masking and audit records
between your application's backend and its AI provider.**

[![CI](https://github.com/dgexplores/aegis-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/dgexplores/aegis-gateway/actions/workflows/ci.yml)

[Live judge demo — Agent Action Firewall](https://aegis-gateway-free.onrender.com/action-firewall) ·
[Policy assistant](https://aegis-gateway-free.onrender.com/dashboard) ·
[Engineering showcase](https://aegis-gateway-free.onrender.com/showcase) ·
[API docs](https://aegis-gateway-free.onrender.com/docs) ·
[Engineering case study](docs/RECRUITER-CASE-STUDY.md) ·
[Watch the walkthrough](#watch-the-walkthrough)

## Watch the walkthrough

[![Watch the AEGIS walkthrough: use case, privacy check, refusal and integration](src/aegis/static/walkthrough/aegis-walkthrough-poster.png)](https://aegis-gateway-free.onrender.com/static/walkthrough/index.html)

**[Play the 2:21 walkthrough](https://aegis-gateway-free.onrender.com/static/walkthrough/index.html)** ·
[Download MP4](https://aegis-gateway-free.onrender.com/static/walkthrough/aegis-walkthrough.mp4) ·
[Captions (SRT)](src/aegis/static/walkthrough/aegis-walkthrough.srt) ·
[Script and storyboard](docs/VIDEO-WALKTHROUGH.md)

An edited draft using actual product captures, fictional data and synthetic
narration. It covers the company-policy use case, privacy masking, refused
requests, engineering evidence and backend integration. The public demo now uses Gemini 3.5 Flash-Lite for policy answers, with explicit
echo fallback. The recorded walkthrough does not establish broad model quality.

## What is it for?

A development or IT team is adding an internal AI assistant to a website, portal
or workflow. The application needs to identify callers, limit usage, handle
sensitive input, manage provider failures and explain request decisions.
AEGIS exposes those controls through one Python/FastAPI service.

**The example use case is a company policy assistant.** An employee asks about
leave or expenses. The company's backend sends the question to AEGIS, which
retrieves tenant-scoped policy context, screens and masks the messages, calls a
configured provider and records supported decisions. The console makes the
response and available evidence inspectable.

The gateway is the product. The fictional Northstar policy assistant is the
example application. AEGIS does not train or host a language model.

```mermaid
flowchart LR
    U[Employee / website / workflow] --> B[Your backend]
    B --> G[AEGIS: authenticate, limit, screen, mask]
    D[Tenant-scoped documents] --> G
    G --> P[Configured AI provider]
    P --> R[Restore response values]
    R --> B
    G --> A[Linked audit records]
```

## Try it in two minutes

1. Open the [console](https://aegis-gateway-free.onrender.com/dashboard).
2. Select **Vacation days** and inspect the retrieved source and provider label.
3. Select **Try privacy check**, then **Show details** to inspect the sanitized
   outbound message containing an alias for the fictional email.
4. Select **Try attack attempt** and inspect the refusal.
5. Open the [engineering showcase](https://aegis-gateway-free.onrender.com/showcase)
   for recorded payload, poisoned-document, failover and audit-tampering experiments.

**Public demo mode:** the console labels the provider used for each response.
The verified deployment uses Gemini 3.5 Flash-Lite. Echo fallback produces deterministic test output, not AI-generated
policy answers. The published demo key is public; use fictional data. Free hosting
can sleep and reset local state. Missing fictional policies reload at startup.

## Run a prepared local showcase

Requires Python 3.11 or newer. No external model, Redis or Postgres is needed
for the offline showcase.

```bash
git clone https://github.com/dgexplores/aegis-gateway.git
cd aegis-gateway
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
python scripts/showcase.py
```

Open the printed URL. The launcher generates a temporary credential and seeds
fictional policies in an isolated instance. It leaves your existing `.env` and
corpus alone. Stop it with Ctrl+C; temporary state is removed.

```bash
# Exercise retrieval, masking, refusal and actual provider identity over HTTP.
python scripts/showcase.py --check --report work/showcase-echo.json

# After securely exporting OPENAI_API_KEY, use an external provider.
python scripts/showcase.py --provider openai
```

The launcher also supports `--provider anthropic` and `--provider gmi`, using
the corresponding exported provider key. A configured provider can fail over
to echo: inspect the actual response provider. Real-model verification needs
`--provider openai --check` (or another selected provider) plus manual review
of the answer against its source. [Full setup and presenter guide](docs/SHOWCASE.md).

## Judge walkthrough (three minutes)

Before presenting, run the two independent evidence checks:

```bash
python scripts/showcase.py --check --report work/judge-showcase.json
python scripts/recruiter_demo.py --output-dir work/judge-evidence
python scripts/showcase.py
```

1. Open the printed dashboard and select Vacation days. Northstar's fictional
   policy grants 20 days annually. Expand Show details to inspect the retrieved
   source and serving provider.
2. Select Try privacy check and inspect the outbound email alias. Select Try
   attack attempt and inspect the refusal and absent outbound payload.
3. Open Admin, then Chain. Show the verified audit chain. Open the HTTP report
   to show a second tenant retrieved its own 15-day policy and received HTTP
   403 when it requested Northstar's audit records.
4. Open `work/judge-evidence/index.html` to show the deliberate provider failure
   followed by a successful fallback, and verification failure on an altered
   copy of the audit file.

The offline mode uses echo, so it demonstrates controls and retrieval without
model-generated answers. The failure experiment uses a recording provider and
an injected transport error. All people and policies are fictional. See the
[presenter guide](docs/SHOWCASE.md) for setup and real-provider limitations.

## Connect a website or workflow

Call AEGIS from your backend or a server-side HTTP workflow step. Keep scoped
AEGIS credentials and provider credentials out of browser code.

```bash
# AEGIS_BASE_URL and AEGIS_API_KEY refer to your own configured deployment.
curl --fail-with-body "$AEGIS_BASE_URL/v1/chat" \
  -H "Authorization: Bearer $AEGIS_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"messages":[{"role":"user","content":"Explain our leave policy."}]}'
```

`/v1/chat` does not retrieve documents. For a document assistant, ingest approved
policy text through `/v1/rag/ingest` and ask through `/v1/rag/query`.

| Application need | Endpoint | Required scope |
|---|---|---|
| Chat request and decision metadata | `POST /v1/chat` | `chat` |
| OpenAI-style non-streaming response envelope | `POST /v1/chat/completions` | `chat` |
| Native streaming chat | `POST /v1/chat/stream` | `chat` |
| Ingest or query tenant documents | `POST /v1/rag/ingest`, `POST /v1/rag/query` | `rag` |
| List tenant documents | `GET /v1/rag/documents` | `rag` |
| Operator controls and cross-tenant audit review | `/admin/*` | Appropriately scoped operator access |

OpenAI-style compatibility is limited: the `model` field does not select a
provider/model in this endpoint; server-side routing does. Its `stream=true`
option is rejected. [Working server-side examples and response handling](docs/INTEGRATION.md).

## What the engineering demonstrates

- One pipeline screens and redacts every message role, including retrieved context.
- Tenant-scoped retrieval, caches and reversible alias maps separate service state.
- Provider contracts, fallback handling, usage limits and operator controls are explicit.
- HMAC-signed linked audit records support verification of retained evidence.
- CI runs lint/type checks, a Python-version test matrix, dependency/secret checks,
  evaluation gates, integration checks and Docker validation.
- Delivery tooling builds container images. The public Render evaluation service
  deploys from `main`; the Kubernetes workflow renders deployment manifests and
  can run a configured staging smoke test. It does not itself apply those manifests
  to a company cluster.

Reproduce the experiments and verification:

```bash
make recruiter-evidence   # HTML + JSON; real pipeline with recording/failing providers
make verify              # full local verification gates
```

For an inspectable evaluation run, use `make eval-report`. It writes JSON and
standalone HTML with selected cases, retrieved context, response checks, actual
provider identity and run provenance. Compare runs by case id to find regressions
hidden by an unchanged average. [Evaluation guide](docs/EVALUATION.md) ·
[Contribution provenance](docs/PROVENANCE.md).

The last recorded suite completed with **533 passed, 5 skipped**. The skipped
checks require a live provider. Seven evidence fixtures inspect downstream
payloads, refusal side effects, poisoned retrieval, tenant state, failover and an
altered audit copy. These are scoped experiments, not a security or model-quality
score. [Current evidence and limits](STATUS.md).

## Readiness and important limits

| Ready to demonstrate | Requires deployment-specific verification |
|---|---|
| Public controls demo and recorded engineering evidence | Real-model answer quality, latency, availability and cost |
| HTTP APIs for a developer-led integration pilot | Company identity integration, private credentials and approved corpus |
| Docker, Compose, Render and Kubernetes configurations | Persistent storage, backup/restore, workload limits and operational ownership |

Pattern screening and PII recognition can miss inputs or refuse benign ones.
A retained HMAC-linked chain does not prove complete history, public-key
non-repudiation or compliance. Multi-replica state and audit reconciliation need
separate evaluation. The public demo is not a company production deployment.

[Production-readiness plan](docs/PRODUCTION-READINESS.md) ·
[Operations runbook](docs/RUNBOOK.md) · [Architecture](docs/ARCHITECTURE.md) ·
[Roadmap](ROADMAP.md) · [Security reporting](SECURITY.md)

## Repository map

| Location | Purpose |
|---|---|
| `src/aegis/api/`, `gateway.py` | HTTP boundary and request orchestration |
| `src/aegis/security/` | Authentication, screening, masking and audit verification |
| `src/aegis/providers/`, `rag/` | Provider contracts and tenant-scoped retrieval |
| `tests/`, `scripts/` | Regression tests, evidence runners and operational drills |
| `deploy/`, `render*.yaml`, `docker-compose.yml` | Deployment configurations |
| `docs/` | Integration, case study, walkthrough and design decisions |
| `docs/archive/` | Historical review; not a current assessment |

## Ownership and contribution

Portfolio owner: **Deepak Gangwar**. Developed and refined with AI assistance.
Contributions should be described through source history, reproducible checks and
implementation decisions the presenter can explain. MIT licensed; see [LICENSE](LICENSE).

See [CONTRIBUTING.md](CONTRIBUTING.md) for local checks and contribution guidance.

### Groq interview demonstration

Set `AEGIS_PROVIDERS=groq`, `AEGIS_GROQ_API_KEY` privately, and optionally `AEGIS_GROQ_MODEL` (default `llama-3.3-70b-versatile`). This uses Groq’s OpenAI-compatible API with a 25-second timeout. Requests use the gateway’s existing screening, masking, rate limits and token budget. The console reports `groq` for real model output; `echo` remains an explicit fallback, not an AI answer. Streaming uses the common buffered provider adapter.

The public deployment runs one worker with a shared demonstration tenant, four requests per minute and a 40,000-token daily allowance. Its counters are process-local and reset on restart; they are not a billing ceiling. The demo key has chat/retrieval scope only. Operator controls require a separate private admin credential. Free-tier audit and index persistence limitations still apply.

Gemini is also supported through its [documented OpenAI-compatible endpoint](https://ai.google.dev/gemini-api/docs/openai/): set `AEGIS_PROVIDERS=gemini`, `AEGIS_GEMINI_API_KEY` privately, and optionally `AEGIS_GEMINI_MODEL` (default `gemini-2.5-flash`). The adapter shares timeout, parsing and fallback behavior with Groq but keeps endpoint, key lookup and provider identity separate.

For the Gemini 2.5 demo, thinking is disabled using the documented `reasoning_effort=none` option, so the small output allowance is used for visible answers. The available account was verified with Flash; Flash-Lite returned a quota error and is not selected.

### Live verification on 27 October 2026

The public deployment passed a real cited policy answer (20 vacation days), fictional email masking and supported injection refusal. The public demo key receives 403 from administrator status. All 537 local tests and hosted CI passed; five optional live-provider tests remain separate from offline unit coverage. The seven controlled boundary experiments use recording/failing providers and do not measure general model quality.

The active runtime selects `AEGIS_GEMINI_MODEL=gemini-3.5-flash-lite`, already used successfully by the NeuroAgent demo. The account’s Gemini 2.5 Flash daily quota was exhausted during verification; requests to that model were stopped. Free hosting and provider quotas still affect availability.
