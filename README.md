# DataSentinel

**Real-Time Privacy Intelligence, Compliance & Remediation Platform**  
MIT India Hackathon 2026 · Problem Statement #11 · DPDPA 2023

> DataSentinel turns privacy compliance from an unpredictable legal risk into a measurable, real-time engineering metric.

NovaBharat Digital Pvt. Ltd. is the fictional multi-service fiduciary the live demo is wired to:

| Service | Role | Purpose |
|---|---|---|
| **KartSetu** | OrderService | `ORDER_DELIVERY` |
| **Nivaas** | UserService | `ACCOUNT_MANAGEMENT` |
| **PaySetu KYC** | KYCService | `KYC_VERIFICATION` |
| **Sahayak** | SupportBot (Shadow-AI) | `CUSTOMER_SUPPORT` |

## Closed loop

```
DETECT → TRACE → EXPLAIN → REMEDIATE → VERIFY
```

1. **Detect** — in-flight Auto-Heal proxy (Verhoeff Aadhaar, PAN grammar, UPI/mobile/email/card, biometrics).
2. **Trace** — NetworkX lineage graph, hot-path on the Command Center.
3. **Explain** — deterministic Privacy Risk Score + ₹ crore exposure + DPDPA translator (optional OpenAI).
4. **Remediate** — FPE redaction, 1-click GitHub PR, AES-256-GCM crypto-shred, DPBI PDF.
5. **Verify** — synthetic Aadhaar probe + SHA-256 Proof-of-Erasure certificate.

Raw PII is **never** written to DataSentinel storage. Audit rows hold SHA-256, last-4, field path, violation codes, risk, lineage.

## Foreign data principals & purpose pipeline

A foreign user has no Aadhaar/PAN/UPI — the detector now catches their identifiers
with the same zero-I/O rules, and every finding carries a jurisdiction tag:

| Identifier | Jurisdiction | Validation |
|---|---|---|
| Aadhaar / PAN / UPI / Voter / GSTIN / IFSC / +91 mobile | `IN` | Verhoeff / grammar |
| SSN, ITIN | `US` | area/group/serial ranges |
| National Insurance number | `UK` | gov.uk pattern + prefix exclusions |
| SIN | `CA` | Luhn, 9-digit |
| Foreign passport (2-letter + 7-digit series) | `FOREIGN` | shape |
| E.164 international phone (`+44`, `+1`, `+61` …) | per CC | 7–13 digits |
| Driver's license / national ID (field-driven) | `FOREIGN` | shape |

Policies treat them like any confidential ID: **PaySetu KYC** allows passport /
national ID (the legitimate alternative for foreign nationals); KartSetu, Nivaas
and Sahayak block SSN / NINO / SIN / passport / national ID outright.

**Purpose Registry** (`engine/purpose_registry.py`) is the collection→storage→use
pipeline for *"data is only used for the purpose it was taken for"* (DPDPA §6):

1. Every confidential identifier is bound at collection to its purpose + storage
   destination (SHA-256 + last-4 only; raw never stored).
2. Legitimate collections are pre-seeded (Aadhaar/PAN → `KYC_VERIFICATION`).
3. Any later request that processes the same identifier (same principal) for a
   purpose it was never bound to raises **`PURPOSE_REUSE`** — alert-only, so the
   SOC remediates. Drift events land on the incident, the Sweep page's Purpose
   Registry panel, and the reuse-drift log.

```bash
# demo the foreign + purpose pipeline from the terminal
curl -s -X POST localhost:8000/api/proxy/paysetu_kyc/api/v1/kyc \
  -H 'Content-Type: application/json' -H 'X-Purpose: KYC_VERIFICATION' -H 'X-Principal-Id: DP-EMMA-0001' \
  -d '{"customer_name":"Emma Watson","ssn_number":"123-45-6789"}'
curl -s -X POST localhost:8000/api/proxy/nivaas/api/v1/users \
  -H 'Content-Type: application/json' -H 'X-Purpose: MARKETING' -H 'X-Principal-Id: DP-EMMA-0001' \
  -d '{"ssn_number":"123-45-6789"}'      # → PURPOSE_REUSE · SSN bound to KYC_VERIFICATION
curl -s localhost:8000/api/purpose        # registry + drift log
```

## API Behavior Verifier — proving the API only did what it was called for

The request gate proves the *caller* only sent what the purpose allows. The
**API Behavior Verifier** (`engine/behavior_verifier.py`, page **API VERIFY**)
proves the *downstream* only did what it was called for. Three gates:

| Gate | Check | Violation code |
|---|---|---|
| Response | fields the api_contract doesn't allow for this purpose | `RESPONSE_FIELD_DRIFT` |
| Response | raw PII returned that the purpose may not disclose | `RESPONSE_PII_LEAK` |
| Side-effect | response references a host outside the outbound allowlist | `UNEXPECTED_THIRD_PARTY` |
| Purpose | response header (`x-purpose`) declares a different purpose | `PURPOSE_MISMATCH_RESPONSE` |

Each policy declares an `api_contract` (response_allowed_fields + behavior_enforce).
Enforcement ladder when the API misbehaved:

1. **ALERT_SOC** — incident opened (always).
2. **REDACTED_RESPONSE** — auto-heal ON (or policy `redact`): leaked PII is masked
   in the response before it reaches the caller.
3. **QUARANTINED** — policy `block`: HTTP 403, the drifting response is never returned.

```bash
# live proxy: the mock downstream misbehaves on demand
curl -s -X POST localhost:8000/api/proxy/kartsetu/api/v1/order \
  -H 'Content-Type: application/json' -H 'X-Purpose: ORDER_DELIVERY' \
  -H 'X-Behavior-Drift: field_drift' -d '{"order_id":"ORD-1"}'   # → RESPONSE_FIELD_DRIFT
curl -s localhost:8000/api/behavior      # contracts + verdict log + stats
```

## Temp Data Lifecycle — short-lived data must not outlive its purpose

DPDPA §8(7) erasure: data needed only briefly (OTP, password-reset token,
session, temporary location, search history, cart, verification documents)
is bound to a **TTL at collection**, auto-expires, and is **purged with proof**
(page **TEMP TTL**):

| Type | Default TTL | Note |
|---|---|---|
| OTP | 5 min | verify, then expire |
| Password reset token | 15 min | expire after use |
| Session data | 24 h | only while logged in |
| Temporary location | 1 h | one-time service |
| Search history | 7 d | temporarily useful |
| Cart / session info | 30 d | expire after a period |
| Verification documents | 90 d | only as long as legally needed |

Pipeline: **DETECT** (field-hint: `otp_code`, `reset_token`, `session_id`,
`search_history`, `verification_doc`…) → **REGISTER** (TTL bound, SHA-256 +
last-4 only) → **SWEEP** (expiry clock auto-deletes; proofs) → **PURGE**
(SOC button) → **VERIFY** (zero leftover). Reusing an expired / purged value
raises **`TEMP_DATA_EXPIRED`** (CRITICAL for OTP/reset tokens). Per-service TTL
overrides live in each policy YAML under `temp_data:`. Chaos buttons: OTP
stored past TTL, session kept 3 days, search history never purged, verification
doc held 400 days.

```bash
curl -s localhost:8000/api/temp             # items + proofs + TTL policies
curl -s -X POST localhost:8000/api/temp/purge -H 'Content-Type: application/json' -d '{}'
curl -s -X POST localhost:8000/api/temp/verify -H 'Content-Type: application/json' -d '{}'
```

## Quick start (zero ops)

Two processes. No Redis, no Postgres, no cloud keys.

```bash
# backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m uvicorn proxy.main:app --host 0.0.0.0 --port 8000
# or: ./start.sh

# frontend (another terminal)
cd frontend && npm install && npm run dev
```

Open the Next.js URL. `/api/*` is rewritten to the FastAPI process.

Optional:

```
OPENAI_API_KEY=…          # copilot uses the model; otherwise the playbook answers
GITHUB_TOKEN=…            # otherwise a faithful PR preview is rendered
```

```bash
python3 -m unittest tests.test_core -v
```

## 3-minute demo

1. **0:00** MACRO view. Posture ~98/100, ₹0 Cr, Auto-Heal **OFF**, green lineage.
2. **0:45** Chaos → **Aadhaar leak on checkout**. Ticker goes crimson, posture collapses, ₹ crore meter jumps, KartSetu → Postgres path pulses.
3. **1:30** INSPECTOR. Copilot translates to DPDPA Section 6 / 8(5). Payload pane shows last-4 only.
4. **2:15** REMEDIATION. Arm Auto-Heal. Re-inject the leak — `HEALED`, FPE token forwarded. Open GitHub PR. Export DPBI PDF. Optional: crypto-shred Priya Sharma, download the proof, watch decrypt return `KEY_DESTROYED`.

Other chaos buttons: Shadow-AI → OpenAI, PAN purpose-drift, retention overrun, UPI → Mixpanel, biometric on commerce, debug log dump.

## Architecture

```
Chaos UI / live traffic
        │
        ▼
 Auto-Heal reverse proxy   ≤ 2 ms, zero I/O
   Verhoeff · regex · FPE
        │
        ├─► in-memory event bus (SSE)
        ├─► Policy-as-Code (YAML)
        ├─► Risk engine → ₹ exposure
        ├─► Lineage (NetworkX)
        ├─► KMS (AES-256-GCM per principal)
        └─► Command Center (Next.js)
```

Policy lives in `policies/*.yaml`. Example: KartSetu forbids `aadhaar_number` / `pan_number` on `/api/v1/order`.

## Risk formula

```
score = 0.30·severity + 0.25·PII sensitivity + 0.15·exposure scope
      + 0.10·purpose mismatch + 0.10·retention
      + 0.05·frequency + 0.05·location
```

| Score | Tier | ₹ band (DPDPA) |
|---|---|---|
| 0–25 | Low | ₹0 – 50 Lakh |
| 26–50 | Medium | ₹50 Lakh – 5 Cr |
| 51–75 | High | ₹5 – 150 Cr |
| 76–100 | Critical | ₹150 – 250 Cr |

Auto-Heal intercepts drop residual exposure to a procedural remainder — the producer still emitted plaintext, but the blast radius is zero.

## Repo map

```
proxy/                 FastAPI app, Verhoeff, FPE, fast-path middleware
engine/                bus, policy, risk, lineage, KMS, SQLite audit
ai_copilot/            DPDPA translator, GitHub bot, DPBI / erasure PDFs
policies/              YAML purpose contracts
data_simulators/       chaos + background traffic (NovaBharat)
frontend/              Next.js Command Center
tests/                 Verhoeff, FPE invertibility, detector, risk bands
```

## Judges' notes

- **Not SonarQube.** Static scanners run at build. This evaluates live API bodies, logs, and outbound LLM calls, and can still stop the bytes.
- **Latency.** Fast path does no I/O. Every incident carries a measured `latency_us` plus a step budget.
- **Immutable logs.** Crypto-shredding deletes `K_user`. Ciphertext in WAL / S3 / CloudWatch becomes unreadable.
- **The LLM does not decide.** Python rules decide. The model, if present, only explains.
- **Zero-knowledge.** No raw Aadhaar/PAN in SQLite. Dashboard shows last-4 and FPE tokens.

## License

Built for MIT India Hackathon 2026. Demo data is synthetic.
