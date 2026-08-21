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
