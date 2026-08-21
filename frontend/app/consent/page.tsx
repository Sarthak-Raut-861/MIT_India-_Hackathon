"use client";

import { HudPanel } from "@/components/HudPanel";
import { useSentinel } from "@/lib/store";

const PURPOSES = [
  { id: "kyc", label: "KYC verification", hint: "Section 6 specified purpose" },
  { id: "fulfilment", label: "Order fulfilment", hint: "KartSetu delivery" },
  { id: "marketing", label: "Marketing / ads", hint: "Revoke to force purpose-drift" },
  { id: "analytics", label: "Product analytics", hint: "Default off" },
  { id: "llm", label: "Shadow-AI / LLM", hint: "Must stay off" },
];

export default function ConsentPage() {
  const { principals, inject, refresh } = useSentinel();

  async function toggle(pid: string, purpose: string, granted: boolean) {
    await fetch("/api/consent", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ principal_id: pid, purpose, granted }),
    });
    await refresh();
  }

  return (
    <div className="grid min-h-full grid-cols-12 gap-3 pb-8">
      <HudPanel
        kicker="Data principal rights"
        title="End-user consent portal"
        className="col-span-12 lg:col-span-8"
      >
        <p className="mb-4 max-w-3xl text-[12px] leading-relaxed text-mute">
          DPDPA Section 6: consent must be withdrawable as easily as it was given. Flip marketing off
          for a principal, then inject <span className="text-teal">PAN purpose drift</span> — DataSentinel
          treats the request as PURPOSE_DRIFT because the Data Principal revoked that purpose.
        </p>
        <div className="space-y-4">
          {principals.map((p) => (
            <div key={p.id} className="border border-teal/15 bg-black/30 p-3">
              <div className="mb-2 flex items-baseline justify-between">
                <div>
                  <div className="text-sm font-medium">{p.name}</div>
                  <div className="kicker">{p.id} · {p.city} · KMS {p.kms.status}</div>
                </div>
                <button
                  className="border border-crimson/40 px-2 py-1 font-mono text-[10px] tracking-widest text-crimson"
                  onClick={() => inject("pan_purpose_drift")}
                >
                  TEST DRIFT
                </button>
              </div>
              <div className="grid grid-cols-5 gap-2">
                {PURPOSES.map((u) => {
                  const on = !!p.consent?.[u.id];
                  return (
                    <button
                      key={u.id}
                      onClick={() => toggle(p.id, u.id, !on)}
                      className="border px-2 py-2 text-left"
                      style={{
                        borderColor: on ? "rgba(0,245,212,0.45)" : "rgba(255,45,85,0.35)",
                        background: on ? "rgba(0,245,212,0.06)" : "rgba(255,45,85,0.06)",
                      }}
                    >
                      <div className="kicker">{on ? "GRANTED" : "REVOKED"}</div>
                      <div className="text-[12px]">{u.label}</div>
                      <div className="text-[10px] text-mute">{u.hint}</div>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      </HudPanel>
      <HudPanel kicker="Section 6" title="Why this screen exists" className="col-span-12 lg:col-span-4">
        <div className="space-y-3 text-[12px] leading-relaxed text-ice/90">
          <p>
            Most “privacy portals” are brochureware. This one is wired into Policy-as-Code: a revoked
            purpose is a live signal on the next packet.
          </p>
          <p>
            Combined with crypto-shredding on the Remediation bay, a Data Principal can exercise access,
            withdraw consent, and demand erasure — and the fiduciary can prove it.
          </p>
          <p className="text-mute">
            Identifiers shown in the rest of the product are last-4 / SHA-256 / FPE tokens. Raw Aadhaar
            never lands in DataSentinel storage.
          </p>
        </div>
      </HudPanel>
    </div>
  );
}
