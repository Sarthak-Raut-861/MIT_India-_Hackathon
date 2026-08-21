"use client";

import { useState } from "react";
import { HudPanel } from "@/components/HudPanel";
import { inr, us } from "@/lib/api";
import { useSelected, useSentinel } from "@/lib/store";

export default function RemediationPage() {
  const selected = useSelected();
  const { autoheal, setAutoheal, remediate, principals, refresh } = useSentinel();
  const [log, setLog] = useState<string>("arm Auto-Heal, then re-inject the leak. Downstream must receive tokens, not plaintext.");
  const [pr, setPr] = useState<Record<string, unknown> | null>(selected?.github_pr || null);
  const [busy, setBusy] = useState(false);

  async function act(action: string) {
    if (!selected) return;
    setBusy(true);
    try {
      const r = await remediate(selected.id, action);
      setLog(JSON.stringify(r, null, 2));
      if (r.pr) setPr(r.pr as Record<string, unknown>);
      if (action === "pdf") {
        window.open(`/api/reports/dpbi/${selected.id}`, "_blank");
      }
      await refresh();
    } catch (e) {
      setLog(e instanceof Error ? e.message : "failed");
    } finally {
      setBusy(false);
    }
  }

  async function shred(pid: string) {
    setBusy(true);
    try {
      const r = await fetch("/api/erasure", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ principal_id: pid }),
      });
      const j = await r.json();
      setLog(JSON.stringify(j, null, 2));
      window.open(`/api/reports/erasure/${pid}`, "_blank");
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid min-h-full grid-cols-12 gap-3 pb-8">
      <HudPanel
        kicker="Remediation bay"
        title={selected ? selected.id : "No incident selected"}
        className="col-span-12 lg:col-span-4"
        crimson={selected?.status === "open"}
      >
        {selected ? (
          <div className="space-y-3">
            <div className="text-[13px]">
              {selected.service_name} {selected.endpoint}
            </div>
            <div className="grid grid-cols-2 gap-2">
              <Tile k="Status" v={selected.status.toUpperCase()} />
              <Tile k="Healed" v={selected.autohealed ? "YES" : "NO"} />
              <Tile k="Risk" v={String(selected.risk?.score ?? "—")} />
              <Tile k="₹" v={inr(selected.risk?.exposure_inr || 0)} />
            </div>
            <p className="text-[12px] leading-relaxed text-mute">{selected.explanation}</p>
          </div>
        ) : (
          <div className="text-sm text-mute">Inject a chaos event first.</div>
        )}
      </HudPanel>

      <HudPanel kicker="Actions" title="Closed-loop controls" className="col-span-12 lg:col-span-4">
        <div className="grid grid-cols-2 gap-2">
          <Action
            label={autoheal ? "Auto-Heal armed" : "Arm Auto-Heal"}
            hint="In-flight FPE shield"
            onClick={() => setAutoheal(true)}
            accent
          />
          <Action label="Re-verify probe" hint="Synthetic Aadhaar" onClick={() => act("verify")} disabled={busy} />
          <Action label="Open GitHub PR" hint="Producer fix" onClick={() => act("pr")} disabled={busy || !selected} />
          <Action label="Export DPBI PDF" hint="Section 8(6) notice" onClick={() => act("pdf")} disabled={busy || !selected} />
          <Action
            label="Mark healed"
            hint="Close this incident"
            onClick={() => act("heal")}
            disabled={busy || !selected}
          />
          <Action
            label="Crypto-shred principal"
            hint="Destroy K_user"
            onClick={() => selected?.principal_id && shred(selected.principal_id)}
            disabled={busy || !selected?.principal_id}
            danger
          />
        </div>
        <pre className="mt-3 max-h-40 overflow-auto border border-teal/10 bg-black/50 p-2 font-mono text-[10px] text-teal/80">
          {log}
        </pre>
      </HudPanel>

      <HudPanel kicker="KMS" title="Per-principal AES-256-GCM" className="col-span-12 lg:col-span-4">
        <div className="space-y-2">
          {principals.map((p) => (
            <div key={p.id} className="flex items-center justify-between border border-teal/10 px-2 py-2">
              <div>
                <div className="text-[12px]">{p.name}</div>
                <div className="kicker">{p.id} · {p.city}</div>
              </div>
              <div className="text-right">
                <div
                  className="font-mono text-[10px]"
                  style={{ color: p.kms.status === "SHREDDED" ? "#ff2d55" : "#3dff9a" }}
                >
                  {p.kms.status || p.decrypt_aadhaar.status}
                </div>
                <button
                  className="kicker hover:text-crimson"
                  onClick={() => shred(p.id)}
                >
                  SHRED
                </button>
              </div>
            </div>
          ))}
        </div>
        <p className="mt-3 text-[11px] leading-relaxed text-mute">
          Ciphertext stays in Postgres, Redis, CloudWatch and S3. Deleting K_user makes every replica
          unreadable — the only erasure that works on immutable logs.
        </p>
      </HudPanel>

      <HudPanel kicker="GitHub bot" title="1-click producer fix" className="col-span-12 lg:col-span-7 min-h-0">
        {pr ? (
          <div className="space-y-2">
            <div className="text-[13px] font-medium">{String(pr.title || "")}</div>
            <div className="kicker">
              {String(pr.id)} · {String(pr.status)} · {String(pr.branch)}
            </div>
            <pre className="max-h-[320px] overflow-auto border border-teal/15 bg-black/60 p-3 font-mono text-[11px] leading-relaxed text-[#9dffce]">
              {String(pr.diff || "")}
            </pre>
          </div>
        ) : (
          <div className="text-sm text-mute">Generate a PR from the actions panel. No GitHub token required for the preview.</div>
        )}
      </HudPanel>

      <HudPanel kicker="Latency SLA" title="Why the fast path stays under 2 ms" className="col-span-12 lg:col-span-5">
        <ul className="space-y-2 text-[12px] leading-relaxed text-ice/90">
          <li>— Zero I/O: no database, no disk, no LLM on the intercept path.</li>
          <li>— Verhoeff is an O(1) table lookup on interned tuples.</li>
          <li>— Regexes are precompiled. Key/length filter skips empty bodies.</li>
          <li>— FPE is a 6-round in-memory Feistel. Downstream schemas stay valid.</li>
          <li>
            — Measured on this box: {us(selected?.latency_us || 0)} last incident, avg {us(0)}
            (see MACRO).
          </li>
        </ul>
      </HudPanel>
    </div>
  );
}

function Tile({ k, v }: { k: string; v: string }) {
  return (
    <div className="border border-teal/10 bg-black/30 px-2 py-1.5">
      <div className="kicker">{k}</div>
      <div className="font-mono text-[13px]">{v}</div>
    </div>
  );
}

function Action({
  label,
  hint,
  onClick,
  disabled,
  accent,
  danger,
}: {
  label: string;
  hint: string;
  onClick: () => void;
  disabled?: boolean;
  accent?: boolean;
  danger?: boolean;
}) {
  return (
    <button
      disabled={disabled}
      onClick={onClick}
      className="border px-2 py-2 text-left hover:bg-white/5 disabled:opacity-40"
      style={{
        borderColor: danger ? "rgba(255,45,85,0.4)" : accent ? "rgba(0,245,212,0.45)" : "rgba(0,245,212,0.16)",
      }}
    >
      <div className="text-[12px] font-medium">{label}</div>
      <div className="kicker">{hint}</div>
    </button>
  );
}
