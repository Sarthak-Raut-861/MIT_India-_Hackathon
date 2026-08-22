"use client";

import { useState } from "react";
import { HudPanel } from "@/components/HudPanel";
import { formatIst } from "@/lib/api";
import { useSentinel } from "@/lib/store";
import { clsx } from "clsx";

export default function SweepPage() {
  const { holdings, sweepSummary, purpose, maskAll, verifySweep, principalAlerts, accessLogs } = useSentinel();
  const [log, setLog] = useState("Scan lists every website still holding needless copies. MASK ALL is a human click.");
  const [busy, setBusy] = useState(false);

  const needless = holdings.filter((h) => !h.needed);
  const records = purpose?.records || [];
  const drifts = purpose?.drift_log || [];
  const pSummary = purpose?.summary;

  async function runMask() {
    setBusy(true);
    try {
      const r = await maskAll();
      setLog(JSON.stringify(r, null, 2));
    } finally {
      setBusy(false);
    }
  }

  async function runVerify() {
    setBusy(true);
    try {
      const r = await verifySweep();
      setLog(JSON.stringify(r, null, 2));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid min-h-full grid-cols-12 gap-3 pb-8">
      <HudPanel
        kicker="Already taken"
        title="Unnecessary Data Sweep"
        className="col-span-8 overflow-auto"
        crimson={(sweepSummary?.pending_mask || 0) > 0}
      >
        <p className="mb-3 text-[12px] leading-relaxed text-mute">
          Live form submits from the Need-to-Know Gate land here immediately (badge LIVE). Seeded
          copies stay until MASK ALL. Display is last-4 / FPE — never raw Aadhaar.
        </p>
        <div className="mb-3 grid grid-cols-4 gap-2">
          <Tile k="Needless copies" v={String(sweepSummary?.needless ?? 0)} />
          <Tile k="Pending mask" v={String(sweepSummary?.pending_mask ?? 0)} hot />
          <Tile k="Masked / verified" v={String(sweepSummary?.masked ?? 0)} />
          <Tile k="Legitimate (KYC etc.)" v={String(sweepSummary?.needed_ok ?? 0)} />
        </div>
        <div className="mb-3 flex gap-2">
          <button
            disabled={busy}
            onClick={runMask}
            className="border border-crimson/50 bg-crimson/10 px-3 py-2 font-mono text-[11px] tracking-widest text-crimson"
          >
            MASK ALL
          </button>
          <button
            disabled={busy}
            onClick={runVerify}
            className="border border-teal/40 px-3 py-2 font-mono text-[11px] tracking-widest text-teal"
          >
            RE-SCAN / VERIFY
          </button>
        </div>
        <div className="max-h-[42vh] overflow-auto">
          <table className="w-full text-left text-[11px]">
            <thead className="kicker sticky top-0 bg-black/80">
              <tr>
                <th className="py-1 pr-2">Src</th>
                <th className="py-1 pr-2">Principal</th>
                <th className="py-1 pr-2">Website</th>
                <th className="py-1 pr-2">PII</th>
                <th className="py-1 pr-2">Need?</th>
                <th className="py-1 pr-2">Status</th>
                <th className="py-1">Display</th>
              </tr>
            </thead>
            <tbody>
              {needless.map((h) => (
                <tr
                  key={h.id}
                  className={clsx("border-t border-teal/10", h.source === "LIVE" && "bg-teal/5")}
                >
                  <td className="py-1.5 pr-2 font-mono text-[9px] tracking-wider" style={{ color: h.source === "LIVE" ? "#00f5d4" : "#7b8ba0" }}>
                    {h.source === "LIVE" ? "LIVE" : "SEED"}
                  </td>
                  <td className="py-1.5 pr-2">{h.principal_name}</td>
                  <td className="py-1.5 pr-2">{h.site}</td>
                  <td className="py-1.5 pr-2 font-mono">
                    {h.pii_type} <JurisdictionChip j={h.jurisdiction || "GLOBAL"} />
                  </td>
                  <td className="py-1.5 pr-2 text-crimson">NO</td>
                  <td
                    className="py-1.5 pr-2 font-mono"
                    style={{ color: h.status === "PENDING_MASK" || h.status === "PLAINTEXT" ? "#ff2d55" : "#00f5d4" }}
                  >
                    {h.status}
                  </td>
                  <td className="py-1.5 font-mono text-mute">
                    {h.display}
                    {h.token ? ` → ${h.token}` : ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </HudPanel>

      <div className="col-span-4 flex flex-col gap-3">
        <HudPanel kicker="CloudWatch · app logs" title="Live data entered">
          <div className="max-h-56 space-y-1 overflow-auto font-mono text-[10px] leading-relaxed">
            {(accessLogs || []).length === 0 && (
              <div className="text-mute">Submit on NEED GATE — the redacted payload appears here in real time.</div>
            )}
            {(accessLogs || []).map((l) => (
              <div
                key={l.incident_id + l.ts}
                className={clsx("border px-2 py-1.5", l.live ? "border-teal/40 bg-teal/5" : "border-white/10")}
              >
                <div className="kicker" style={{ color: l.live ? "#00f5d4" : undefined }}>
                  {l.live ? "LIVE FORM" : "TRAFFIC"} · {formatIst(l.ts)}
                </div>
                <div className="text-ice/90">{l.message}</div>
                {l.display?.length > 0 && (
                  <div className="text-mute">{l.pii.join(", ")} · {l.display.join(" · ")}</div>
                )}
                {l.payload != null && (
                  <pre className="mt-1 max-h-20 overflow-auto text-[9px] text-teal/70">
                    {JSON.stringify(l.payload, null, 0)}
                  </pre>
                )}
              </div>
            ))}
          </div>
        </HudPanel>
        <HudPanel kicker="Principal inbox" title="Where it already lives">
          <div className="max-h-40 space-y-2 overflow-auto">
            {principalAlerts.slice(0, 8).map((a) => (
              <div key={a.id} className="border border-crimson/20 px-2 py-2 text-[11px] leading-relaxed">
                <div className="kicker">
                  {a.kind.toUpperCase()} · {formatIst(a.ts)}
                </div>
                {a.user_alert}
              </div>
            ))}
          </div>
        </HudPanel>
        <HudPanel kicker="Action log" title="MASK ALL / verify">
          <pre className="max-h-28 overflow-auto font-mono text-[10px] text-teal/80">{log}</pre>
        </HudPanel>
      </div>

      <HudPanel
        kicker="Collection → storage → use"
        title="Purpose Registry — every identifier is bound to the purpose it was collected for"
        className="col-span-12"
        crimson={(pSummary?.drift_events || 0) > 0}
      >
        <p className="mb-3 text-[12px] leading-relaxed text-mute">
          DPDPA §6 pipeline: each confidential identifier is registered at collection with its{" "}
          <span className="text-teal">bound purpose</span> and storage destination. If stored data is
          later processed for a <span className="text-crimson">different purpose</span>, the ledger
          raises <span className="font-mono text-crimson">PURPOSE_REUSE</span> — alert-only; the SOC
          remediates. Foreign identifiers (SSN, NINO, SIN, foreign passport, …) are bound the same
          way as Aadhaar/PAN. Raw values never appear — SHA-256 + last-4 only.
        </p>
        <div className="mb-3 grid grid-cols-5 gap-2">
          <Tile k="Identifiers bound" v={String(pSummary?.bound ?? 0)} />
          <Tile k="Principals tracked" v={String(pSummary?.principals ?? 0)} />
          <Tile k="Reuse drift records" v={String(pSummary?.drifted ?? 0)} hot={(pSummary?.drifted || 0) > 0} />
          <Tile k="Drift events" v={String(pSummary?.drift_events ?? 0)} hot={(pSummary?.drift_events || 0) > 0} />
          <Tile
            k="Jurisdictions"
            v={Object.keys(pSummary?.jurisdictions || {}).join("/") || "—"}
          />
        </div>
        <div className="max-h-[38vh] overflow-auto">
          <table className="w-full text-left text-[11px]">
            <thead className="kicker sticky top-0 bg-black/80">
              <tr>
                <th className="py-1 pr-2">Identifier</th>
                <th className="py-1 pr-2">Principal</th>
                <th className="py-1 pr-2">Bound purpose</th>
                <th className="py-1 pr-2">Collected via</th>
                <th className="py-1 pr-2">Collected</th>
                <th className="py-1 pr-2">Stored at</th>
                <th className="py-1 pr-2">Uses</th>
                <th className="py-1">Drift</th>
              </tr>
            </thead>
            <tbody>
              {records.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-2 text-mute">
                    No confidential identifiers collected yet. Run traffic or submit a form on NEED GATE.
                  </td>
                </tr>
              )}
              {records.map((r) => (
                <tr key={r.sha256 + r.principal_id} className="border-t border-teal/10">
                  <td className="py-1.5 pr-2 font-mono">
                    {r.pii_type} <JurisdictionChip j={r.jurisdiction} />
                    <div className="text-[9px] text-mute">…{r.last4}</div>
                  </td>
                  <td className="py-1.5 pr-2">{r.principal_name}</td>
                  <td className="py-1.5 pr-2 font-mono text-teal">{r.bound_purpose}</td>
                  <td className="py-1.5 pr-2">{r.collected_via}</td>
                  <td className="py-1.5 pr-2 text-mute">{formatIst(r.collected_at)}</td>
                  <td className="max-w-[220px] truncate py-1.5 pr-2 font-mono text-[10px] text-mute" title={r.stored_at}>
                    {r.stored_at}
                  </td>
                  <td className="py-1.5 pr-2">{r.uses.length}</td>
                  <td className="py-1.5" style={{ color: r.drift_count > 0 ? "#ff2d55" : "#3dff9a" }}>
                    {r.drift_count > 0 ? `DRIFT ×${r.drift_count}` : "OK"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {drifts.length > 0 && (
          <div className="mt-4">
            <div className="kicker mb-2">Reuse drift log — stored data processed outside its bound purpose</div>
            <div className="max-h-44 space-y-1 overflow-auto">
              {drifts.map((d, i) => (
                <div key={d.incident_id + d.ts + i} className="border border-crimson/30 bg-crimson/5 px-2 py-1.5 text-[11px]">
                  <div className="kicker" style={{ color: "#ff2d55" }}>
                    {d.pii_type} {d.jurisdiction} · {d.principal_id} · {formatIst(d.ts)}
                  </div>
                  <div className="text-ice/90">
                    collected for <span className="font-mono text-teal">{d.bound_purpose}</span> on{" "}
                    {d.collected_via} · stored {d.stored_at} → now processed for{" "}
                    <span className="font-mono text-crimson">{d.observed_purpose}</span> on {d.service_name}
                  </div>
                  <div className="text-[10px] text-mute">
                    {d.incident_id} · PURPOSE_REUSE · alert-only (SOC remediates)
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </HudPanel>
    </div>
  );
}

const JURISDICTION_COLORS: Record<string, string> = {
  IN: "#ff9933",
  US: "#4f8cff",
  UK: "#7b68ee",
  CA: "#ff4d4d",
  AU: "#3dff9a",
  DE: "#ffd23d",
  FR: "#4f8cff",
  SG: "#ff4d4d",
  JP: "#ff6b9d",
  AE: "#3dff9a",
  FOREIGN: "#c084fc",
  GLOBAL: "#7b8ba0",
};

function JurisdictionChip({ j }: { j: string }) {
  const color = JURISDICTION_COLORS[j] || JURISDICTION_COLORS.FOREIGN;
  return (
    <span
      className="ml-1 inline-block border px-1 py-px font-mono text-[8px] tracking-widest"
      style={{ borderColor: color, color }}
      title={`Identifier jurisdiction: ${j}`}
    >
      {j}
    </span>
  );
}

function Tile({ k, v, hot }: { k: string; v: string; hot?: boolean }) {
  return (
    <div className="border border-teal/10 bg-black/30 px-2 py-1.5">
      <div className="kicker">{k}</div>
      <div className="font-mono text-[16px]" style={{ color: hot ? "#ff2d55" : undefined }}>
        {v}
      </div>
    </div>
  );
}
