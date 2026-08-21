"use client";

import { useState } from "react";
import { HudPanel } from "@/components/HudPanel";
import { formatIst } from "@/lib/api";
import { useSentinel } from "@/lib/store";

export default function SweepPage() {
  const { holdings, sweepSummary, maskAll, verifySweep, principalAlerts } = useSentinel();
  const [log, setLog] = useState("Scan lists every website still holding needless copies. MASK ALL is a human click.");
  const [busy, setBusy] = useState(false);

  const needless = holdings.filter((h) => !h.needed);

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
    <div className="grid h-full min-h-0 grid-cols-12 gap-3">
      <HudPanel
        kicker="Already taken"
        title="Unnecessary Data Sweep"
        className="col-span-8 overflow-auto"
        crimson={(sweepSummary?.pending_mask || 0) > 0}
      >
        <p className="mb-3 text-[12px] leading-relaxed text-mute">
          For each stored identifier: site × field × Need(site, field). If not needed, it sits in
          PENDING_MASK until a human hits MASK ALL. FPE tokens replace plaintext. Re-scan must
          return zero plaintext. Crypto-shred is not on this path.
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
        <div className="max-h-[48vh] overflow-auto">
          <table className="w-full text-left text-[11px]">
            <thead className="kicker sticky top-0 bg-black/80">
              <tr>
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
                <tr key={h.id} className="border-t border-teal/10">
                  <td className="py-1.5 pr-2">{h.principal_name}</td>
                  <td className="py-1.5 pr-2">{h.site}</td>
                  <td className="py-1.5 pr-2 font-mono">{h.pii_type}</td>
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
        <HudPanel kicker="Principal inbox" title="Where it already lives">
          <div className="max-h-64 space-y-2 overflow-auto">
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
          <pre className="max-h-48 overflow-auto font-mono text-[10px] text-teal/80">{log}</pre>
        </HudPanel>
      </div>
    </div>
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
