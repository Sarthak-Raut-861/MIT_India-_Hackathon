"use client";

import { useState } from "react";
import { HudPanel } from "@/components/HudPanel";
import { formatIst } from "@/lib/api";
import { useSentinel } from "@/lib/store";
import { clsx } from "clsx";

const STATUS_COLOR: Record<string, string> = {
  ACTIVE: "#00f5d4",
  EXPIRED: "#ff2d55",
  PURGED: "#7b8ba0",
};

export default function TempPage() {
  const { temp, tempPurge, tempVerify } = useSentinel();
  const [busy, setBusy] = useState(false);
  const [log, setLog] = useState("Temp data is bound to a TTL at collection, auto-expires, and is purged with proof.");

  const items = temp?.items || [];
  const proofs = temp?.proofs || [];
  const sum = temp?.summary || { active: 0, expired: 0, purged: 0, retained_auto_off: 0, by_type: {}, auto_delete_on: 0 };
  const policies = temp?.policies || [];

  async function runPurge() {
    setBusy(true);
    try {
      const r = await tempPurge();
      setLog(JSON.stringify(r, null, 2).slice(0, 900));
    } finally {
      setBusy(false);
    }
  }

  async function runVerify() {
    setBusy(true);
    try {
      const r = await tempVerify();
      setLog(JSON.stringify(r, null, 2).slice(0, 600));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid min-h-full grid-cols-12 gap-3 pb-8">
      <HudPanel kicker="Erasure by design" title="Temp Data Lifecycle — short-lived data must not outlive its purpose" className="col-span-12" crimson={sum.expired > 0}>
        <p className="mb-3 text-[12px] leading-relaxed text-mute">
          DPDPA §8(7): data must be erased once its purpose is served. Some data is needed{" "}
          <span className="text-ice">only briefly</span> — OTPs, password-reset tokens, sessions,
          one-time locations, search history, carts, verification documents. Each is bound to a{" "}
          <span className="text-teal">TTL at collection</span>, the expiry clock auto-deletes it, and
          every purge leaves a <span className="text-teal">proof</span>. Reusing an expired value
          raises <span className="font-mono text-crimson">TEMP_DATA_EXPIRED</span>.
        </p>
        <div className="mb-3 grid grid-cols-5 gap-2">
          <Tile k="Within TTL" v={String(sum.active)} />
          <Tile k="Expired — purge now" v={String(sum.expired)} hot={sum.expired > 0} />
          <Tile k="Purged with proof" v={String(sum.purged)} />
          <Tile k="Auto-delete on" v={String(sum.auto_delete_on)} />
          <Tile k="Retained (auto OFF)" v={String(sum.retained_auto_off)} hot={sum.retained_auto_off > 0} />
        </div>
        <div className="mb-3 flex gap-2">
          <button
            disabled={busy}
            onClick={runPurge}
            className="border border-crimson/50 bg-crimson/10 px-3 py-2 font-mono text-[11px] tracking-widest text-crimson"
          >
            PURGE EXPIRED NOW
          </button>
          <button
            disabled={busy}
            onClick={runVerify}
            className="border border-teal/40 px-3 py-2 font-mono text-[11px] tracking-widest text-teal"
          >
            VERIFY ZERO LEFTOVER
          </button>
        </div>
        <div className="kicker mb-2">TTL policy (Policy-as-Code · per-service overrides in YAML)</div>
        <div className="mb-4 grid grid-cols-2 gap-2 lg:grid-cols-4">
          {policies.map((p) => (
            <div key={p.temp_type} className="border border-teal/10 bg-black/30 px-2 py-1.5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[10px] text-teal">{p.temp_type}</span>
                <span className="font-mono text-[10px] text-ice">{p.ttl_human}</span>
              </div>
              <div className="text-[11px]">{p.label}</div>
              <div className="text-[9px] leading-tight text-mute">{p.note}</div>
            </div>
          ))}
        </div>
      </HudPanel>

      <HudPanel
        kicker="Expiry clock"
        title="Registered short-lived data"
        className="col-span-12 lg:col-span-7 overflow-auto"
        crimson={sum.expired > 0}
      >
        <div className="max-h-[46vh] overflow-auto">
          <table className="w-full text-left text-[11px]">
            <thead className="kicker sticky top-0 bg-black/80">
              <tr>
                <th className="py-1 pr-2">Type</th>
                <th className="py-1 pr-2">Principal</th>
                <th className="py-1 pr-2">Service</th>
                <th className="py-1 pr-2">Value</th>
                <th className="py-1 pr-2">Created</th>
                <th className="py-1 pr-2">Expires</th>
                <th className="py-1 pr-2">TTL</th>
                <th className="py-1">Status</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-2 text-mute">
                    No short-lived data registered yet.
                  </td>
                </tr>
              )}
              {items.map((it) => (
                <tr key={it.id} className="border-t border-teal/10">
                  <td className="py-1.5 pr-2 font-mono text-teal">{it.temp_type}</td>
                  <td className="py-1.5 pr-2">{it.principal_name}</td>
                  <td className="py-1.5 pr-2">{it.service_name}</td>
                  <td className="py-1.5 pr-2 font-mono text-mute" title={it.field_path}>
                    {it.display}
                  </td>
                  <td className="py-1.5 pr-2 text-mute">{formatIst(it.created_at)}</td>
                  <td className="py-1.5 pr-2 text-mute">{formatIst(it.expiry_at)}</td>
                  <td className="py-1.5 pr-2 font-mono">{it.ttl_human}</td>
                  <td className="py-1.5 font-mono" style={{ color: STATUS_COLOR[it.status] || "#7b8ba0" }}>
                    {it.status}
                    {it.status === "PURGED" ? ` · ${formatIst(it.purged_at)}` : ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </HudPanel>

      <div className="col-span-12 flex flex-col gap-3 lg:col-span-5">
        <HudPanel kicker="Proof of erasure" title="Purge ledger — nothing outlived its TTL">
          <div className="max-h-52 space-y-1.5 overflow-auto">
            {proofs.length === 0 && (
              <div className="text-[12px] text-mute">No purges yet. The auto-sweep erases expired items every few seconds.</div>
            )}
            {proofs.map((pr) => (
              <div key={pr.proof_id} className="border border-teal/20 bg-teal/5 px-2 py-1.5">
                <div className="kicker text-teal">
                  {pr.proof_id} · {pr.temp_type} · {formatIst(pr.purged_at)}
                </div>
                <div className="text-[11px] text-ice/90">{pr.statement}</div>
                <div className="font-mono text-[9px] text-mute">{pr.sha256.slice(0, 16)}… · {pr.principal_id}</div>
              </div>
            ))}
          </div>
        </HudPanel>
        <HudPanel kicker="Action log" title="PURGE / VERIFY">
          <pre className="max-h-48 overflow-auto font-mono text-[10px] text-teal/80">{log}</pre>
        </HudPanel>
      </div>
    </div>
  );
}

function Tile({ k, v, hot }: { k: string; v: string; hot?: boolean }) {
  return (
    <div className={clsx("border bg-black/30 px-2 py-1.5", hot ? "border-crimson/50" : "border-teal/10")}>
      <div className="kicker">{k}</div>
      <div className="font-mono text-[16px]" style={{ color: hot ? "#ff2d55" : undefined }}>
        {v}
      </div>
    </div>
  );
}
