"use client";

import Link from "next/link";
import { HudPanel } from "@/components/HudPanel";
import { formatIst } from "@/lib/api";
import { useSentinel } from "@/lib/store";
import { clsx } from "clsx";

const ACTION_COLOR: Record<string, string> = {
  VERIFIED: "#3dff9a",
  ALERT_SOC: "#ffb020",
  REDACTED_RESPONSE: "#00f5d4",
  QUARANTINED: "#ff2d55",
};

export default function VerifyPage() {
  const { behavior } = useSentinel();
  const log = behavior?.log || [];
  const stats = behavior?.stats || { verified: 0, drifts: 0, quarantined: 0, redacted: 0 };
  const contracts = behavior?.contracts || [];

  return (
    <div className="grid min-h-full grid-cols-12 gap-3 pb-8">
      <HudPanel kicker="Contract-first" title="API Behavior Verifier" className="col-span-12">
        <p className="mb-3 text-[12px] leading-relaxed text-mute">
          Every endpoint declares what it is <span className="text-teal">allowed to do</span> in its
          Policy-as-Code <span className="font-mono text-teal">api_contract</span> — which fields it may
          return, and how a breach is enforced. After the downstream answers, the verifier compares{" "}
          <span className="text-ice">what the API actually returned</span> against{" "}
          <span className="text-teal">what it was called for</span>:
        </p>
        <div className="mb-3 grid grid-cols-3 gap-2">
          <Gate n={1} title="Input gate" text="Caller only sends fields the purpose allows (blocked/allowed sets)." on />
          <Gate n={2} title="Response gate" text="No fields outside the contract, no raw PII echo in the reply." on />
          <Gate n={3} title="Side-effect gate" text="No third-party hosts in the response, no purpose mismatch in its headers." on />
        </div>
        <div className="mb-3 grid grid-cols-4 gap-2">
          <Tile k="Verified calls" v={String(stats.verified)} />
          <Tile k="Drift detected" v={String(stats.drifts)} hot={stats.drifts > 0} />
          <Tile k="Response redacted" v={String(stats.redacted)} />
          <Tile k="Quarantined (403)" v={String(stats.quarantined)} hot={stats.quarantined > 0} />
        </div>
        <div className="kicker mb-2">Enforcement ladder — what we do when it was used for another purpose</div>
        <div className="mb-4 flex flex-wrap gap-2">
          <Ladder c="ALERT_SOC" text="SOC incident opened (always)" />
          <Ladder c="REDACTED_RESPONSE" text="Auto-heal ON → leaked PII masked before the caller sees it" />
          <Ladder c="QUARANTINED" text="Policy block → HTTP 403, drifting response never returned" />
        </div>
      </HudPanel>

      <HudPanel kicker="Policy-as-Code" title="API contracts — what each endpoint may do" className="col-span-5 overflow-auto">
        <table className="w-full text-left text-[11px]">
          <thead className="kicker sticky top-0 bg-black/80">
            <tr>
              <th className="py-1 pr-2">API</th>
              <th className="py-1 pr-2">Purpose</th>
              <th className="py-1 pr-2">May return</th>
              <th className="py-1">Enforce</th>
            </tr>
          </thead>
          <tbody>
            {contracts.map((c) => (
              <tr key={c.service_id} className="border-t border-teal/10">
                <td className="py-1.5 pr-2">
                  <div className="text-ice">{c.service_name}</div>
                  <div className="font-mono text-[9px] text-mute">{c.endpoint}</div>
                </td>
                <td className="py-1.5 pr-2 font-mono text-teal">{c.purpose}</td>
                <td className="max-w-[180px] py-1.5 pr-2 font-mono text-[9px] text-mute">
                  {c.response_allowed_fields.join(", ")}
                </td>
                <td className="py-1.5">
                  <span
                    className="font-mono text-[9px]"
                    style={{ color: c.behavior_enforce === "block" ? "#ff2d55" : "#ffb020" }}
                  >
                    {c.behavior_enforce.toUpperCase()}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </HudPanel>

      <HudPanel
        kicker="Observed vs contract"
        title="Verdict log"
        className="col-span-7 overflow-auto"
        crimson={stats.drifts > 0}
      >
        {log.length === 0 && (
          <div className="text-[12px] text-mute">
            No API calls verified yet. Inject the API-drift chaos scenarios from MACRO, or hit the
            live proxy with an{" "}
            <span className="font-mono text-teal">X-Behavior-Drift</span> header.
          </div>
        )}
        <div className="space-y-1.5">
          {log.map((e) => (
            <Link
              key={e.incident_id + e.ts}
              href={`/inspector?id=${e.incident_id}`}
              className="block border border-teal/10 px-2 py-1.5 hover:bg-white/5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[10px]">{e.incident_id}</span>
                <span className="font-mono text-[10px]" style={{ color: ACTION_COLOR[e.action] || "#7b8ba0" }}>
                  {e.ok ? "✓ VERIFIED" : `⚠ ${e.action}`}
                </span>
              </div>
              <div className="text-[12px]">
                {e.service_name} {e.endpoint} · <span className="text-teal">{e.purpose}</span>
              </div>
              <div className="flex flex-wrap gap-1 pt-1">
                {e.codes.map((c) => (
                  <span key={c} className="border border-crimson/30 bg-crimson/10 px-1 font-mono text-[8px] text-crimson">
                    {c}
                  </span>
                ))}
                {e.ok && <span className="border border-teal/30 bg-teal/5 px-1 font-mono text-[8px] text-teal">CONTRACT OK</span>}
              </div>
              <div className="text-[9px] text-mute">{formatIst(e.ts)}</div>
            </Link>
          ))}
        </div>
      </HudPanel>
    </div>
  );
}

function Gate({ n, title, text, on }: { n: number; title: string; text: string; on?: boolean }) {
  return (
    <div className={clsx("border px-3 py-2", on ? "border-teal/25" : "border-white/10")}>
      <div className="kicker">GATE {n}</div>
      <div className="text-[12px] font-medium">{title}</div>
      <div className="text-[10px] leading-relaxed text-mute">{text}</div>
    </div>
  );
}

function Ladder({ c, text }: { c: string; text: string }) {
  return (
    <div className="flex items-center gap-2 border px-2 py-1" style={{ borderColor: `${ACTION_COLOR[c]}55` }}>
      <span className="font-mono text-[9px]" style={{ color: ACTION_COLOR[c] }}>
        {c}
      </span>
      <span className="text-[10px] text-ice/80">{text}</span>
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
