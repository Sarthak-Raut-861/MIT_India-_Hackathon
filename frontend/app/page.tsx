"use client";

import dynamic from "next/dynamic";
import { Area, AreaChart, ResponsiveContainer, YAxis } from "recharts";
import { Shield, ShieldOff } from "lucide-react";
import { ChaosPanel } from "@/components/ChaosPanel";
import { CopilotChat } from "@/components/CopilotChat";
import { EventTicker } from "@/components/EventTicker";
import { HudPanel } from "@/components/HudPanel";
import { PostureRing } from "@/components/PostureRing";
import { ServiceGrid } from "@/components/ServiceGrid";
import { us } from "@/lib/api";
import { useSentinel } from "@/lib/store";

const LineageGraph = dynamic(
  () => import("@/components/LineageGraph").then((m) => m.LineageGraph),
  { ssr: false, loading: () => <div className="kicker p-6">wiring lineage…</div> }
);

export default function MacroPage() {
  const { posture, autoheal, setAutoheal } = useSentinel();
  const hist = posture?.history || [];
  return (
    <div className="grid min-h-full grid-cols-12 gap-3 pb-8">
      <HudPanel
        kicker="Privacy posture"
        title="Command metric"
        className="col-span-12 lg:col-span-3"
        right={
          <span className="kicker" style={{ color: autoheal ? "#00f5d4" : "#ff2d55" }}>
            {autoheal ? "SHIELD ARMED" : "SHIELD COLD"}
          </span>
        }
      >
        <PostureRing />
        <div className="mt-3 h-16">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={hist}>
              <YAxis hide domain={[0, 100]} />
              <Area type="monotone" dataKey="posture" stroke="#00f5d4" fill="#00f5d422" strokeWidth={1.5} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
        <div className="mt-3 grid grid-cols-2 gap-2 text-[11px]">
          <Stat label="Open incidents" value={String(posture?.open_incidents ?? 0)} />
          <Stat label="Needless copies" value={String(posture?.sweep?.pending_mask ?? 0)} />
          <Stat label="Healed" value={String(posture?.healed_incidents ?? 0)} />
          <Stat label="Avg fast-path" value={us(posture?.avg_latency_us || 0)} />
        </div>
        <button
          onClick={() => setAutoheal(!autoheal)}
          className="mt-3 flex w-full items-center justify-center gap-2 border px-3 py-2.5 font-mono text-[12px] tracking-[0.18em] transition"
          style={
            autoheal
              ? { borderColor: "#00f5d4", background: "rgba(0,245,212,0.1)", color: "#00f5d4" }
              : { borderColor: "#ff2d55", background: "rgba(255,45,85,0.1)", color: "#ff2d55" }
          }
        >
          {autoheal ? <Shield size={14} /> : <ShieldOff size={14} />}
          {autoheal ? "AUTO-HEAL ARMED — redacting PII in flight" : "ARM AUTO-HEAL"}
        </button>
        <p className="mt-3 text-[11px] leading-relaxed text-mute">
          Posture is 100 minus a weighted blend of open-incident risk. Exposure maps the worst open
          score onto DPDPA penalty bands, up to ₹250 Cr under Section 8(5).
        </p>
      </HudPanel>

      <HudPanel
        kicker="Data lineage"
        title="NovaBharat production graph"
        className="col-span-12 lg:col-span-6"
        crimson={(posture?.open_incidents || 0) > 0}
      >
        <div className="scanbar" />
        <div className="h-[420px]">
          <LineageGraph />
        </div>
      </HudPanel>

      <HudPanel
        kicker="Chaos"
        title="Inject a leak"
        className="col-span-12 lg:col-span-3"
      >
        <ChaosPanel />
      </HudPanel>

      <HudPanel kicker="Fiduciary services" title="KartSetu · Nivaas · PaySetu · Sahayak" className="col-span-12 lg:col-span-3">
        <ServiceGrid />
      </HudPanel>

      <HudPanel kicker="Detect → Trace → Explain → Remediate → Verify" title="Event bus" className="col-span-12 lg:col-span-6">
        <EventTicker />
      </HudPanel>

      <HudPanel kicker="Legal translator" title="AI copilot (deterministic)" className="col-span-12 lg:col-span-3">
        <CopilotChat compact />
      </HudPanel>
    </div>
  );
}

function Stat({ label, value, muted }: { label: string; value: string; muted?: boolean }) {
  return (
    <div className="border border-teal/10 bg-black/30 px-2 py-1.5">
      <div className="kicker">{label}</div>
      <div className={`font-mono text-[13px] ${muted ? "text-mute" : "text-ice"}`}>{value}</div>
    </div>
  );
}
