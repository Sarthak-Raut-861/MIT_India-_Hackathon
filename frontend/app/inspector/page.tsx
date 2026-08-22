"use client";

import { useEffect } from "react";
import { useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { HudPanel } from "@/components/HudPanel";
import { CopilotChat } from "@/components/CopilotChat";
import { formatIst, inr, tierColor, us } from "@/lib/api";
import { useSelected, useSentinel } from "@/lib/store";
import { clsx } from "clsx";

function InspectorInner() {
  const params = useSearchParams();
  const { events, setSelectedId } = useSentinel();
  const selected = useSelected();

  useEffect(() => {
    const id = params.get("id");
    if (id) setSelectedId(id);
  }, [params, setSelectedId]);

  const violations = events.filter((e) => e.kind === "violation");

  return (
    <div className="grid min-h-full grid-cols-12 gap-3 pb-8">
      <HudPanel kicker="Incidents" title="Inspector queue" className="col-span-3">
        <div className="space-y-1">
          {violations.length === 0 && (
            <div className="text-[12px] text-mute">No violations. Inject a chaos scenario from MACRO.</div>
          )}
          {violations.map((e) => (
            <button
              key={e.id}
              onClick={() => setSelectedId(e.id)}
              className={clsx(
                "w-full border px-2 py-2 text-left",
                selected?.id === e.id ? "border-crimson/50 bg-crimson/10" : "border-teal/10 hover:bg-white/5"
              )}
            >
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px]">{e.id}</span>
                <span className="kicker" style={{ color: tierColor(e.risk?.tier) }}>
                  {e.risk?.tier}
                </span>
              </div>
              <div className="truncate text-[12px]">{e.service_name} {e.endpoint}</div>
              <div className="text-[10px] text-mute">{formatIst(e.ts)}</div>
            </button>
          ))}
        </div>
      </HudPanel>

      <div className="col-span-5 flex flex-col gap-3">
        <HudPanel
          kicker="Closed loop"
          title={selected ? `${selected.id} · ${selected.stage.toUpperCase()}` : "Select an incident"}
          crimson={!!selected && selected.status === "open"}
        >
          {!selected && <div className="text-sm text-mute">Waiting for a detection.</div>}
          {selected && (
            <div className="space-y-3">
              <div className="grid grid-cols-4 gap-2">
                <Meta label="Service" value={selected.service_name} />
                <Meta label="Risk" value={`${selected.risk?.score ?? "—"}`} color={tierColor(selected.risk?.tier)} />
                <Meta label="Exposure" value={inr(selected.risk?.exposure_inr || 0)} color="#ff2d55" />
                <Meta label="Fast-path" value={us(selected.latency_us)} />
              </div>
              <div className="flex flex-wrap gap-1.5">
                {["detect", "trace", "explain", "remediate", "verify"].map((st) => {
                  const order = ["detect", "trace", "explain", "remediate", "verify"];
                  const on = order.indexOf(selected.stage) >= order.indexOf(st);
                  return (
                    <span
                      key={st}
                      className="border px-2 py-1 font-mono text-[10px] tracking-[0.16em]"
                      style={{
                        borderColor: on ? "#00f5d4" : "rgba(255,255,255,0.1)",
                        color: on ? "#00f5d4" : "#7b8ba0",
                      }}
                    >
                      {st.toUpperCase()}
                    </span>
                  );
                })}
              </div>
              <p className="text-[12px] leading-relaxed text-ice/90">{selected.explanation}</p>
              <div className="kicker">
                Purpose {selected.declared_purpose} → {selected.observed_purpose} · dest {selected.destination}
              </div>
              <div className="flex flex-wrap gap-1">
                {selected.findings.map((f, i) => (
                  <span
                    key={i}
                    className="border border-crimson/30 bg-crimson/10 px-2 py-0.5 font-mono text-[10px] text-crimson"
                    title={`Jurisdiction: ${f.jurisdiction || "GLOBAL"}`}
                  >
                    {f.pii_type} <span style={{ color: "#c084fc" }}>{f.jurisdiction || "GLOBAL"}</span> {f.display} ·{" "}
                    {f.field_path}
                  </span>
                ))}
              </div>
              {(selected.purpose_bindings || []).length > 0 && (
                <div className="space-y-1">
                  <div className="kicker">Purpose bindings — collected for</div>
                  {selected.purpose_bindings!.map((b, i) => (
                    <div
                      key={i}
                      className="border px-2 py-1 font-mono text-[10px]"
                      style={{
                        borderColor: b.drift ? "rgba(255,45,85,0.5)" : "rgba(0,245,212,0.25)",
                        color: b.drift ? "#ff2d55" : "#9fe8d9",
                      }}
                    >
                      {b.pii_type} {b.jurisdiction} …{b.last4} → {b.bound_purpose || "UNSPECIFIED"}
                      {b.collected_via ? ` · ${b.collected_via}` : ""}
                      {b.stored_at ? ` · ${b.stored_at}` : ""} · {b.uses} use(s)
                      {b.drift ? " · ⚠ PURPOSE_REUSE" : ""}
                    </div>
                  ))}
                </div>
              )}
              {selected.behavior && (
                <div className="space-y-1">
                  <div className="kicker">API behavior — did it only do what it was called for?</div>
                  <div
                    className="border px-2 py-1.5 font-mono text-[10px]"
                    style={{
                      borderColor: selected.behavior.ok ? "rgba(61,255,154,0.4)" : "rgba(255,45,85,0.5)",
                      color: selected.behavior.ok ? "#3dff9a" : "#ff2d55",
                    }}
                  >
                    {selected.behavior.ok ? "✓ VERIFIED — response within contract" : `⚠ ${selected.behavior.action}`}
                    {selected.behavior.quarantined ? " · response quarantined (HTTP 403)" : ""}
                    {selected.behavior.action === "REDACTED_RESPONSE" ? " · leaked PII masked before return" : ""}
                  </div>
                  {selected.behavior.checks.map((c, i) => (
                    <div key={i} className="border border-crimson/30 bg-crimson/5 px-2 py-1 text-[10px]">
                      <div className="font-mono text-crimson">{c.code}</div>
                      <div className="text-ice/90">{c.title}</div>
                      <div className="text-mute">
                        expected: {c.expected} · observed: {c.observed}
                      </div>
                    </div>
                  ))}
                  {selected.behavior.sanitized_response != null && (
                    <div>
                      <div className="kicker">Response actually returned (redacted)</div>
                      <pre className="max-h-24 overflow-auto border border-teal/20 bg-black/40 p-2 font-mono text-[9px] text-teal/80">
                        {JSON.stringify(selected.behavior.sanitized_response, null, 1)}
                      </pre>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </HudPanel>

        <HudPanel kicker="Zero-knowledge payloads" title="Observed vs healed">
          {selected ? (
            <div className="grid grid-cols-2 gap-2">
              <Pre label="Redacted (never raw)" data={selected.payload_redacted} />
              <Pre label={selected.autohealed ? "Forwarded FPE tokens" : "Not healed"} data={selected.payload_healed || { note: "Auto-Heal was OFF. Downstream saw plaintext." }} />
            </div>
          ) : (
            <div className="text-sm text-mute">—</div>
          )}
        </HudPanel>

        <HudPanel kicker="Sub-2ms budget" title="Fast-path trace">
          {selected ? (
            <div className="space-y-1">
              {selected.latency_budget.map((b) => (
                <div key={b.step} className="flex items-center gap-2">
                  <span className="w-32 font-mono text-[10px] text-mute">{b.step}</span>
                  <div className="h-1 flex-1 bg-white/10">
                    <div
                      className="h-1 bg-teal"
                      style={{ width: `${Math.min(100, (b.us / Math.max(selected.latency_us, 1)) * 100)}%` }}
                    />
                  </div>
                  <span className="w-16 text-right font-mono text-[10px]">{us(b.us)}</span>
                </div>
              ))}
              <div className="pt-1 font-mono text-[11px] text-teal">total {us(selected.latency_us)} · target ≤ 2.00 ms</div>
            </div>
          ) : (
            <div className="text-sm text-mute">—</div>
          )}
        </HudPanel>
      </div>

      <div className="col-span-4 flex flex-col gap-3">
        <HudPanel kicker="Statute" title="DPDPA mapping">
          <div className="space-y-2">
            {(selected?.dpdpa || []).map((d) => (
              <div key={d.code} className="border border-gold/30 bg-black/30 px-2 py-2">
                <div className="kicker text-gold">{d.section}</div>
                <div className="text-[13px] font-medium">{d.title}</div>
                <p className="mt-1 text-[11px] leading-relaxed text-mute">{d.blurb}</p>
              </div>
            ))}
            {selected?.violations.map((v) => (
              <div key={v.code + v.title} className="border border-crimson/20 px-2 py-1.5 text-[11px]">
                <span className="font-mono text-crimson">{v.code}</span> — {v.title}
              </div>
            ))}
          </div>
        </HudPanel>
        <HudPanel kicker="Explain" title="Copilot" className="min-h-[240px]">
          <CopilotChat />
        </HudPanel>
      </div>
    </div>
  );
}

function Meta({ label, value, color }: { label: string; value: string; color?: string }) {
  return (
    <div className="border border-teal/10 bg-black/30 px-2 py-1.5">
      <div className="kicker">{label}</div>
      <div className="font-mono text-[13px]" style={{ color }}>
        {value}
      </div>
    </div>
  );
}

function Pre({ label, data }: { label: string; data: unknown }) {
  return (
    <div>
      <div className="kicker mb-1">{label}</div>
      <pre className="max-h-56 overflow-auto border border-teal/10 bg-black/50 p-2 font-mono text-[10px] leading-relaxed text-teal/90">
        {JSON.stringify(data, null, 2)}
      </pre>
    </div>
  );
}

export default function InspectorPage() {
  return (
    <Suspense fallback={<div className="kicker p-6">loading inspector…</div>}>
      <InspectorInner />
    </Suspense>
  );
}
