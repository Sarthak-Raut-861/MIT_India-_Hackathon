"use client";

import { useEffect, useState } from "react";
import { HudPanel } from "@/components/HudPanel";
import { api } from "@/lib/api";
import { useSentinel } from "@/lib/store";
import type { GateSite } from "@/lib/types";

type CheckResult = {
  site: string;
  purpose: string;
  needless_count: number;
  block: boolean;
  user_message: string;
  soc_summary: string;
  verdicts: { field: string; pii_type: string; needed: boolean; severity: string; user_alert: string; soc_alert: string }[];
  allowed_fields?: string[];
  incident?: { id: string };
};

export default function GatePage() {
  const { principals, refresh } = useSentinel();
  const [sites, setSites] = useState<GateSite[]>([]);
  const [siteId, setSiteId] = useState("kartsetu");
  const [pid, setPid] = useState("DP-PRIYA-0042");
  const [picked, setPicked] = useState<string[]>(["customer_name", "phone_number", "aadhaar_number"]);
  const [result, setResult] = useState<CheckResult | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api<{ sites: GateSite[]; principals: { id: string }[] }>("/api/gate/sites").then((r) => {
      setSites(r.sites);
    });
  }, []);

  const site = sites.find((s) => s.id === siteId);

  function toggle(f: string) {
    setPicked((p) => (p.includes(f) ? p.filter((x) => x !== f) : [...p, f]));
    setResult(null);
  }

  async function check(submit = false) {
    setBusy(true);
    try {
      const r = await api<CheckResult & { gate?: CheckResult; incident?: { id: string } }>("/api/gate/check", {
        method: "POST",
        body: JSON.stringify({ service_id: siteId, fields: picked, principal_id: pid, submit }),
      });
      if (submit && r.gate) {
        setResult({ ...r.gate, incident: r.incident });
      } else {
        setResult(r);
      }
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid min-h-full grid-cols-12 gap-3 pb-8">
      <HudPanel kicker="Data Principal" title="Need-to-Know Gate" className="col-span-12 lg:col-span-7">
        <p className="mb-3 text-[12px] leading-relaxed text-mute">
          Pick a website and the fields you are about to type. Python rules decide{" "}
          <span className="text-teal">Need(site, field)</span>. If the site does not need that
          confidential data, you and the SOC are both alerted. AI only explains.
        </p>
        <div className="mb-3 grid grid-cols-2 gap-2">
          <label className="text-[11px]">
            <div className="kicker mb-1">Website</div>
            <select
              value={siteId}
              onChange={(e) => {
                setSiteId(e.target.value);
                setResult(null);
              }}
              className="w-full border border-teal/20 bg-black/50 px-2 py-1.5 text-[12px]"
            >
              {sites.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} · {s.purpose}
                </option>
              ))}
            </select>
          </label>
          <label className="text-[11px]">
            <div className="kicker mb-1">You are</div>
            <select
              value={pid}
              onChange={(e) => setPid(e.target.value)}
              className="w-full border border-teal/20 bg-black/50 px-2 py-1.5 text-[12px]"
            >
              {principals.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} · {p.city}
                </option>
              ))}
            </select>
          </label>
        </div>
        <div className="kicker mb-2">Fields on this form · {site?.purpose}</div>
        <div className="grid grid-cols-2 gap-2">
          {(site?.form_fields || []).map((f) => {
            const on = picked.includes(f);
            return (
              <button
                key={f}
                onClick={() => toggle(f)}
                className="border px-2 py-2 text-left text-[12px]"
                style={{
                  borderColor: on ? "rgba(0,245,212,0.5)" : "rgba(255,255,255,0.1)",
                  background: on ? "rgba(0,245,212,0.07)" : "transparent",
                }}
              >
                <div className="kicker">{on ? "WILL ENTER" : "SKIP"}</div>
                {f}
              </button>
            );
          })}
        </div>
        <div className="mt-4 flex gap-2">
          <button
            disabled={busy}
            onClick={() => check(false)}
            className="border border-teal/40 bg-teal/10 px-3 py-2 font-mono text-[11px] tracking-widest text-teal"
          >
            CHECK NEED
          </button>
          <button
            disabled={busy}
            onClick={() => check(true)}
            className="border border-crimson/40 px-3 py-2 font-mono text-[11px] tracking-widest text-crimson"
          >
            ATTEMPT SUBMIT
          </button>
        </div>
      </HudPanel>

      <HudPanel
        kicker="Dual channel"
        title={result?.block ? "Do not enter" : result ? "Need check" : "Waiting"}
        className="col-span-12 lg:col-span-5"
        crimson={!!result?.block}
      >
        {!result && (
          <p className="text-[12px] text-mute">
            KartSetu checkout asking for Aadhaar is the canonical fail. PaySetu KYC asking for
            Aadhaar is allowed.
          </p>
        )}
        {result && (
          <div className="space-y-3">
            <div className="border border-crimson/30 bg-crimson/10 px-3 py-2 text-[12px] leading-relaxed">
              <div className="kicker text-crimson">DATA PRINCIPAL</div>
              {result.user_message}
            </div>
            <div className="border border-gold/30 bg-black/40 px-3 py-2 text-[12px] leading-relaxed">
              <div className="kicker text-gold">COMMAND CENTER / SOC</div>
              {result.soc_summary}
            </div>
            <div className="space-y-1">
              {(result.verdicts || []).map((v) => (
                <div key={v.field} className="border border-teal/10 px-2 py-1.5 font-mono text-[10px]">
                  {v.pii_type} / {v.field} · {v.severity} · NOT NEEDED
                </div>
              ))}
            </div>
            {result.incident && (
              <div className="kicker text-teal">SOC incident {result.incident.id} opened</div>
            )}
          </div>
        )}
      </HudPanel>
    </div>
  );
}
