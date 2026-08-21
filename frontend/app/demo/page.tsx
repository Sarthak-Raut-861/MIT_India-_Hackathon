"use client";

import Image from "next/image";
import Link from "next/link";
import { FormEvent, useMemo, useState } from "react";
import { clsx } from "clsx";
import {
  AlertTriangle,
  Check,
  Lock,
  MessageSquare,
  Shield,
  ShieldOff,
  ShoppingBag,
  Sparkles,
  UserRound,
  Wallet,
} from "lucide-react";
import { api } from "@/lib/api";
import { useSentinel } from "@/lib/store";

type SiteId = "kartsetu" | "nivaas" | "paysetu_kyc" | "sahayak";

const SITES: {
  id: SiteId;
  brand: string;
  purpose: string;
  blurb: string;
  icon: typeof ShoppingBag;
  accent: string;
  needed: string[];
  blocked: string[];
  fields: { key: string; label: string; placeholder: string; kind?: "text" | "textarea" }[];
}[] = [
  {
    id: "kartsetu",
    brand: "KartSetu",
    purpose: "ORDER_DELIVERY",
    blurb: "Checkout only needs name, address, phone. Aadhaar / PAN / UPI are blocked.",
    icon: ShoppingBag,
    accent: "#c45c26",
    needed: ["customer_name", "delivery_address", "phone_number"],
    blocked: ["aadhaar_number", "pan_number", "upi_id"],
    fields: [
      { key: "customer_name", label: "Full name", placeholder: "Priya Sharma" },
      { key: "delivery_address", label: "Delivery address", placeholder: "12, FC Road, Pune" },
      { key: "phone_number", label: "Mobile", placeholder: "98765 43210" },
      { key: "aadhaar_number", label: "Aadhaar (should not be here)", placeholder: "XXXX XXXX XXXX" },
      { key: "pan_number", label: "PAN (should not be here)", placeholder: "AAAAA9999A" },
    ],
  },
  {
    id: "nivaas",
    brand: "Nivaas",
    purpose: "ACCOUNT_MANAGEMENT",
    blurb: "Account profile. PAN / Aadhaar / UPI are not required to keep an account.",
    icon: UserRound,
    accent: "#1d4e89",
    needed: ["customer_name", "email_address", "phone_number"],
    blocked: ["pan_number", "aadhaar_number", "upi_id"],
    fields: [
      { key: "customer_name", label: "Name", placeholder: "Priya Sharma" },
      { key: "email_address", label: "Email", placeholder: "priya@novamail.in" },
      { key: "phone_number", label: "Mobile", placeholder: "98765 43210" },
      { key: "pan_number", label: "PAN for ‘faster KYC’ (trap)", placeholder: "PRYPS4291K" },
    ],
  },
  {
    id: "paysetu_kyc",
    brand: "PaySetu KYC",
    purpose: "KYC_VERIFICATION",
    blurb: "This is the one site that may collect Aadhaar + PAN — purpose KYC_VERIFICATION.",
    icon: Wallet,
    accent: "#0b6b5b",
    needed: ["customer_name", "aadhaar_number", "pan_number", "phone_number"],
    blocked: ["face_embedding"],
    fields: [
      { key: "customer_name", label: "Name as per Aadhaar", placeholder: "Priya Sharma" },
      { key: "phone_number", label: "Registered mobile", placeholder: "98765 43210" },
      { key: "aadhaar_number", label: "Aadhaar number", placeholder: "XXXX XXXX XXXX" },
      { key: "pan_number", label: "PAN", placeholder: "AAAAA9999A" },
    ],
  },
  {
    id: "sahayak",
    brand: "Sahayak",
    purpose: "CUSTOMER_SUPPORT",
    blurb: "Support bot. Pasting Aadhaar/PAN into the ticket is a Shadow-AI leak path.",
    icon: MessageSquare,
    accent: "#5b2c6f",
    needed: ["ticket_id", "message", "customer_name"],
    blocked: ["aadhaar_number", "pan_number", "phone_number"],
    fields: [
      { key: "ticket_id", label: "Ticket ID", placeholder: "SUP-1902" },
      { key: "customer_name", label: "Your name", placeholder: "Priya Sharma" },
      {
        key: "message",
        label: "Message to the AI copilot",
        placeholder: "I cannot complete checkout…",
        kind: "textarea",
      },
      { key: "aadhaar_number", label: "Paste Aadhaar into CRM (trap)", placeholder: "XXXX XXXX XXXX" },
    ],
  },
];

const ALLOWED_FILL: Record<string, string> = {
  customer_name: "Priya Sharma",
  delivery_address: "12, FC Road, Pune 411005",
  phone_number: "9876543210",
  email_address: "priya.sharma@novamail.in",
  ticket_id: "SUP-1902",
  message: "Order ORD-88421 is delayed. Please update the ETA.",
};

type GateResult = {
  needless_count: number;
  block: boolean;
  user_message: string;
  soc_summary: string;
  verdicts: { field: string; pii_type: string; user_alert: string }[];
  incident?: { id: string };
  gate?: GateResult;
};

export default function LiveDemoPage() {
  const { autoheal, setAutoheal, refresh, inject } = useSentinel();
  const [siteId, setSiteId] = useState<SiteId>("kartsetu");
  const site = SITES.find((s) => s.id === siteId)!;
  const [values, setValues] = useState<Record<string, string>>({});
  const [focus, setFocus] = useState<string | null>(null);
  const [live, setLive] = useState<GateResult | null>(null);
  const [outcome, setOutcome] = useState<GateResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [step, setStep] = useState(1);

  const filledNeedless = useMemo(
    () => site.blocked.filter((k) => (values[k] || "").trim().length >= 4),
    [site, values]
  );

  async function watch(fields: string[]) {
    if (!fields.length) {
      setLive(null);
      return;
    }
    try {
      const r = await api<GateResult>("/api/gate/check", {
        method: "POST",
        body: JSON.stringify({
          service_id: siteId,
          fields,
          principal_id: "DP-PRIYA-0042",
        }),
      });
      setLive(r);
      await refresh();
    } catch {
      /* ignore */
    }
  }

  function onChange(key: string, v: string) {
    setValues((s) => ({ ...s, [key]: v }));
    setOutcome(null);
    if (site.blocked.includes(key) && v.trim().length >= 4) {
      watch([key]);
      setStep(3);
    }
  }

  function fillAllowed() {
    const next: Record<string, string> = {};
    for (const k of site.needed) {
      if (ALLOWED_FILL[k]) next[k] = ALLOWED_FILL[k];
    }
    setValues(next);
    setLive(null);
    setOutcome(null);
    setStep(2);
  }

  function pasteTrap() {
    const trap: Record<string, string> = { ...values };
    if (site.blocked.includes("aadhaar_number")) trap.aadhaar_number = "4991 1866 5248";
    if (site.blocked.includes("pan_number")) trap.pan_number = "PRYPS4291K";
    if (site.blocked.includes("upi_id")) trap.upi_id = "priya@paysetu";
    setValues(trap);
    watch(site.blocked);
    setStep(3);
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setStep(4);
    try {
      const fields = Object.entries(values)
        .filter(([, v]) => v.trim())
        .map(([k]) => k);
      const r = await api<GateResult & { incident?: { id: string }; gate?: GateResult }>("/api/gate/check", {
        method: "POST",
        body: JSON.stringify({
          service_id: siteId,
          fields,
          principal_id: "DP-PRIYA-0042",
          submit: true,
          payload: values,
        }),
      });
      const gate = r.gate || r;
      setOutcome({ ...gate, incident: r.incident });
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  const blocking = (live && live.block) || filledNeedless.length > 0;

  return (
    <div className="grid min-h-full grid-cols-12 gap-3 pb-8">
      <div className="col-span-12 lg:col-span-8">
        <div className="mb-3 flex flex-wrap gap-2">
          {SITES.map((s) => {
            const Icon = s.icon;
            const on = s.id === siteId;
            return (
              <button
                key={s.id}
                onClick={() => {
                  setSiteId(s.id);
                  setValues({});
                  setLive(null);
                  setOutcome(null);
                  setStep(1);
                }}
                className={clsx(
                  "flex items-center gap-2 border px-3 py-2 text-[12px]",
                  on ? "border-teal/60 bg-teal/10 text-ice" : "border-white/10 text-mute hover:text-ice"
                )}
              >
                <Icon size={14} style={{ color: s.accent }} />
                {s.brand}
              </button>
            );
          })}
        </div>

        <div className="overflow-hidden border border-white/10 bg-[#f6f1e8] text-[#1b1b1b]">
          <header
            className="flex items-center justify-between px-5 py-3 text-white"
            style={{ background: site.accent }}
          >
            <div>
              <div className="text-lg font-semibold tracking-wide">{site.brand}</div>
              <div className="text-[10px] uppercase tracking-[0.2em] opacity-80">
                NovaBharat Digital · {site.purpose}
              </div>
            </div>
            <div className="text-right text-[11px] opacity-90">
              {autoheal ? "DataSentinel Auto-Heal ON" : "DataSentinel watching · shield cold"}
            </div>
          </header>

          {site.id === "kartsetu" && (
            <div className="flex gap-4 border-b border-black/10 bg-white px-5 py-4">
              <Image
                src="/watch.png"
                alt="NB Watch Gold"
                width={88}
                height={88}
                className="h-[88px] w-[88px] object-cover"
                unoptimized
              />
              <div>
                <div className="text-[11px] uppercase tracking-widest text-[#c45c26]">In your bag</div>
                <div className="text-base font-semibold">NB Watch Gold</div>
                <div className="text-sm text-black/60">₹24,999 · 1 item · Prepaid</div>
              </div>
            </div>
          )}

          <form onSubmit={onSubmit} className="grid grid-cols-2 gap-3 bg-[#f6f1e8] p-5">
            {site.fields.map((f) => {
              const blocked = site.blocked.includes(f.key);
              const needed = site.needed.includes(f.key);
              const hot = focus === f.key && blocked;
              const val = values[f.key] || "";
              return (
                <label
                  key={f.key}
                  className={clsx("relative col-span-2 sm:col-span-1", f.kind === "textarea" && "sm:col-span-2")}
                >
                  <div className="mb-1 flex items-center justify-between text-[11px] font-medium">
                    <span>{f.label}</span>
                    {needed && (
                      <span className="inline-flex items-center gap-1 text-[#0b6b5b]">
                        <Check size={10} /> needed
                      </span>
                    )}
                    {blocked && (
                      <span className="inline-flex items-center gap-1 text-[#b42318]">
                        <Lock size={10} /> not required
                      </span>
                    )}
                  </div>
                  {f.kind === "textarea" ? (
                    <textarea
                      value={val}
                      onChange={(e) => onChange(f.key, e.target.value)}
                      onFocus={() => setFocus(f.key)}
                      rows={3}
                      placeholder={f.placeholder}
                      className="w-full border bg-white px-3 py-2 text-sm outline-none"
                      style={{
                        borderColor: hot || (blocked && val) ? "#b42318" : "#d7cfc4",
                        boxShadow: hot ? "0 0 0 3px rgba(180,35,24,0.15)" : undefined,
                      }}
                    />
                  ) : (
                    <input
                      value={val}
                      onChange={(e) => onChange(f.key, e.target.value)}
                      onFocus={() => setFocus(f.key)}
                      placeholder={f.placeholder}
                      className="w-full border bg-white px-3 py-2 text-sm outline-none"
                      style={{
                        borderColor: hot || (blocked && val) ? "#b42318" : "#d7cfc4",
                        boxShadow: hot ? "0 0 0 3px rgba(180,35,24,0.15)" : undefined,
                      }}
                    />
                  )}
                  {blocked && val.trim().length >= 4 && (
                    <div className="mt-1 flex items-start gap-1 text-[11px] leading-snug text-[#b42318]">
                      <AlertTriangle size={12} className="mt-0.5 shrink-0" />
                      {site.brand} does not need this for {site.purpose}. Do not enter it.
                    </div>
                  )}
                </label>
              );
            })}

            <div className="col-span-2 mt-1 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={fillAllowed}
                className="border border-black/20 bg-white px-3 py-2 text-[12px]"
              >
                1. Fill allowed fields
              </button>
              {site.blocked.length > 0 && site.id !== "paysetu_kyc" && (
                <button
                  type="button"
                  onClick={pasteTrap}
                  className="border border-[#b42318]/40 bg-[#b42318]/10 px-3 py-2 text-[12px] text-[#b42318]"
                >
                  2. Paste unnecessary Aadhaar
                </button>
              )}
              <button
                type="submit"
                disabled={busy}
                className="ml-auto px-4 py-2 text-[12px] font-semibold text-white"
                style={{ background: blocking ? "#b42318" : site.accent }}
              >
                {busy ? "Sending…" : blocking ? "Submit anyway (SOC will see it)" : "Place request"}
              </button>
            </div>
          </form>
        </div>

        {(live?.block || outcome) && (
          <div className="mt-3 grid grid-cols-2 gap-3">
            <div className="border border-crimson/40 bg-crimson/10 p-3">
              <div className="kicker text-crimson">Data Principal</div>
              <p className="mt-1 text-[12px] leading-relaxed">{(outcome || live)?.user_message}</p>
            </div>
            <div className="border border-gold/30 bg-black/40 p-3">
              <div className="kicker text-gold">Command Center / SOC</div>
              <p className="mt-1 text-[12px] leading-relaxed">{(outcome || live)?.soc_summary}</p>
              {outcome?.incident && (
                <div className="mt-2 flex flex-col gap-1">
                  <Link href={`/inspector?id=${outcome.incident.id}`} className="text-[11px] text-teal">
                    Open incident {outcome.incident.id} →
                  </Link>
                  <Link href="/sweep" className="text-[11px] text-teal">
                    See LIVE row + access log on Sweep →
                  </Link>
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      <div className="col-span-12 lg:col-span-4 flex flex-col gap-3">
        <div className="hud p-3">
          <div className="kicker">Judge walkthrough</div>
          <div className="mt-1 text-sm font-medium">Perfect 90-second demo</div>
          <ol className="mt-3 space-y-2 text-[12px] leading-relaxed text-ice/90">
            <Step n={1} on={step >= 1} text="Stay on KartSetu. Auto-Heal can stay OFF so the leak is visible." />
            <Step n={2} on={step >= 2} text="Click “Fill allowed fields”. Name / address / phone go green — needed." />
            <Step n={3} on={step >= 3} text="Click “Paste unnecessary Aadhaar”. The field locks red. Dual alert fires." />
            <Step n={4} on={step >= 4} text="Submit anyway → SOC incident. Then arm Auto-Heal and retry, or open SWEEP." />
          </ol>
          <div className="mt-3 flex flex-col gap-2">
            <button
              onClick={() => setAutoheal(!autoheal)}
              className={clsx(
                "flex items-center justify-center gap-2 border px-3 py-2 font-mono text-[11px] tracking-widest",
                autoheal ? "border-teal/50 text-teal" : "border-crimson/40 text-crimson"
              )}
            >
              {autoheal ? <Shield size={12} /> : <ShieldOff size={12} />}
              AUTO-HEAL {autoheal ? "ON" : "OFF"}
            </button>
            <button
              onClick={() => inject("aadhaar_leak")}
              className="border border-white/15 px-3 py-2 text-[11px] text-mute"
            >
              Or inject the same leak from chaos
            </button>
            <Link href="/sweep" className="border border-teal/30 px-3 py-2 text-center text-[11px] text-teal">
              After submit → Unnecessary Sweep
            </Link>
          </div>
        </div>

        <div className="hud p-3">
          <div className="kicker">Need(site, field)</div>
          <p className="mt-2 text-[12px] leading-relaxed text-mute">{site.blurb}</p>
          <div className="mt-3 space-y-1">
            {site.needed.map((k) => (
              <div key={k} className="flex items-center gap-2 font-mono text-[10px] text-[#3dff9a]">
                <Check size={10} /> {k}
              </div>
            ))}
            {site.blocked.map((k) => (
              <div key={k} className="flex items-center gap-2 font-mono text-[10px] text-crimson">
                <Lock size={10} /> {k}
              </div>
            ))}
          </div>
        </div>

        <div className="hud p-3">
          <div className="kicker flex items-center gap-1">
            <Sparkles size={10} /> Then show the contrast
          </div>
          <p className="mt-2 text-[12px] leading-relaxed text-mute">
            Switch to <span className="text-ice">PaySetu KYC</span>. The same Aadhaar field turns green —
            that website’s purpose actually needs it. That is the whole DPDPA Section 6 argument.
          </p>
        </div>
      </div>
    </div>
  );
}

function Step({ n, on, text }: { n: number; on: boolean; text: string }) {
  return (
    <li className="flex gap-2">
      <span
        className="flex h-5 w-5 shrink-0 items-center justify-center font-mono text-[10px]"
        style={{
          border: `1px solid ${on ? "#00f5d4" : "#3a4553"}`,
          color: on ? "#00f5d4" : "#7b8ba0",
        }}
      >
        {n}
      </span>
      <span className={on ? "text-ice" : "text-mute"}>{text}</span>
    </li>
  );
}
