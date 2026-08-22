"use client";

import { useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  Bot,
  Check,
  ExternalLink,
  Eye,
  FileCheck,
  Fingerprint,
  GitBranch,
  History,
  KeyRound,
  Radio,
  ScanFace,
  ScrollText,
  ShieldCheck,
  Timer,
  TimerOff,
} from "lucide-react";
import { HudPanel } from "@/components/HudPanel";
import { useSentinel } from "@/lib/store";
import { clsx } from "clsx";

const ICONS: Record<string, typeof Fingerprint> = {
  fingerprint: Fingerprint,
  bot: Bot,
  "git-branch": GitBranch,
  "timer-off": TimerOff,
  radio: Radio,
  "scan-face": ScanFace,
  "scroll-text": ScrollText,
  check: Check,
  eye: Eye,
  "shield-check": ShieldCheck,
  "external-link": ExternalLink,
  "key-round": KeyRound,
  timer: Timer,
  history: History,
  "file-check": FileCheck,
};

const CATEGORIES: { key: string; label: string; color: string; blurb: string; href: string }[] = [
  {
    key: "privacy",
    label: "PII PRIVACY LEAKS",
    color: "#ff2d55",
    blurb: "Plaintext Indian + foreign identifiers crossing trust boundaries (DPDPA §8(5)).",
    href: "/inspector",
  },
  {
    key: "purpose",
    label: "PURPOSE & RETENTION",
    color: "#ffb020",
    blurb: "Stored data reused for another purpose, or kept past its retention limit (§6, §8(7)).",
    href: "/sweep",
  },
  {
    key: "api",
    label: "API BEHAVIOR",
    color: "#c084fc",
    blurb: "The API returns fields / PII / third-party pings it wasn't called for — verified per call.",
    href: "/verify",
  },
  {
    key: "temp",
    label: "TEMP DATA TTL",
    color: "#4f8cff",
    blurb: "Short-lived data (OTP, session, docs) that outlived its TTL — erasure by design (§8(7)).",
    href: "/ttl",
  },
  {
    key: "control",
    label: "CONTROL",
    color: "#3dff9a",
    blurb: "Policy-conformant happy path — the green baseline.",
    href: "/",
  },
];

export default function DemoLabPage() {
  const { scenarios, inject } = useSentinel();
  const [busy, setBusy] = useState<string | null>(null);
  const [last, setLast] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function run(id: string) {
    setBusy(id);
    setErr(null);
    try {
      const inc = await inject(id);
      setLast(inc.id);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "inject failed");
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="grid min-h-full grid-cols-12 gap-3 pb-8">
      <HudPanel kicker="All demo injects" title="Demo Lab — inject every scenario" className="col-span-12">
        <p className="mb-3 text-[12px] leading-relaxed text-mute">
          One-click chaos injects for every pipeline DataSentinel defends: PII privacy leaks,
          purpose &amp; retention, API behavior verification, and the temp-data TTL lifecycle.
          Click any inject — it rides the real proxy pipeline (detect → trace → explain →
          remediate → verify) and lands in the INSPECTOR queue.
        </p>
        <div className="mb-3 flex flex-wrap gap-2">
          {last && (
            <Link href={`/inspector?id=${last}`} className="border border-teal/40 px-2 py-1 font-mono text-[10px] text-teal">
              Last incident {last} → open in INSPECTOR
            </Link>
          )}
          <Link href="/verify" className="border border-teal/20 px-2 py-1 font-mono text-[10px] text-mute hover:text-teal">
            API VERIFY →
          </Link>
          <Link href="/ttl" className="border border-teal/20 px-2 py-1 font-mono text-[10px] text-mute hover:text-teal">
            TEMP TTL →
          </Link>
          <Link href="/sweep" className="border border-teal/20 px-2 py-1 font-mono text-[10px] text-mute hover:text-teal">
            PURPOSE REGISTRY / SWEEP →
          </Link>
        </div>
        {err && <div className="mb-2 text-[11px] text-crimson">{err}</div>}
      </HudPanel>

      {CATEGORIES.map((cat) => {
        const items = scenarios.filter((s) => (s.category || "privacy") === cat.key);
        if (items.length === 0) return null;
        return (
          <div key={cat.key} className="col-span-12 lg:col-span-4">
            <HudPanel kicker="Demo group" title={cat.label} className="h-full">
              <div
                className="mb-2 border-l-2 pl-2 text-[10px] leading-relaxed text-mute"
                style={{ borderColor: cat.color }}
              >
                {cat.blurb}
              </div>
              <div className="space-y-1.5">
                {items.map((s) => {
                  const Icon = ICONS[s.icon] || AlertTriangle;
                  const crit = s.severity === "CRITICAL";
                  return (
                    <button
                      key={s.id}
                      disabled={busy !== null}
                      onClick={() => run(s.id)}
                      className={clsx(
                        "group w-full border px-2.5 py-2 text-left transition hover:bg-white/5 disabled:opacity-60",
                        crit ? "border-crimson/30" : "border-teal/15"
                      )}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-2">
                          <Icon size={14} className={crit ? "shrink-0 text-crimson" : "shrink-0 text-teal"} />
                          <span className="truncate text-[12px] font-medium">{s.title}</span>
                        </div>
                        <span className="kicker shrink-0" style={{ color: crit ? "#ff2d55" : "#ffb020" }}>
                          {busy === s.id ? "INJECT…" : s.severity}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[10px] text-mute">{s.subtitle}</div>
                      <div className="mt-1 text-[10px] leading-relaxed text-ice/60">{s.blurb}</div>
                    </button>
                  );
                })}
              </div>
            </HudPanel>
          </div>
        );
      })}
    </div>
  );
}
