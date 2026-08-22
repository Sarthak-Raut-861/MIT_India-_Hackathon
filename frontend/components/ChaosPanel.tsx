"use client";

import { useState } from "react";
import { AlertTriangle, Bot, Check, ExternalLink, Eye, FileCheck, Fingerprint, GitBranch, History, KeyRound, Radio, ScanFace, ScrollText, ShieldCheck, Timer, TimerOff } from "lucide-react";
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

export function ChaosPanel() {
  const { scenarios, inject } = useSentinel();
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function run(id: string) {
    setBusy(id);
    setErr(null);
    try {
      await inject(id);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "inject failed");
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="flex h-full flex-col gap-2">
      <div className="flex items-center gap-2">
        <AlertTriangle size={12} className="text-crimson" />
        <div className="kicker">Interactive chaos simulator</div>
      </div>
      <div className="grid grid-cols-1 gap-1.5">
        {scenarios.map((s) => {
          const Icon = ICONS[s.icon] || AlertTriangle;
          const crit = s.severity === "CRITICAL";
          return (
            <button
              key={s.id}
              disabled={busy !== null}
              onClick={() => run(s.id)}
              className={clsx(
                "group flex items-start gap-2 border px-2 py-2 text-left transition hover:bg-white/5 disabled:opacity-60",
                crit ? "border-crimson/30" : "border-teal/15"
              )}
            >
              <Icon size={14} className={crit ? "mt-0.5 text-crimson" : "mt-0.5 text-teal"} />
              <div className="min-w-0 flex-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-[12px] font-medium">{s.title}</span>
                  <span className="kicker" style={{ color: crit ? "#ff2d55" : "#ffb020" }}>
                    {busy === s.id ? "INJECT…" : s.severity}
                  </span>
                </div>
                <div className="truncate text-[10px] text-mute">{s.subtitle}</div>
              </div>
            </button>
          );
        })}
      </div>
      {err && <div className="text-[11px] text-crimson">{err}</div>}
    </div>
  );
}
