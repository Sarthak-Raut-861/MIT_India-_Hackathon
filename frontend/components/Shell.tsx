"use client";

import Image from "next/image";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { clsx } from "clsx";
import { Activity, Shield, ShieldOff } from "lucide-react";
import { SentinelProvider, useSentinel } from "@/lib/store";
import { us } from "@/lib/api";

const NAV = [
  { href: "/demo", label: "DEMO LAB" },
  { href: "/", label: "MACRO" },
  { href: "/inspector", label: "INSPECTOR" },
  { href: "/remediation", label: "REMEDIATION" },
  { href: "/gate", label: "NEED GATE" },
  { href: "/verify", label: "API VERIFY" },
  { href: "/ttl", label: "TEMP TTL" },
  { href: "/sweep", label: "SWEEP" },
  { href: "/consent", label: "CONSENT" },
];

function Clock() {
  const [t, setT] = useState("");
  useEffect(() => {
    const tick = () =>
      setT(
        new Date().toLocaleString("en-IN", {
          timeZone: "Asia/Kolkata",
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
          day: "2-digit",
          month: "short",
        }) + " IST"
      );
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, []);
  return <span className="font-mono text-[11px] text-mute">{t}</span>;
}

function TopBar() {
  const path = usePathname();
  const { autoheal, setAutoheal, resetDemo, connected, posture } = useSentinel();
  return (
    <header className="relative z-10 flex h-14 shrink-0 items-center gap-3 border-b border-teal/15 bg-black/50 px-3 backdrop-blur-md">
      <div className="flex shrink-0 items-center gap-3">
        <Image src="/logo.png" alt="DataSentinel" width={36} height={36} className="h-9 w-9 object-contain" unoptimized />
        <div>
          <div className="text-sm font-semibold tracking-[0.18em]">DATASENTINEL</div>
          <div className="kicker">NovaBharat Digital · DPDPA 2023</div>
        </div>
      </div>
      <nav className="ml-3 flex min-w-0 flex-1 items-center gap-0.5 overflow-x-auto">
        {NAV.map((n) => {
          const active = n.href === "/" ? path === "/" : path.startsWith(n.href);
          return (
            <Link
              key={n.href}
              href={n.href}
              className={clsx(
                "shrink-0 whitespace-nowrap px-2.5 py-1 font-mono text-[11px] tracking-[0.18em]",
                n.href === "/demo" && !active && "border border-teal/25 text-teal/80",
                active ? "border border-teal/50 bg-teal/10 text-teal" : n.href === "/demo" ? "" : "text-mute hover:text-ice"
              )}
            >
              {n.label}
            </Link>
          );
        })}
      </nav>
      <div className="ml-auto flex shrink-0 items-center gap-2">
        <div className="hidden items-center gap-2 border border-teal/15 px-2 py-1 lg:flex">
          <Activity size={12} className={connected ? "text-teal" : "text-crimson"} />
          <span className="kicker">{connected ? "LIVE BUS" : "RECONNECTING"}</span>
          <span className="font-mono text-[11px] text-mute">{us(posture?.avg_latency_us || 0)} avg</span>
        </div>
        <button
          onClick={() => setAutoheal(!autoheal)}
          className={clsx(
            "flex shrink-0 items-center gap-2 border px-3 py-1.5 font-mono text-[11px] tracking-[0.16em]",
            autoheal ? "border-teal/50 bg-teal/10 text-teal" : "border-crimson/40 bg-crimson/10 text-crimson"
          )}
        >
          {autoheal ? <Shield size={12} /> : <ShieldOff size={12} />}
          AUTO-HEAL {autoheal ? "ON" : "OFF"}
        </button>
        <button
          onClick={() => resetDemo()}
          className="hidden shrink-0 whitespace-nowrap border border-white/10 px-3 py-1.5 font-mono text-[11px] tracking-[0.16em] text-mute hover:text-ice xl:block"
        >
          RESET DEMO
        </button>
        <Clock />
      </div>
    </header>
  );
}

export function Shell({ children }: { children: React.ReactNode }) {
  return (
    <SentinelProvider>
      <div className="relative z-10 flex h-screen flex-col overflow-hidden">
        <TopBar />
        <main className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden p-3">{children}</main>
      </div>
    </SentinelProvider>
  );
}
