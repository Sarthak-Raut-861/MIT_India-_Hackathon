"use client";

import { clsx } from "clsx";
import { useRouter } from "next/navigation";
import { tierColor, us } from "@/lib/api";
import { useSentinel } from "@/lib/store";

export function EventTicker() {
  const { events, setSelectedId, selectedId } = useSentinel();
  const router = useRouter();
  return (
    <div className="flex h-full flex-col">
      <div className="mb-2 flex items-center justify-between">
        <div className="kicker">Live event bus</div>
        <div className="kicker">{events.length} buffered</div>
      </div>
      <div className="flex-1 space-y-1 overflow-auto pr-1">
        {events.slice(0, 40).map((e) => {
          const critical = e.kind === "violation";
          const color = critical ? tierColor(e.risk?.tier) : "#3dff9a";
          return (
            <button
              key={e.id}
              onClick={() => {
                setSelectedId(e.id);
                if (critical) router.push(`/inspector?id=${e.id}`);
              }}
              className={clsx(
                "flex w-full items-center gap-2 border px-2 py-1.5 text-left transition",
                selectedId === e.id ? "border-teal/50 bg-teal/10" : "border-transparent hover:border-teal/20 hover:bg-white/5"
              )}
            >
              <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: color }} />
              <span className="w-[92px] font-mono text-[10px] text-mute">{e.id.replace("INC-", "")}</span>
              <span className="w-24 truncate text-[11px]">{e.service_name}</span>
              <span className="flex-1 truncate text-[11px] text-mute">{e.endpoint}</span>
              <span className="font-mono text-[10px]" style={{ color }}>
                {critical ? `${e.risk?.tier} ${e.risk?.score}` : "ALLOW"}
              </span>
              <span className="w-16 text-right font-mono text-[10px] text-mute">{us(e.latency_us)}</span>
              {e.scenario === "live_form" && <span className="text-[9px] tracking-wider text-teal">LIVE</span>}
              {e.autohealed && <span className="text-[9px] tracking-wider text-teal">HEALED</span>}
            </button>
          );
        })}
      </div>
    </div>
  );
}
