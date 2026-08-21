"use client";

import { tierColor, us } from "@/lib/api";
import { useSentinel } from "@/lib/store";

export function ServiceGrid() {
  const { services } = useSentinel();
  return (
    <div className="grid grid-cols-2 gap-2">
      {services.map((s) => {
        const color = s.status === "OK" ? "#3dff9a" : tierColor(s.status);
        return (
          <div key={s.id} className="border border-teal/10 bg-black/30 px-2 py-2">
            <div className="flex items-center justify-between">
              <div className="text-[12px] font-medium">{s.name}</div>
              <span className="h-1.5 w-1.5 rounded-full" style={{ background: color }} />
            </div>
            <div className="kicker mt-0.5">{s.role}</div>
            <div className="mt-1 flex items-center justify-between font-mono text-[10px] text-mute">
              <span style={{ color }}>{s.status}</span>
              <span>{s.last_latency_us != null ? us(s.last_latency_us) : "—"}</span>
            </div>
          </div>
        );
      })}
    </div>
  );
}
