"use client";

import { inr, tierColor } from "@/lib/api";
import { useSentinel } from "@/lib/store";

export function PostureRing() {
  const { posture } = useSentinel();
  const score = posture?.score ?? 0;
  const r = 72;
  const c = 2 * Math.PI * r;
  const offset = c - (score / 100) * c;
  const color =
    score >= 80 ? "#00f5d4" : score >= 50 ? "#ffb020" : "#ff2d55";

  return (
    <div className="flex flex-col items-center">
      <div className="relative">
        <svg width="200" height="200" viewBox="0 0 200 200">
          <circle cx="100" cy="100" r={r} stroke="rgba(0,245,212,0.12)" strokeWidth="10" fill="none" />
          <circle
            cx="100"
            cy="100"
            r={r}
            stroke={color}
            strokeWidth="10"
            fill="none"
            strokeLinecap="round"
            strokeDasharray={c}
            strokeDashoffset={offset}
            transform="rotate(-90 100 100)"
            style={{ filter: `drop-shadow(0 0 8px ${color})`, transition: "stroke-dashoffset 0.6s ease" }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <div className="kicker">Posture</div>
          <div className="font-mono text-5xl font-semibold tabular-nums" style={{ color }}>
            {score.toFixed(0)}
          </div>
          <div className="text-xs text-mute">/ 100</div>
        </div>
      </div>
      <div className="mt-1 grid w-full grid-cols-2 gap-2 text-center">
        <div className="border border-teal/10 bg-black/30 px-2 py-2">
          <div className="kicker">Open exposure</div>
          <div
            className="font-mono text-lg tabular-nums"
            style={{ color: (posture?.exposure_inr || 0) > 0 ? "#ff2d55" : "#3dff9a" }}
          >
            {inr(posture?.exposure_inr || 0)}
          </div>
        </div>
        <div className="border border-teal/10 bg-black/30 px-2 py-2">
          <div className="kicker">Open risk</div>
          <div className="font-mono text-lg tabular-nums" style={{ color: tierColor(posture?.tier) }}>
            {(posture?.open_risk || 0).toFixed(0)}
          </div>
        </div>
      </div>
    </div>
  );
}
