"use client";

import { FormEvent, useState } from "react";
import { useSentinel, useSelected } from "@/lib/store";

export function CopilotChat({ compact = false }: { compact?: boolean }) {
  const { chat } = useSentinel();
  const selected = useSelected();
  const [input, setInput] = useState("");
  const [log, setLog] = useState<{ role: string; content: string; source?: string }[]>([
    {
      role: "assistant",
      content:
        "Copilot online. Decisions are deterministic Python rules — I only translate them into DPDPA language. Ask about this incident, Section 6, crypto-shredding, or ₹ exposure.",
      source: "deterministic",
    },
  ]);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    const msg = input.trim();
    if (!msg) return;
    setInput("");
    setLog((l) => [...l, { role: "user", content: msg }]);
    setBusy(true);
    try {
      const r = await chat(msg, selected?.id);
      setLog((l) => [...l, { role: "assistant", content: r.reply, source: r.source }]);
    } catch (err) {
      setLog((l) => [
        ...l,
        { role: "assistant", content: err instanceof Error ? err.message : "copilot error" },
      ]);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex h-full flex-col">
      <div className={compact ? "max-h-40 space-y-2 overflow-auto" : "flex-1 space-y-2 overflow-auto"}>
        {log.map((m, i) => (
          <div
            key={i}
            className={
              m.role === "user"
                ? "ml-6 border border-teal/20 bg-teal/5 px-2 py-1.5 text-[12px]"
                : "mr-4 border border-white/10 bg-black/40 px-2 py-1.5 text-[12px] leading-relaxed text-ice/90"
            }
          >
            {m.role === "assistant" && (
              <div className="kicker mb-1">{m.source === "openai" ? "LLM · optional" : "Deterministic translator"}</div>
            )}
            {m.content}
          </div>
        ))}
        {busy && <div className="kicker px-1">thinking…</div>}
      </div>
      <form onSubmit={onSubmit} className="mt-2 flex gap-2">
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask: why is this Section 8(5)?"
          className="flex-1 border border-teal/20 bg-black/50 px-2 py-1.5 text-[12px] outline-none focus:border-teal/60"
        />
        <button className="border border-teal/40 bg-teal/10 px-3 py-1.5 text-[11px] tracking-widest text-teal">
          SEND
        </button>
      </form>
    </div>
  );
}
