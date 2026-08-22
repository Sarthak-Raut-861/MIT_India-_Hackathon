"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";
import { api } from "./api";
import type {
  AccessLog,
  BehaviorSnapshot,
  TempSnapshot,
  Holding,
  Incident,
  Lineage,
  Posture,
  Principal,
  PrincipalAlert,
  PurposeSnapshot,
  Scenario,
  Service,
  SweepPayload,
  SweepSummary,
} from "./types";

type Sentinel = {
  posture: Posture | null;
  events: Incident[];
  lineage: Lineage | null;
  services: Service[];
  scenarios: Scenario[];
  principals: Principal[];
  autoheal: boolean;
  selectedId: string | null;
  setSelectedId: (id: string | null) => void;
  connected: boolean;
  inject: (scenario: string) => Promise<Incident>;
  setAutoheal: (enabled: boolean) => Promise<void>;
  resetDemo: () => Promise<void>;
  refresh: () => Promise<void>;
  chat: (message: string, incidentId?: string | null) => Promise<{ reply: string; source: string }>;
  remediate: (id: string, action: string) => Promise<Record<string, unknown>>;
  holdings: Holding[];
  sweepSummary: SweepSummary | null;
  purpose: PurposeSnapshot | null;
  behavior: BehaviorSnapshot | null;
  temp: TempSnapshot | null;
  tempPurge: () => Promise<Record<string, unknown>>;
  tempVerify: () => Promise<Record<string, unknown>>;
  principalAlerts: PrincipalAlert[];
  accessLogs: AccessLog[];
  maskAll: (principalId?: string | null) => Promise<Record<string, unknown>>;
  verifySweep: () => Promise<Record<string, unknown>>;
};

const Ctx = createContext<Sentinel | null>(null);

const EMPTY_POSTURE: Posture = {
  score: 98,
  open_risk: 0,
  tier: "LOW",
  exposure_inr: 0,
  exposure_cr: 0,
  autoheal: false,
  open_incidents: 0,
  healed_incidents: 0,
  counts: {},
  avg_latency_us: 0,
  started_at: new Date().toISOString(),
  tenant: "NovaBharat Digital Pvt. Ltd.",
  region: "India",
  dpdpa: "DPDPA 2023",
  history: [],
};

export function SentinelProvider({ children }: { children: React.ReactNode }) {
  const [posture, setPosture] = useState<Posture | null>(null);
  const [events, setEvents] = useState<Incident[]>([]);
  const [lineage, setLineage] = useState<Lineage | null>(null);
  const [services, setServices] = useState<Service[]>([]);
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [principals, setPrincipals] = useState<Principal[]>([]);
  const [autoheal, setAutohealState] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [connected, setConnected] = useState(false);
  const [holdings, setHoldings] = useState<Holding[]>([]);
  const [sweepSummary, setSweepSummary] = useState<SweepSummary | null>(null);
  const [purpose, setPurpose] = useState<PurposeSnapshot | null>(null);
  const [behavior, setBehavior] = useState<BehaviorSnapshot | null>(null);
  const [temp, setTemp] = useState<TempSnapshot | null>(null);
  const [principalAlerts, setPrincipalAlerts] = useState<PrincipalAlert[]>([]);
  const [accessLogs, setAccessLogs] = useState<AccessLog[]>([]);

  const refresh = useCallback(async () => {
    const [p, e, l, s, sc, pr, ah, sw, tmp] = await Promise.all([
      api<Posture>("/api/posture"),
      api<{ events: Incident[] }>("/api/events?limit=80"),
      api<Lineage>("/api/lineage"),
      api<{ services: Service[] }>("/api/services"),
      api<{ scenarios: Scenario[] }>("/api/chaos/scenarios"),
      api<{ principals: Principal[] }>("/api/principals"),
      api<{ enabled: boolean }>("/api/autoheal"),
      api<SweepPayload>("/api/sweep"),
      api<TempSnapshot>("/api/temp"),
    ]);
    setPosture(p);
    setEvents(e.events);
    setLineage(l);
    setServices(s.services);
    setScenarios(sc.scenarios);
    setPrincipals(pr.principals);
    setAutohealState(ah.enabled);
    setSweepSummary(sw.summary);
    setHoldings(sw.holdings);
    setPurpose(sw.purpose || null);
    setBehavior(sw.behavior || null);
    setPrincipalAlerts(sw.alerts || []);
    setAccessLogs(sw.access_logs || []);
    setTemp(tmp);
  }, []);

  useEffect(() => {
    refresh().catch(() => undefined);
    const es = new EventSource("/api/stream");
    es.addEventListener("snapshot", (ev) => {
      try {
        const data = JSON.parse((ev as MessageEvent).data);
        if (data.posture) setPosture(data.posture);
        if (data.lineage) setLineage(data.lineage);
        if (data.services) setServices(data.services);
        if (typeof data.autoheal === "boolean") setAutohealState(data.autoheal);
        if (data.sweep?.summary) setSweepSummary(data.sweep.summary);
        if (data.sweep?.holdings) setHoldings(data.sweep.holdings);
        if (data.sweep?.purpose) setPurpose(data.sweep.purpose);
        if (data.sweep?.behavior) setBehavior(data.sweep.behavior);
        if (data.sweep?.alerts) setPrincipalAlerts(data.sweep.alerts);
        if (data.sweep?.access_logs) setAccessLogs(data.sweep.access_logs);
        setConnected(true);
      } catch {
        /* ignore */
      }
    });
    es.addEventListener("incident", (ev) => {
      try {
        const inc = JSON.parse((ev as MessageEvent).data) as Incident;
        setEvents((prev) => [inc, ...prev.filter((x) => x.id !== inc.id)].slice(0, 80));
        if (inc.kind === "violation") setSelectedId((cur) => cur || inc.id);
      } catch {
        /* ignore */
      }
    });
    es.addEventListener("posture", (ev) => {
      try {
        setPosture(JSON.parse((ev as MessageEvent).data));
      } catch {
        /* ignore */
      }
    });
    es.addEventListener("lineage", (ev) => {
      try {
        setLineage(JSON.parse((ev as MessageEvent).data));
      } catch {
        /* ignore */
      }
    });
    es.addEventListener("autoheal", (ev) => {
      try {
        setAutohealState(JSON.parse((ev as MessageEvent).data).enabled);
      } catch {
        /* ignore */
      }
    });
    es.addEventListener("temp", (ev) => {
      try {
        setTemp(JSON.parse((ev as MessageEvent).data));
      } catch {
        /* ignore */
      }
    });
    es.addEventListener("sweep", (ev) => {
      try {
        const data = JSON.parse((ev as MessageEvent).data);
        if (data.summary) setSweepSummary(data.summary);
        if (data.holdings) setHoldings(data.holdings);
        if (data.purpose) setPurpose(data.purpose);
        if (data.behavior) setBehavior(data.behavior);
        if (data.alerts) setPrincipalAlerts(data.alerts);
        if (data.access_logs) setAccessLogs(data.access_logs);
      } catch {
        /* ignore */
      }
    });
    es.addEventListener("access_log", (ev) => {
      try {
        const line = JSON.parse((ev as MessageEvent).data) as AccessLog;
        setAccessLogs((prev) => [line, ...prev.filter((x) => x.incident_id !== line.incident_id)].slice(0, 40));
      } catch {
        /* ignore */
      }
    });
    es.addEventListener("principal_alert", (ev) => {
      try {
        const a = JSON.parse((ev as MessageEvent).data) as PrincipalAlert;
        setPrincipalAlerts((prev) => [a, ...prev.filter((x) => x.id !== a.id)].slice(0, 30));
      } catch {
        /* ignore */
      }
    });
    es.addEventListener("reset", () => {
      refresh().catch(() => undefined);
      setSelectedId(null);
    });
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);
    const poll = setInterval(() => {
      api<Posture>("/api/posture").then(setPosture).catch(() => undefined);
      api<{ events: Incident[] }>("/api/events?limit=40")
        .then((r) => setEvents(r.events))
        .catch(() => undefined);
      api<SweepPayload>("/api/sweep")
        .then((sw) => {
          setSweepSummary(sw.summary);
          setHoldings(sw.holdings);
          setPurpose(sw.purpose || null);
          setBehavior(sw.behavior || null);
          setPrincipalAlerts(sw.alerts || []);
          if (sw.access_logs) setAccessLogs(sw.access_logs);
        })
        .catch(() => undefined);
      api<TempSnapshot>("/api/temp").then(setTemp).catch(() => undefined);
    }, 4000);
    return () => {
      es.close();
      clearInterval(poll);
    };
  }, [refresh]);

  const inject = useCallback(async (scenario: string) => {
    const inc = await api<Incident>("/api/chaos/inject", {
      method: "POST",
      body: JSON.stringify({ scenario }),
    });
    setSelectedId(inc.id);
    return inc;
  }, []);

  const setAutoheal = useCallback(async (enabled: boolean) => {
    const r = await api<{ enabled: boolean }>("/api/autoheal", {
      method: "POST",
      body: JSON.stringify({ enabled }),
    });
    setAutohealState(r.enabled);
  }, []);

  const resetDemo = useCallback(async () => {
    await api("/api/demo/reset", { method: "POST" });
    setSelectedId(null);
    await refresh();
  }, [refresh]);

  const chat = useCallback(async (message: string, incidentId?: string | null) => {
    return api<{ reply: string; source: string }>("/api/copilot/chat", {
      method: "POST",
      body: JSON.stringify({ message, incident_id: incidentId || undefined }),
    });
  }, []);

  const remediate = useCallback(async (id: string, action: string) => {
    const r = await api<Record<string, unknown>>(`/api/remediate/${id}`, {
      method: "POST",
      body: JSON.stringify({ action }),
    });
    await refresh();
    return r;
  }, [refresh]);

  const tempPurge = useCallback(async () => {
    const r = await api<Record<string, unknown>>("/api/temp/purge", { method: "POST", body: "{}" });
    await refresh();
    return r;
  }, [refresh]);

  const tempVerify = useCallback(async () => {
    const r = await api<Record<string, unknown>>("/api/temp/verify", { method: "POST", body: "{}" });
    await refresh();
    return r;
  }, [refresh]);

  const maskAll = useCallback(async (principalId?: string | null) => {
    const r = await api<Record<string, unknown>>("/api/sweep/mask", {
      method: "POST",
      body: JSON.stringify({ principal_id: principalId || null }),
    });
    await refresh();
    return r;
  }, [refresh]);

  const verifySweep = useCallback(async () => {
    const r = await api<Record<string, unknown>>("/api/sweep/verify", { method: "POST" });
    await refresh();
    return r;
  }, [refresh]);

  const value = useMemo<Sentinel>(
    () => ({
      posture: posture || EMPTY_POSTURE,
      events,
      lineage,
      services,
      scenarios,
      principals,
      autoheal,
      selectedId,
      setSelectedId,
      connected,
      inject,
      setAutoheal,
      resetDemo,
      refresh,
      chat,
      remediate,
      holdings,
      sweepSummary,
      purpose,
      behavior,
      temp,
      tempPurge,
      tempVerify,
      principalAlerts,
      accessLogs,
      maskAll,
      verifySweep,
    }),
    [
      posture,
      events,
      lineage,
      services,
      scenarios,
      principals,
      autoheal,
      selectedId,
      connected,
      inject,
      setAutoheal,
      resetDemo,
      refresh,
      chat,
      remediate,
      holdings,
      sweepSummary,
      purpose,
      behavior,
      temp,
      tempPurge,
      tempVerify,
      principalAlerts,
      accessLogs,
      maskAll,
      verifySweep,
    ]
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSentinel() {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useSentinel outside provider");
  return ctx;
}

export function useSelected(): Incident | null {
  const { events, selectedId } = useSentinel();
  return events.find((e) => e.id === selectedId) || events.find((e) => e.kind === "violation") || null;
}
