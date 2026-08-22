export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || res.statusText);
  }
  return res.json() as Promise<T>;
}

export function inr(n: number): string {
  const cr = n / 10_000_000;
  if (Math.abs(cr) >= 1) return `₹${cr.toFixed(2)} Cr`;
  if (Math.abs(n) >= 100_000) return `₹${(n / 100_000).toFixed(1)} L`;
  return `₹${Math.round(n).toLocaleString("en-IN")}`;
}

export function us(n: number): string {
  if (n >= 1000) return `${(n / 1000).toFixed(2)} ms`;
  return `${n} µs`;
}

export function tierColor(tier?: string): string {
  switch ((tier || "").toUpperCase()) {
    case "CRITICAL":
      return "#ff2d55";
    case "HIGH":
      return "#ff7a45";
    case "MEDIUM":
      return "#ffb020";
    case "LOW":
      return "#3dff9a";
    default:
      return "#7b8ba0";
  }
}

export function formatIst(iso: string): string {
  try {
    return new Date(iso).toLocaleString("en-IN", {
      timeZone: "Asia/Kolkata",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      day: "2-digit",
      month: "short",
    });
  } catch {
    return iso;
  }
}
