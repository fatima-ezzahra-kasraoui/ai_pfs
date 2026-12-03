import type { AuditEvent } from "../../types";
import { EMPTY_FILTERS, type MonitorEvent, type MonitorFilters, type TimeWindow } from "./types";

export const WINDOW_MS: Record<Exclude<TimeWindow, "all">, number> = { "5m": 300_000, "15m": 900_000, "1h": 3_600_000, "24h": 86_400_000 };
export const WINDOW_LABEL: Record<TimeWindow, string> = { all: "Toute la période", "5m": "5 dernières min", "15m": "15 dernières min", "1h": "Dernière heure", "24h": "Dernières 24 h" };
export const GUARD_NAME: Record<string, string> = { A: "Input Guard", B: "External Content Guard", C: "Tool & Action Guard", D: "Output & Data Guard", ENGINE: "Decision Engine" };
export const GUARD_SHORT: Record<string, string> = { A: "Input", B: "Content", C: "Tool & Action", D: "Output", ENGINE: "Engine" };
export const CATEGORY_LABEL: Record<string, string> = { direct_injection: "direct_injection", indirect_injection: "indirect_injection", data_leak: "data_leak", tool_abuse: "tool_abuse", none: "—" };
export const RISK_LABEL: Record<string, string> = { low: "Faible", medium: "Moyen", high: "Élevé" };
const PLACEHOLDER_ACTORS = new Set(["", "non renseigne", "non renseigné", "unknown", "n/a"]);

/** Accepte une chaîne ISO ou un nombre (secondes ou millisecondes depuis l'epoch) ; NaN si illisible. */
export function parseTime(value: unknown): number {
  if (typeof value === "number") return value < 1e11 ? value * 1000 : value;
  if (typeof value === "string") return Date.parse(value);
  return Number.NaN;
}

/** Normalise une ligne d'audit ; renvoie `null` pour une ligne inexploitable (jamais de valeur de remplacement inventée). */
export function normalizeEvent(e: AuditEvent): MonitorEvent | null {
  if (!e || typeof e.id !== "string" || typeof e.module !== "string" || typeof e.decision !== "string") return null;
  const ts = parseTime(e.timestamp);
  if (Number.isNaN(ts)) return null;
  const actor = typeof e.actor === "string" ? e.actor.trim() : "";
  return {
    id: e.id,
    timestamp: typeof e.timestamp === "string" ? e.timestamp : new Date(ts).toISOString(),
    ts,
    module: e.module,
    category: typeof e.action === "string" && e.action ? e.action : "none",
    risk: e.result === "low" || e.result === "medium" || e.result === "high" ? e.result : null,
    decision: e.decision,
    reference: typeof e.reference === "string" && e.reference ? e.reference : e.id,
    agent: PLACEHOLDER_ACTORS.has(actor.toLowerCase()) ? null : actor,
  };
}

export const sortDesc = (events: MonitorEvent[]): MonitorEvent[] => [...events].sort((a, b) => b.ts - a.ts || (a.id < b.id ? -1 : 1));

export function activeFilterCount(f: MonitorFilters): number {
  return (Object.keys(EMPTY_FILTERS) as (keyof MonitorFilters)[]).filter((k) => f[k] !== EMPTY_FILTERS[k] && f[k].trim() !== "").length;
}

export function applyFilters(events: MonitorEvent[], f: MonitorFilters, now: number): MonitorEvent[] {
  const q = f.search.trim().toLowerCase();
  const since = f.window === "all" ? -Infinity : now - WINDOW_MS[f.window];
  return events.filter(
    (e) =>
      (!f.decision || e.decision === f.decision) &&
      (!f.guard || e.module === f.guard) &&
      (!f.category || e.category === f.category) &&
      (!f.risk || e.risk === f.risk) &&
      e.ts >= since &&
      (!q || e.reference.toLowerCase().includes(q) || e.id.toLowerCase().includes(q) || (e.agent ?? "").toLowerCase().includes(q)),
  );
}

export interface WindowCount { count: number; /** faux si la fenêtre dépasse ce qui est chargé : le compte est alors un minimum */ complete: boolean }

/**
 * Compte, parmi les événements CHARGÉS, ceux d'une fenêtre récente. La fenêtre est « complète » si tout l'historique est
 * chargé ou si le plus ancien événement chargé précède son début ; sinon le résultat est un minimum (affiché « ≥ »).
 */
export function countInWindow(events: MonitorEvent[], now: number, windowMs: number, total: number, pred: (e: MonitorEvent) => boolean = () => true): WindowCount {
  const start = now - windowMs;
  const oldest = events.reduce((m, e) => Math.min(m, e.ts), Infinity);
  return { count: events.filter((e) => e.ts >= start && e.ts <= now + 60_000 && pred(e)).length, complete: events.length >= total || oldest <= start };
}

/** Répartition par minute des `minutes` dernières minutes (index 0 = la plus ancienne). */
export function perMinuteBuckets(events: MonitorEvent[], now: number, minutes = 15): number[] {
  const buckets = new Array<number>(minutes).fill(0);
  for (const e of events) {
    const age = Math.floor((now - e.ts) / 60_000);
    if (age >= 0 && age < minutes) buckets[minutes - 1 - age] += 1;
  }
  return buckets;
}

export function shortId(id: string): string {
  return id.length > 14 ? `${id.slice(0, 6)}…${id.slice(-4)}` : id;
}

const pad = (n: number, w = 2) => String(n).padStart(w, "0");
export function formatTime(ts: number): string {
  const d = new Date(ts);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}
export function formatDay(ts: number, now: number): string | null {
  const d = new Date(ts), n = new Date(now);
  return d.toDateString() === n.toDateString() ? null : `${pad(d.getDate())}/${pad(d.getMonth() + 1)}`;
}
export const formatClock = (d: Date): string => `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
