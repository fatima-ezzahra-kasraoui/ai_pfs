import type { AuditEvent } from "../../types";

/**
 * Événement du Live Security Monitor, normalisé depuis GET /api/audit/events (seule source d'événements du backend).
 * Champs RÉELLEMENT fournis : horodatage, module (Guard), catégorie, niveau de risque, décision, référence.
 * Non fournis par ce endpoint (donc absents ici, jamais inventés) : score, règle, justification, latence, session, extrait.
 */
export interface MonitorEvent {
  id: string;
  /** ISO d'origine, pour l'affichage. */
  timestamp: string;
  /** Epoch en ms, pour le tri et les fenêtres temporelles. */
  ts: number;
  module: string;
  category: string;
  risk: "low" | "medium" | "high" | null;
  decision: string;
  /** Correlation ID ; pour un événement de simulation, identifiant de simulation (voir AuditReadController). */
  reference: string;
  /** `null` tant que le backend ne renseigne pas l'acteur (il renvoie aujourd'hui « Non renseigne »). */
  agent: string | null;
}

export type ConnectionState = "connecting" | "connected" | "reconnecting" | "disconnected" | "paused";
export type TimeWindow = "all" | "5m" | "15m" | "1h" | "24h";

export interface MonitorFilters {
  search: string;
  decision: string;
  guard: string;
  category: string;
  risk: string;
  window: TimeWindow;
}
export const EMPTY_FILTERS: MonitorFilters = { search: "", decision: "", guard: "", category: "", risk: "", window: "all" };

export type { AuditEvent };
