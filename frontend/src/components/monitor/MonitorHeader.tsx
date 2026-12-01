import { Pause, Play, RefreshCw } from "lucide-react";
import { Link } from "react-router-dom";
import { ConnectionStatus } from "./ConnectionStatus";
import { formatClock } from "./model";
import { POLL_MS } from "./useLiveSecurityMonitor";
import type { ConnectionState } from "./types";

interface Props {
  connection: ConnectionState;
  attempt: number;
  paused: boolean;
  lastUpdated: Date | null;
  onTogglePause: () => void;
}

export function MonitorHeader({ connection, attempt, paused, lastUpdated, onTogglePause }: Props) {
  return (
    <header className="mon-head">
      <div className="mon-title">
        <nav aria-label="Fil d'Ariane" className="mon-crumbs"><span>Security Operations</span> <span aria-hidden="true">/</span> <Link to="/monitor" aria-current="page">Live Security Monitor</Link></nav>
        <h1>Live Security Monitor</h1>
        <p>Flux des décisions de sécurité en quasi temps réel</p>
      </div>
      <div className="mon-controls">
        <span className="mon-pill" title="Interrogation périodique de l'API ; le backend n'offre ni WebSocket ni SSE.">
          <RefreshCw aria-hidden="true" size={13} /> Polling contrôlé · {POLL_MS / 1000} s
        </span>
        <ConnectionStatus state={connection} attempt={attempt} />
        <button type="button" className="mon-btn" onClick={onTogglePause} aria-pressed={paused}>
          {paused ? <Play aria-hidden="true" size={14} /> : <Pause aria-hidden="true" size={14} />} {paused ? "Resume" : "Pause"}
        </button>
        <span className="mon-updated" aria-live="off">Dernière actualisation : <time>{lastUpdated ? formatClock(lastUpdated) : "—"}</time></span>
      </div>
    </header>
  );
}
