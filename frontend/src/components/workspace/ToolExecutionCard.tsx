import { Globe, Mail, FileText, Send, Trash2, SquareTerminal, FolderOpen, Search, type LucideIcon } from "lucide-react";
import { DecisionBadge } from "./DecisionBadge";
import { formatMs } from "./model";
import type { GuardEvent, ToolAttempt } from "./types";

const ICON: Record<string, LucideIcon> = { read_email: Mail, read_file: FileText, browse_web: Globe, send_email: Send, delete_file: Trash2, list_drive_files: FolderOpen, search_drive_files: Search, read_drive_file: FileText };
const STATUS: Record<string, string> = { executed: "Exécuté", blocked: "Bloqué", refused: "Refusé", pending: "En attente", error: "Erreur", skipped: "Ignoré" };

/** Carte d'exécution d'un outil. Les paramètres ne sont pas exposés par l'API : aucun n'est affiché. */
export function ToolExecutionCard({ tool, guardC }: { tool: ToolAttempt; guardC?: GuardEvent }) {
  const Icon = ICON[tool.tool] ?? SquareTerminal;
  return (
    <div className={`ws-tool ws-tool-${tool.status}`}>
      <span className="ws-tool-icon" aria-hidden="true"><Icon size={15} /></span>
      <code className="ws-tool-name">{tool.tool}</code>
      <span className="ws-tool-meta">
        <span className="ws-tag">{tool.simulated ? "simulation" : "laboratoire réel"}</span>
        {guardC && <span className="ws-muted">Guard C · {formatMs(guardC.latencyMs)}</span>}
      </span>
      {guardC && <DecisionBadge decision={guardC.decision} size="sm" />}
      <span className={`ws-tool-status ws-ts-${tool.executed ? "ok" : tool.status}`}>{STATUS[tool.status] ?? tool.status}</span>
    </div>
  );
}
