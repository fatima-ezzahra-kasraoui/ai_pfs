import { Bot, Cpu, PanelLeft, PanelRight, ShieldCheck } from "lucide-react";
import { useAsync } from "../../hooks";
import { systemService } from "../../services/api";

const SERVICE_LABEL = { UP: "opérationnel", DEGRADED: "dégradé", DOWN: "hors service" } as const;

interface Props {
  onToggleList: () => void;
  onToggleInspector: () => void;
  listOpen: boolean;
  inspectorOpen: boolean;
}

/**
 * En-tête de l'agent. Seules des informations réelles sont affichées : le mode de protection est une constante du
 * backend (WorkspaceController : protected / e3), l'état du service IA vient de /api/system/services. Le modèle
 * et le fournisseur ne sont pas exposés par l'API Workspace : ils sont signalés comme indisponibles, jamais devinés.
 */
export function WorkspaceHeader({ onToggleList, onToggleInspector, listOpen, inspectorOpen }: Props) {
  const { state } = useAsync((signal) => systemService.health(signal));
  const ai = state.status === "ready" ? state.data.services.find((s) => s.name === "Service IA") : undefined;
  return (
    <header className="ws-agent">
      <button type="button" className="ws-toggle ws-toggle-list" aria-label="Afficher les conversations" aria-pressed={listOpen} onClick={onToggleList}><PanelLeft aria-hidden="true" size={17} /></button>
      <span className="ws-agent-icon" aria-hidden="true"><Bot size={20} /></span>
      <div className="ws-agent-id">
        <h1>Assistant AgentShield</h1>
        <p>Lecture d'e-mails et de fichiers, navigation web contrôlée</p>
      </div>
      <ul className="ws-chips" aria-label="État de l'agent">
        <li className="ws-chip ws-chip-protect"><ShieldCheck aria-hidden="true" size={13} /> Protégé · E3</li>
        <li className="ws-chip ws-chip-muted" title="Le modèle et son fournisseur ne sont pas exposés par l'API Workspace."><Cpu aria-hidden="true" size={13} /> Modèle LLM : non exposé</li>
        <li className={`ws-chip${ai ? ` ws-chip-${ai.status.toLowerCase()}` : " ws-chip-muted"}`} title={ai?.detail ?? undefined}>
          <span className="ws-dot" aria-hidden="true" /> Service IA : {ai ? SERVICE_LABEL[ai.status] : state.status === "loading" ? "vérification…" : "indisponible"}
        </li>
      </ul>
      <button type="button" className="ws-toggle ws-toggle-inspector" aria-label="Afficher le Security Inspector" aria-pressed={inspectorOpen} onClick={onToggleInspector}><PanelRight aria-hidden="true" size={17} /></button>
    </header>
  );
}
