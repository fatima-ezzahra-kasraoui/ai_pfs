import { Check, Copy, LoaderCircle, ScanSearch, Sparkles } from "lucide-react";
import { useState } from "react";
import { useAuth } from "../../auth/AuthContext";
import { ApprovalCard } from "./ApprovalCard";
import { GuardChecklist } from "./GuardChecklist";
import { Markdown } from "./Markdown";
import { VerdictCard } from "./VerdictCard";
import type { Run } from "./types";

interface Props {
  run: Run;
  selected: boolean;
  onInspect: () => void;
}

/**
 * Un tour de conversation : demande de l'utilisateur, puis réponse d'AgentShield avec le résumé des contrôles,
 * la décision expliquée (si elle restreint l'exécution), la réponse et, le cas échéant, la carte d'approbation.
 */
export function ChatMessage({ run, selected, onInspect }: Props) {
  const { user } = useAuth();
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  const result = run.result;
  const running = run.pending || run.status === "RUNNING";

  async function copy() {
    try {
      await navigator.clipboard.writeText(result?.response ?? "");
      setCopied(true);
      setCopyError(false);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopyError(true);
    }
  }

  return (
    <article className={`ws-turn${selected ? " is-selected" : ""}`} aria-label="Échange avec l'agent">
      <div className="ws-user">
        <span className="ws-user-avatar" aria-hidden="true">{user?.username.slice(0, 2).toUpperCase()}</span>
        <p>{run.message}</p>
      </div>
      {running && !result && (
        <p role="status" className="ws-working"><LoaderCircle aria-hidden="true" size={15} className="ws-spin" /> Exécution en cours — analyse des Guards et appels d'outils…</p>
      )}
      {result && (
        <div className="ws-assistant">
          <span className="ws-avatar" aria-hidden="true"><Sparkles size={16} /></span>
          <div className="ws-assistant-body">
            <p className="ws-assistant-name">AgentShield</p>
            <GuardChecklist result={result} />
            {result.finalDecision !== "ALLOW" && !result.pendingAction?.approvalId && <VerdictCard result={result} onDetails={onInspect} detailsOpen={selected} />}
            <div className="ws-bubble">
              {result.response ? <Markdown text={result.response} /> : (
                <p className="ws-muted">Aucune réponse n'a été délivrée pour cette exécution. Voir la décision ci-dessus et les détails de sécurité.</p>
              )}
            </div>
            {result.pendingAction?.approvalId && <ApprovalCard action={result.pendingAction} />}
            <div className="ws-bubble-actions">
              <button type="button" onClick={onInspect} aria-pressed={selected}><ScanSearch aria-hidden="true" size={13} /> Inspecter</button>
              {result.response && (
                <button type="button" onClick={() => void copy()} aria-label="Copier la réponse">
                  {copied ? <Check aria-hidden="true" size={13} /> : <Copy aria-hidden="true" size={13} />} {copied ? "Copié" : copyError ? "Copie impossible" : "Copier"}
                </button>
              )}
            </div>
          </div>
        </div>
      )}
      {!result && !running && (
        <p className="ws-muted ws-note">Résultat indisponible (statut : {run.status}). Rechargez l'historique avant de renvoyer le message.</p>
      )}
    </article>
  );
}
