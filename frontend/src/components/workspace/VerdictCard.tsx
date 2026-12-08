import { ChevronRight, Hand, OctagonX, ShieldCheck, WandSparkles, type LucideIcon } from "lucide-react";
import { DecisionBadge } from "./DecisionBadge";
import { SecurityEventCard } from "./SecurityEventCard";
import { decisionReason, isDecision, securityNotices } from "./model";
import type { RunResult } from "./types";

const META: Record<string, { title: string; icon: LucideIcon }> = {
  ALLOW: { title: "Autorisé", icon: ShieldCheck },
  SANITIZE: { title: "Contenu sécurisé", icon: WandSparkles },
  CONFIRM: { title: "Confirmation nécessaire", icon: Hand },
  BLOCK: { title: "Action bloquée", icon: OctagonX },
};

/**
 * Décision finale du Decision Engine, expliquée en langage simple. L'explication provient du verdict réel
 * (finalDecision, halted, pendingAction, événements des Guards) et jamais d'un texte libre du modèle.
 * Les détails techniques (scores, latences, correlation ID) restent dans le Security Inspector.
 */
export function VerdictCard({ result, onDetails, detailsOpen }: { result: RunResult; onDetails: () => void; detailsOpen: boolean }) {
  const d = isDecision(result.finalDecision) ? result.finalDecision : null;
  const meta = d ? META[d] : { title: "Décision indisponible", icon: ShieldCheck };
  const notices = securityNotices(result);
  const Icon = meta.icon;
  return (
    <section className={`ws-verdict ws-e-${d ? d.toLowerCase() : "none"}`} aria-label={`Décision du Guard : ${meta.title}`}>
      <header>
        <Icon aria-hidden="true" size={18} />
        <strong>{meta.title}</strong>
        <DecisionBadge decision={result.finalDecision} size="sm" />
      </header>
      <p className="ws-verdict-reason">{decisionReason(result)}</p>
      {notices.length > 0 && <div className="ws-verdict-notices">{notices.map((n) => <SecurityEventCard key={n.key} notice={n} />)}</div>}
      <button type="button" className="ws-link-btn" onClick={onDetails} aria-pressed={detailsOpen}>
        Voir les détails de sécurité <ChevronRight aria-hidden="true" size={14} />
      </button>
    </section>
  );
}
