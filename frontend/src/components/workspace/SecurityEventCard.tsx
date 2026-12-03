import { ShieldAlert } from "lucide-react";
import { DecisionBadge } from "./DecisionBadge";
import type { Notice } from "./model";

/** Événement de sécurité affiché dans le fil, visuellement distinct d'une réponse de l'assistant. */
export function SecurityEventCard({ notice }: { notice: Notice }) {
  return (
    <div className={`ws-event ws-e-${notice.decision.toLowerCase()}`} role="note">
      <ShieldAlert aria-hidden="true" size={16} />
      <p>
        <strong>{notice.title}.</strong> {notice.detail}
      </p>
      <DecisionBadge decision={notice.decision} size="sm" />
    </div>
  );
}
