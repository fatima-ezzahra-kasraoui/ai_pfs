import { AsyncView } from "../AsyncView";
import { ATTACK_LABEL, DASH, DECISION_LABEL, SEVERITY_LABEL, formatDateTime, formatNumber } from "../../format";
import { useAsync } from "../../hooks";
import { monitoringService } from "../../services/monitoring.service";
import type { SecurityEvent } from "../../types";

/**
 * Panneau de détails d'un événement (AS-S2-030, NF08). Tout contenu est affiché en TEXTE échappé (jamais en HTML) :
 * aucun rendu HTML brut. L'extrait est déjà masqué par le backend.
 */
export function EventDetailsPanel({ id, onClose }: { id: string; onClose: () => void }) {
  const { state, reload } = useAsync((signal) => monitoringService.get(id, signal), [id]);
  return (
    <aside className="card details" aria-label={`Détails de l'événement ${id}`}>
      <h2>Événement {id}</h2>
      <AsyncView state={state} onRetry={reload}>
        {(event) => <EventFields event={event} />}
      </AsyncView>
      <button type="button" onClick={onClose}>
        Fermer
      </button>
    </aside>
  );
}

function EventFields({ event }: { event: SecurityEvent }) {
  const rows: [string, string][] = [
    ["Identifiant", event.id],
    ["Date", formatDateTime(event.timestamp)],
    ["Description", ATTACK_LABEL[event.attackType] ?? event.attackType],
    ["Module", event.module],
    ["Score", formatNumber(event.score, 2)],
    ["Niveau de risque", SEVERITY_LABEL[event.riskLevel] ?? event.riskLevel],
    ["Justification", event.reason],
    ["Action appliquée", DECISION_LABEL[event.decision] ?? event.decision],
    ["Outil", event.toolName ?? DASH],
    ["Extrait (masqué)", event.excerpt ?? DASH],
    ["Corrélation", event.correlationId ?? DASH],
    ["Simulation", event.simulationId ?? DASH],
  ];
  return (
    <dl>
      {rows.map(([label, value]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}
