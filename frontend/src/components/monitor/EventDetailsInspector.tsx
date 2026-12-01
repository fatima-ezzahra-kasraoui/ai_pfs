import { ScrollText, TriangleAlert, Waypoints, X } from "lucide-react";
import { useEffect, useRef } from "react";
import { Link } from "react-router-dom";
import { DecisionBadge } from "../workspace/DecisionBadge";
import { CopyButton } from "./CopyButton";
import { RiskMeter } from "./RiskMeter";
import { GUARD_NAME } from "./model";
import type { MonitorEvent } from "./types";

interface Props {
  event: MonitorEvent | null;
  hiddenByFilters: boolean;
  /** Tiroir (écrans étroits) : ouvert/fermé ; sur grand écran le panneau est toujours affiché. */
  open: boolean;
  onClose: () => void;
}

const NOT_EXPOSED = ["Score de risque", "Règle déclenchée", "Justification de la décision", "Extrait masqué", "Session ID", "Latence du Guard", "Agent"];

export function EventDetailsInspector({ event, hiddenByFilters, open, onClose }: Props) {
  const close = useRef<HTMLButtonElement>(null);
  const id = event?.id;
  useEffect(() => {
    if (open && id) close.current?.focus();
  }, [open, id]);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  return (
    <aside className={`mon-inspector${open ? " is-open" : ""}`} aria-label="Détails de l'événement">
      <header className="mon-insp-head">
        <h2>Détails de l'événement</h2>
        {event && <button ref={close} type="button" className="mon-iconbtn" aria-label="Fermer les détails" onClick={onClose}><X aria-hidden="true" size={16} /></button>}
      </header>
      {!event ? (
        <div className="mon-insp-empty">
          <p><strong>Aucun événement sélectionné</strong></p>
          <p className="ws-muted">Sélectionnez une ligne du tableau pour afficher les informations enregistrées par le backend.</p>
        </div>
      ) : (
        <div className="mon-insp-scroll">
          <div className="mon-insp-top">
            <DecisionBadge decision={event.decision} size="lg" />
            <span className="ws-muted">Guard {event.module === "ENGINE" ? "ENGINE" : event.module} · {GUARD_NAME[event.module] ?? "Module inconnu"}</span>
          </div>
          {hiddenByFilters && <p className="mon-note">Cet événement est masqué par les filtres actuels mais reste affiché ici.</p>}
          <dl className="mon-dl">
            <div><dt>Catégorie</dt><dd>{event.category === "none" ? "Aucune" : event.category}</dd></div>
            <div><dt>Risque</dt><dd><RiskMeter risk={event.risk} /></dd></div>
            <div><dt>Horodatage</dt><dd className="mon-mono">{new Date(event.ts).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "medium" })}<small>{event.timestamp}</small></dd></div>
            <div><dt>Agent</dt><dd>{event.agent ?? <span className="ws-muted">Non renseigné</span>}</dd></div>
            <div><dt>Correlation ID</dt><dd className="mon-mono mon-idrow"><span>{event.reference}</span><CopyButton value={event.reference} label="Copier l'identifiant" /></dd></div>
            <div><dt>ID de l'événement</dt><dd className="mon-mono">{event.id}</dd></div>
          </dl>
          <section className="mon-unavailable" aria-label="Informations non exposées">
            <h3><TriangleAlert aria-hidden="true" size={14} /> Non exposé par l'API d'audit</h3>
            <p>{NOT_EXPOSED.join(" · ")}.</p>
            <p className="ws-muted">Rien n'est déduit ni inventé. Le score, quand il sera exposé, restera un indicateur du détecteur et non une probabilité calibrée.</p>
          </section>
          <div className="mon-actions">
            <CopyButton value={event.reference} label="Copy Correlation ID" className="mon-action">Copy Correlation ID</CopyButton>
            <Link to="/audit" className="mon-action"><ScrollText aria-hidden="true" size={14} /> Ouvrir le journal d'audit</Link>
            <button type="button" className="mon-action" disabled title="Execution Explorer n'est pas encore implémenté"><Waypoints aria-hidden="true" size={14} /> Ouvrir la trace d'exécution <em>Indisponible</em></button>
            <button type="button" className="mon-action" disabled title="La gestion des incidents n'est pas implémentée dans le backend"><TriangleAlert aria-hidden="true" size={14} /> Créer un incident <em>Indisponible</em></button>
          </div>
        </div>
      )}
    </aside>
  );
}
