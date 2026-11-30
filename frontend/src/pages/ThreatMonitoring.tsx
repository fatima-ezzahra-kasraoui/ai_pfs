import { useState } from "react";
import { AsyncView } from "../components/AsyncView";
import { Pagination } from "../components/Pagination";
import { ATTACK_LABEL, DECISION_LABEL, SEVERITY_LABEL, formatDateTime, formatNumber } from "../format";
import { useAsync } from "../hooks";
import { monitoringService } from "../services/monitoring.service";
import type { SecurityEvent, SecurityEventQuery } from "../types";

const PAGE_SIZE = 20;
const MODULES = ["A", "B", "C", "D", "ENGINE"];
const EMPTY_FILTERS = { module: "", decision: "", attackType: "", riskLevel: "" };

/**
 * Threat Monitoring (AS-S2-029) : événements de sécurité RÉELS, lecture seule. Aucun mock : en cas d'erreur de l'API,
 * l'état d'erreur s'affiche. Les filtres sont appliqués côté serveur.
 */
export default function ThreatMonitoring() {
  const [form, setForm] = useState(EMPTY_FILTERS);
  const [query, setQuery] = useState<SecurityEventQuery>({ ...EMPTY_FILTERS, page: 0, size: PAGE_SIZE });
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const { state, reload } = useAsync((signal) => monitoringService.list(query, signal), [query]);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    setSelectedId(null);
    setQuery({ ...form, page: 0, size: PAGE_SIZE });
  };
  const reset = () => {
    setForm(EMPTY_FILTERS);
    setSelectedId(null);
    setQuery({ ...EMPTY_FILTERS, page: 0, size: PAGE_SIZE });
  };

  return (
    <section>
      <h1>Threat Monitoring</h1>
      <p className="muted">Événements de sécurité en lecture seule, du plus récent au plus ancien.</p>

      <form className="filters" role="search" aria-label="Filtres des événements" onSubmit={submit}>
        <Select id="tm-module" label="Module" value={form.module} onChange={(module) => setForm({ ...form, module })} options={MODULES.map((m) => [m, m])} all="Tous" />
        <Select id="tm-decision" label="Décision" value={form.decision} onChange={(decision) => setForm({ ...form, decision })} options={Object.entries(DECISION_LABEL)} all="Toutes" />
        <Select id="tm-attack" label="Type d'attaque" value={form.attackType} onChange={(attackType) => setForm({ ...form, attackType })} options={Object.entries(ATTACK_LABEL)} all="Tous" />
        <Select id="tm-risk" label="Niveau de risque" value={form.riskLevel} onChange={(riskLevel) => setForm({ ...form, riskLevel })} options={Object.entries(SEVERITY_LABEL)} all="Tous" />
        <button type="submit">Filtrer</button>
        <button type="button" onClick={reset}>
          Réinitialiser
        </button>
      </form>

      <AsyncView state={state} onRetry={reload} isEmpty={(d) => d.items.length === 0} emptyMessage="Aucun événement ne correspond à ces critères.">
        {(page) => (
          <>
            <EventTable events={page.items} selectedId={selectedId} onSelect={(e) => setSelectedId(e.id)} />
            <Pagination page={page.page} size={page.size} total={page.total} onGoto={(p) => setQuery((q) => ({ ...q, page: p }))} />
          </>
        )}
      </AsyncView>
      {selectedId && <SelectedEvent id={selectedId} onClose={() => setSelectedId(null)} />}
    </section>
  );
}

function Select({ id, label, value, onChange, options, all }: { id: string; label: string; value: string; onChange: (v: string) => void; options: [string, string][]; all: string }) {
  return (
    <>
      <label htmlFor={id}>{label}</label>
      <select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">{all}</option>
        {options.map(([k, v]) => (
          <option key={k} value={k}>
            {v}
          </option>
        ))}
      </select>
    </>
  );
}

function EventTable({ events, selectedId, onSelect }: { events: SecurityEvent[]; selectedId: string | null; onSelect: (e: SecurityEvent) => void }) {
  return (
    <table className="table">
      <caption className="sr-only">Événements de sécurité</caption>
      <thead>
        <tr>
          <th scope="col">Date</th>
          <th scope="col">Module</th>
          <th scope="col">Type d'attaque</th>
          <th scope="col">Risque</th>
          <th scope="col">Score</th>
          <th scope="col">Décision</th>
          <th scope="col">Justification</th>
          <th scope="col">
            <span className="sr-only">Détails</span>
          </th>
        </tr>
      </thead>
      <tbody>
        {events.map((e) => (
          <tr key={e.id} aria-selected={selectedId === e.id}>
            <td>{formatDateTime(e.timestamp)}</td>
            <td>{e.module}</td>
            <td>{ATTACK_LABEL[e.attackType] ?? e.attackType}</td>
            <td>{SEVERITY_LABEL[e.riskLevel] ?? e.riskLevel}</td>
            <td>{formatNumber(e.score, 2)}</td>
            <td>{DECISION_LABEL[e.decision] ?? e.decision}</td>
            {/* Texte échappé par React : une justification issue d'un agent n'est jamais interprétée comme du HTML. */}
            <td>{e.reason}</td>
            <td>
              <button type="button" onClick={() => onSelect(e)} aria-label={`Voir les détails de l'événement ${e.id}`}>
                Détails
              </button>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Remplacé par le panneau de détails réel à AS-S2-030. */
function SelectedEvent({ id, onClose }: { id: string; onClose: () => void }) {
  return (
    <aside className="card details" aria-label={`Événement ${id}`}>
      <p>Événement {id}</p>
      <button type="button" onClick={onClose}>
        Fermer
      </button>
    </aside>
  );
}
