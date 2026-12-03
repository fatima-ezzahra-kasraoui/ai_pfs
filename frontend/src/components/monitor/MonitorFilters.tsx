import { RotateCcw, Search } from "lucide-react";
import { GUARD_NAME, RISK_LABEL, WINDOW_LABEL, activeFilterCount } from "./model";
import { EMPTY_FILTERS, type MonitorFilters as Filters, type TimeWindow } from "./types";

const DECISIONS = ["ALLOW", "SANITIZE", "CONFIRM", "BLOCK"];
const CATEGORIES = ["direct_injection", "indirect_injection", "data_leak", "tool_abuse", "none"];

interface Props {
  filters: Filters;
  onChange: (next: Filters) => void;
  shown: number;
  loaded: number;
  agentSearch: boolean;
}

export function MonitorFilters({ filters, onChange, shown, loaded, agentSearch }: Props) {
  const set = <K extends keyof Filters>(key: K, value: Filters[K]) => onChange({ ...filters, [key]: value });
  const active = activeFilterCount(filters);
  return (
    <form className="mon-filters" role="search" aria-label="Filtres des événements" onSubmit={(e) => e.preventDefault()}>
      <label className="mon-search">
        <Search aria-hidden="true" size={15} />
        <input type="search" aria-label="Rechercher" placeholder={agentSearch ? "Rechercher (corrélation, agent…)" : "Rechercher (corrélation, ID…)"} value={filters.search} onChange={(e) => set("search", e.target.value)} />
      </label>
      <select aria-label="Décision" value={filters.decision} onChange={(e) => set("decision", e.target.value)} className={filters.decision ? "is-set" : ""}>
        <option value="">Décision : toutes</option>
        {DECISIONS.map((d) => <option key={d} value={d}>{d}</option>)}
      </select>
      <select aria-label="Guard" value={filters.guard} onChange={(e) => set("guard", e.target.value)} className={filters.guard ? "is-set" : ""}>
        <option value="">Guard : tous</option>
        {Object.entries(GUARD_NAME).map(([k, v]) => <option key={k} value={k}>{k === "ENGINE" ? "ENGINE" : `${k} · ${v}`}</option>)}
      </select>
      <select aria-label="Catégorie" value={filters.category} onChange={(e) => set("category", e.target.value)} className={filters.category ? "is-set" : ""}>
        <option value="">Catégorie : toutes</option>
        {CATEGORIES.map((c) => <option key={c} value={c}>{c === "none" ? "none (aucune)" : c}</option>)}
      </select>
      <select aria-label="Niveau de risque" value={filters.risk} onChange={(e) => set("risk", e.target.value)} className={filters.risk ? "is-set" : ""}>
        <option value="">Risque : tous</option>
        {Object.entries(RISK_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
      </select>
      <select aria-label="Période" value={filters.window} onChange={(e) => set("window", e.target.value as TimeWindow)} className={filters.window !== "all" ? "is-set" : ""}>
        {Object.entries(WINDOW_LABEL).map(([k, v]) => <option key={k} value={k}>{k === "all" ? "Période : toutes" : v}</option>)}
      </select>
      <button type="button" className="mon-reset" onClick={() => onChange(EMPTY_FILTERS)} disabled={active === 0}>
        <RotateCcw aria-hidden="true" size={13} /> Réinitialiser{active > 0 ? ` (${active})` : ""}
      </button>
      <span className="mon-count" role="status">{shown} / {loaded} événements chargés</span>
    </form>
  );
}
