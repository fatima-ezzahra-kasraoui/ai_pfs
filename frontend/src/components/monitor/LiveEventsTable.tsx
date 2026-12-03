import { memo, useEffect, useRef } from "react";
import { DecisionBadge } from "../workspace/DecisionBadge";
import { CopyButton } from "./CopyButton";
import { RiskMeter } from "./RiskMeter";
import { GUARD_NAME, formatDay, formatTime, shortId } from "./model";
import type { MonitorEvent } from "./types";

interface Props {
  rows: MonitorEvent[];
  selectedId: string | null;
  now: number;
  loading: boolean;
  error: string;
  showAgent: boolean;
  filtered: boolean;
  emptyAll: boolean;
  hasMore: boolean;
  loadingMore: boolean;
  moreError: boolean;
  onSelect: (id: string) => void;
  onScrolled: (scrolled: boolean) => void;
  onLoadMore: () => void;
  onRetry: () => void;
  onResetFilters: () => void;
  scrollToTop: number;
}

function Skeleton({ cols }: { cols: number }) {
  return (
    <>
      {Array.from({ length: 8 }, (_, i) => (
        <tr key={i} className="mon-skel" aria-hidden="true">
          {Array.from({ length: cols }, (_, j) => <td key={j}><span /></td>)}
        </tr>
      ))}
    </>
  );
}

function Table({ rows, selectedId, now, loading, error, showAgent, filtered, emptyAll, hasMore, loadingMore, moreError, onSelect, onScrolled, onLoadMore, onRetry, onResetFilters, scrollToTop }: Props) {
  const scroller = useRef<HTMLDivElement>(null);
  const cols = showAgent ? 7 : 6;
  useEffect(() => {
    scroller.current?.scrollTo?.({ top: 0 });
  }, [scrollToTop]);

  return (
    <div className="mon-scroll" ref={scroller} onScroll={(e) => onScrolled(e.currentTarget.scrollTop > 8)} tabIndex={-1}>
      <table className="mon-table" aria-label="Événements de sécurité" aria-busy={loading}>
        <thead>
          <tr>
            <th scope="col">Horodatage</th>
            {showAgent && <th scope="col">Agent</th>}
            <th scope="col" className="mon-col-cat">Catégorie</th>
            <th scope="col">Risque</th>
            <th scope="col" className="mon-col-guard">Guard</th>
            <th scope="col">Décision</th>
            <th scope="col">Corrélation</th>
          </tr>
        </thead>
        <tbody>
          {loading && <Skeleton cols={cols} />}
          {!loading && rows.map((e) => {
            const day = formatDay(e.ts, now);
            return (
              <tr key={e.id} className={e.id === selectedId ? "is-selected" : undefined} aria-selected={e.id === selectedId} onClick={() => onSelect(e.id)}>
                <td className="mon-mono">
                  <button type="button" className="mon-rowbtn" aria-pressed={e.id === selectedId} aria-label={`Inspecter l'événement de ${formatTime(e.ts)}, décision ${e.decision}`} onClick={(ev) => { ev.stopPropagation(); onSelect(e.id); }}>
                    {day && <span className="mon-day">{day}</span>}{formatTime(e.ts)}
                  </button>
                </td>
                {showAgent && <td className="mon-agent">{e.agent ?? "—"}</td>}
                <td className="mon-col-cat">{e.category === "none" ? "—" : e.category}</td>
                <td><RiskMeter risk={e.risk} /></td>
                <td className="mon-col-guard"><span className="mon-guard" title={GUARD_NAME[e.module] ?? e.module}>{e.module === "ENGINE" ? "ENG" : e.module}</span></td>
                <td><DecisionBadge decision={e.decision} size="sm" /></td>
                <td className="mon-mono mon-ref">
                  <span title={e.reference}>{shortId(e.reference)}</span>
                  <CopyButton value={e.reference} label={`Copier l'identifiant de corrélation ${shortId(e.reference)}`} />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>

      {!loading && error && rows.length === 0 && (
        <div className="mon-state is-error" role="alert">
          <p><strong>{error}</strong></p>
          <button type="button" className="mon-btn" onClick={onRetry}>Réessayer</button>
        </div>
      )}
      {!loading && !error && rows.length === 0 && (
        <div className="mon-state">
          {emptyAll ? (
            <><p><strong>Aucun événement de sécurité enregistré.</strong></p><p className="ws-muted">Les décisions des Guards apparaîtront ici dès qu'une demande sera traitée (AI Workspace ou laboratoire d'attaques).</p></>
          ) : (
            <><p><strong>Aucun événement ne correspond aux filtres.</strong></p><p className="ws-muted">Les filtres s'appliquent aux événements déjà chargés.</p>{filtered && <button type="button" className="mon-btn" onClick={onResetFilters}>Réinitialiser les filtres</button>}</>
          )}
        </div>
      )}
      {!loading && rows.length > 0 && (hasMore || moreError) && (
        <div className="mon-more">
          {moreError && <span role="alert">Impossible de charger les événements plus anciens.</span>}
          <button type="button" className="mon-btn" onClick={onLoadMore} disabled={loadingMore}>{loadingMore ? "Chargement…" : moreError ? "Réessayer" : "Charger les événements plus anciens"}</button>
        </div>
      )}
    </div>
  );
}

export const LiveEventsTable = memo(Table);
