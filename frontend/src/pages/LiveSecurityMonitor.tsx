import { useEffect, useMemo, useState } from "react";
import { EventDetailsInspector } from "../components/monitor/EventDetailsInspector";
import { LiveEventsTable } from "../components/monitor/LiveEventsTable";
import { MonitorFilters } from "../components/monitor/MonitorFilters";
import { MonitorHeader } from "../components/monitor/MonitorHeader";
import { MonitorMetrics } from "../components/monitor/MonitorMetrics";
import { NewEventsBanner } from "../components/monitor/NewEventsBanner";
import { applyFilters } from "../components/monitor/model";
import { EMPTY_FILTERS, type MonitorFilters as Filters } from "../components/monitor/types";
import { useLiveSecurityMonitor } from "../components/monitor/useLiveSecurityMonitor";
import "./LiveSecurityMonitor.css";

/** Horloge d'affichage rafraîchie toutes les 5 s (fenêtres temporelles et KPI). */
function useNow(intervalMs: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(t);
  }, [intervalMs]);
  return now;
}

const FATAL_MESSAGE = { 401: "Session expirée. Reconnectez-vous pour reprendre le flux.", 403: "Accès refusé : le flux d'événements est réservé aux rôles ANALYST et ADMIN." } as const;

export default function LiveSecurityMonitor() {
  const [filters, setFilters] = useState<Filters>(EMPTY_FILTERS);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [scrolled, setScrolled] = useState(false);
  const [topNonce, setTopNonce] = useState(0);
  // Consultation en cours (ligne sélectionnée) ou liste défilée : les nouveaux événements attendent derrière la bannière.
  const mon = useLiveSecurityMonitor({ hold: selectedId !== null || scrolled });
  const now = useNow(5000);

  const all = useMemo(() => [...mon.events, ...mon.pending], [mon.events, mon.pending]);
  const rows = useMemo(() => applyFilters(mon.events, filters, now), [mon.events, filters, now]);
  const selected = useMemo(() => all.find((e) => e.id === selectedId) ?? null, [all, selectedId]);
  const showAgent = mon.events.some((e) => e.agent !== null);
  const filtersActive = JSON.stringify(filters) !== JSON.stringify(EMPTY_FILTERS);

  const error = mon.fatal ? FATAL_MESSAGE[mon.fatal] : !mon.loaded && (mon.connection === "reconnecting" || mon.connection === "disconnected") ? "Impossible de joindre le service d'audit. Nouvelle tentative automatique en cours." : "";
  const loading = !mon.loaded && !error && !mon.paused;

  return (
    <section className="mon" aria-label="Live Security Monitor">
      <MonitorHeader connection={mon.connection} attempt={mon.attempt} paused={mon.paused} lastUpdated={mon.lastUpdated} onTogglePause={mon.togglePause} />
      <MonitorFilters filters={filters} onChange={setFilters} shown={rows.length} loaded={mon.events.length} agentSearch={showAgent} />
      <MonitorMetrics events={all} total={mon.total} loaded={mon.loaded} now={now} confirmations={mon.confirmations} />
      <div className="mon-body">
        <div className="mon-table-card">
          <NewEventsBanner count={mon.pending.length} onShow={() => { mon.showPending(); setScrolled(false); setTopNonce((n) => n + 1); }} />
          <LiveEventsTable
            rows={rows} selectedId={selectedId} now={now} loading={loading} error={error} showAgent={showAgent} filtered={filtersActive}
            emptyAll={mon.events.length === 0} hasMore={mon.hasMore} loadingMore={mon.loadingMore} moreError={mon.moreError}
            onSelect={(id) => setSelectedId((cur) => (cur === id ? null : id))} onScrolled={setScrolled} onLoadMore={() => void mon.loadMore()}
            onRetry={mon.retry} onResetFilters={() => setFilters(EMPTY_FILTERS)} scrollToTop={topNonce}
          />
        </div>
        <EventDetailsInspector event={selected} hiddenByFilters={!!selected && !rows.some((r) => r.id === selected.id)} open={selected !== null} onClose={() => setSelectedId(null)} />
      </div>
    </section>
  );
}
