import { WINDOW_MS, countInWindow, perMinuteBuckets } from "./model";
import type { PendingConfirmations } from "./useLiveSecurityMonitor";
import type { MonitorEvent } from "./types";

function Sparkline({ buckets }: { buckets: number[] }) {
  const max = Math.max(...buckets, 1);
  const pts = buckets.map((v, i) => `${(i / (buckets.length - 1)) * 100},${28 - (v / max) * 24}`).join(" ");
  return (
    <svg className="mon-spark" viewBox="0 0 100 30" preserveAspectRatio="none" role="img" aria-label={`Événements par minute sur ${buckets.length} minutes (maximum ${max})`}>
      <polyline points={pts} fill="none" stroke="currentColor" strokeWidth="1.8" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

interface Props {
  events: MonitorEvent[];
  total: number;
  loaded: boolean;
  now: number;
  confirmations: PendingConfirmations;
}

/** KPI calculés uniquement à partir des événements effectivement chargés ; « ≥ » signale une fenêtre tronquée. */
export function MonitorMetrics({ events, total, loaded, now, confirmations }: Props) {
  const five = countInWindow(events, now, WINDOW_MS["5m"], total);
  const blocked = countInWindow(events, now, WINDOW_MS["15m"], total, (e) => e.decision === "BLOCK");
  const refused = countInWindow(events, now, WINDOW_MS["15m"], total, (e) => e.decision === "CONFIRM");
  const buckets = perMinuteBuckets(events, now, 15);
  const geq = (c: { complete: boolean }) => (c.complete ? "" : "≥ ");
  return (
    <section className="mon-kpis" aria-label="Indicateurs">
      <article className="mon-kpi" aria-label="Événements par minute">
        <h2>Événements / min</h2>
        <div className="mon-kpi-row">
          <strong>{loaded ? `${geq(five)}${(five.count / 5).toFixed(1)}` : "—"}</strong>
          {loaded && buckets.some((b) => b > 0) && <Sparkline buckets={buckets} />}
        </div>
        <p>{loaded ? `${five.count} événement${five.count > 1 ? "s" : ""} sur les 5 dernières minutes${five.complete ? "" : " (fenêtre tronquée : chargez plus)"}` : "Chargement…"}</p>
      </article>
      <article className="mon-kpi" aria-label="Bloqués sur 15 minutes">
        <h2>Blocked · 15 min</h2>
        <div className="mon-kpi-row"><strong>{loaded ? `${geq(blocked)}${blocked.count}` : "—"}</strong></div>
        <p>{loaded ? `Décisions BLOCK parmi les ${events.length} événements chargés` : "Chargement…"}</p>
      </article>
      <article className="mon-kpi" aria-label="Confirmations en attente">
        <h2>Pending confirmations</h2>
        <div className="mon-kpi-row"><strong>{confirmations.value === null ? "—" : confirmations.value}</strong></div>
        <p>{confirmations.value === null ? (confirmations.unavailable ? "Indisponible : décompte non lu." : "Chargement…") : "Approbations réellement en attente."} Les CONFIRM refusés ne sont pas comptés{loaded ? ` (${refused.complete ? "" : "≥ "}${refused.count} sur 15 min)` : ""}.</p>
      </article>
      <article className="mon-kpi" aria-label="Latence moyenne des guards">
        <h2>Average guard latency</h2>
        <div className="mon-kpi-row"><strong>—</strong></div>
        <p>Indisponible : la latence n'est pas exposée par l'API d'audit.</p>
      </article>
    </section>
  );
}
