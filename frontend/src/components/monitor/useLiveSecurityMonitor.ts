import { useCallback, useEffect, useRef, useState } from "react";
import { auditService, dashboardService } from "../../services/api";
import { ApiError } from "../../services/http";
import { normalizeEvent, sortDesc } from "./model";
import type { ConnectionState, MonitorEvent } from "./types";

export const POLL_MS = 5000;
export const MAX_RETRIES = 5;
const PAGE_SIZE = 100;
const BACKOFF_MS = [2000, 4000, 8000, 16000, 30000];
const OVERVIEW_EVERY = 3; // le compteur d'approbations en attente est relu toutes les 3 interrogations (15 s)
const MEMORY_CAP = 2000;

export interface PendingConfirmations { value: number | null; unavailable: boolean }

/**
 * Flux quasi temps réel par INTERROGATION contrôlée de GET /api/audit/events (le backend n'offre ni WebSocket ni SSE).
 *  - une seule requête en vol : la suivante n'est planifiée qu'à la fin de la précédente (setTimeout, pas setInterval) ;
 *  - déduplication par identifiant ; requêtes annulées à la pause, au démontage et à chaque relance ;
 *  - reconnexion progressive (2 s, 4 s, 8 s, 16 s, 30 s) : « reconnecting » jusqu'à 5 échecs consécutifs, puis « disconnected »
 *    (les tentatives continuent à 30 s) ; 401/403 : arrêt immédiat, inutile de réessayer ;
 *  - quand `hold` est vrai (un événement est consulté, ou la liste n'est pas en haut), les nouveaux événements sont mis en
 *    attente au lieu de décaler les lignes ; ils ne sont insérés que par `showPending`.
 */
export function useLiveSecurityMonitor({ hold }: { hold: boolean }) {
  const [events, setEvents] = useState<MonitorEvent[]>([]);
  const [pending, setPending] = useState<MonitorEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [connection, setConnection] = useState<ConnectionState>("connecting");
  const [attempt, setAttempt] = useState(0);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [fatal, setFatal] = useState<401 | 403 | null>(null);
  const [paused, setPaused] = useState(false);
  const [nonce, setNonce] = useState(0);
  const [loaded, setLoaded] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState(false);
  const [confirmations, setConfirmations] = useState<PendingConfirmations>({ value: null, unavailable: false });

  const seen = useRef(new Set<string>());
  const holdRef = useRef(hold);
  const pendingRef = useRef<MonitorEvent[]>([]);
  const olderPage = useRef(1);
  const moreController = useRef<AbortController | null>(null);
  useEffect(() => {
    holdRef.current = hold;
  }, [hold]);

  /** Intègre une page : renvoie les événements nouveaux, répartis entre visibles et en attente. */
  const integrate = useCallback((items: unknown[], firstLoad: boolean, appendOlder = false) => {
    const fresh: MonitorEvent[] = [];
    for (const raw of items) {
      const e = normalizeEvent(raw as never);
      if (!e || seen.current.has(e.id)) continue;
      seen.current.add(e.id);
      fresh.push(e);
    }
    if (fresh.length === 0) return;
    const hide = !firstLoad && !appendOlder && (holdRef.current || pendingRef.current.length > 0);
    if (hide) {
      pendingRef.current = sortDesc([...pendingRef.current, ...fresh]);
      setPending(pendingRef.current);
    } else {
      setEvents((old) => sortDesc([...old, ...fresh]).slice(0, MEMORY_CAP));
    }
  }, []);

  useEffect(() => {
    if (paused) return;
    let stopped = false;
    let timer: number | undefined;
    let controller: AbortController | undefined;
    let failures = 0;
    let ticks = 0;
    const schedule = (ms: number) => {
      timer = window.setTimeout(() => void tick(), ms);
    };
    async function tick() {
      controller = new AbortController();
      const { signal } = controller;
      try {
        const page = await auditService.list({ search: "", module: "", decision: "", page: 0, size: PAGE_SIZE }, signal);
        if (stopped || signal.aborted) return;
        if (!page || !Array.isArray(page.items)) throw new ApiError(502, "Réponse d'audit incompatible");
        integrate(page.items, !seen.current.size && !pendingRef.current.length);
        setTotal(typeof page.total === "number" ? page.total : page.items.length);
        setLoaded(true);
        failures = 0;
        setAttempt(0);
        setFatal(null);
        setConnection("connected");
        setLastUpdated(new Date());
        if (ticks++ % OVERVIEW_EVERY === 0) {
          dashboardService.overview(signal).then(
            (o) => !signal.aborted && setConfirmations({ value: typeof o.pendingConfirmations === "number" ? o.pendingConfirmations : null, unavailable: typeof o.pendingConfirmations !== "number" }),
            () => !signal.aborted && setConfirmations((c) => ({ value: c.value, unavailable: true })),
          );
        }
        schedule(POLL_MS);
      } catch (error) {
        if (stopped || signal.aborted) return;
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
          setFatal(error.status);
          setConnection("disconnected");
          return; // inutile de réessayer : session expirée ou rôle insuffisant
        }
        failures += 1;
        setAttempt(Math.min(failures, MAX_RETRIES));
        setConnection(failures >= MAX_RETRIES ? "disconnected" : "reconnecting");
        schedule(BACKOFF_MS[Math.min(failures - 1, BACKOFF_MS.length - 1)]);
      }
    }
    void tick();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      controller?.abort();
    };
  }, [paused, nonce, integrate]);

  useEffect(() => () => moreController.current?.abort(), []);

  const showPending = useCallback(() => {
    const batch = pendingRef.current;
    pendingRef.current = [];
    setPending([]);
    setEvents((old) => sortDesc([...old, ...batch]).slice(0, MEMORY_CAP));
  }, []);

  const loadMore = useCallback(async () => {
    moreController.current?.abort();
    const controller = new AbortController();
    moreController.current = controller;
    setLoadingMore(true);
    setMoreError(false);
    try {
      const page = await auditService.list({ search: "", module: "", decision: "", page: olderPage.current, size: PAGE_SIZE }, controller.signal);
      if (controller.signal.aborted) return;
      integrate(Array.isArray(page.items) ? page.items : [], false, true);
      olderPage.current += 1;
      if (typeof page.total === "number") setTotal(page.total);
    } catch {
      if (!controller.signal.aborted) setMoreError(true);
    } finally {
      if (!controller.signal.aborted) setLoadingMore(false);
    }
  }, [integrate]);

  const togglePause = useCallback(() => {
    setConnection(paused ? "connecting" : "paused"); // reprise : une nouvelle interrogation démarre aussitôt
    setPaused(!paused);
  }, [paused]);
  const retry = useCallback(() => {
    setConnection("connecting");
    setAttempt(0);
    setNonce((n) => n + 1);
  }, []);

  const known = events.length + pending.length;
  return {
    events, pending, total, loaded, connection: paused ? ("paused" as const) : connection, attempt, lastUpdated, fatal, paused,
    hasMore: known < total, loadingMore, moreError, confirmations, showPending, loadMore, togglePause, retry,
  };
}
