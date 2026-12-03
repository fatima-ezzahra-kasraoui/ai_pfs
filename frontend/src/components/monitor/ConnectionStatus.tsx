import { CircleCheck, CirclePause, CircleSlash, LoaderCircle, RefreshCw } from "lucide-react";
import { MAX_RETRIES } from "./useLiveSecurityMonitor";
import type { ConnectionState } from "./types";

/** Un seul état de connexion à la fois, fondé sur le résultat réel de la dernière interrogation. */
export function ConnectionStatus({ state, attempt }: { state: ConnectionState; attempt: number }) {
  const meta = {
    connecting: { icon: LoaderCircle, label: "Connecting…", cls: "is-connecting", spin: true },
    connected: { icon: CircleCheck, label: "Connected", cls: "is-connected", spin: false },
    reconnecting: { icon: RefreshCw, label: `Reconnecting (${attempt}/${MAX_RETRIES})`, cls: "is-reconnecting", spin: true },
    disconnected: { icon: CircleSlash, label: "Disconnected", cls: "is-disconnected", spin: false },
    paused: { icon: CirclePause, label: "Paused", cls: "is-paused", spin: false },
  }[state];
  const Icon = meta.icon;
  return (
    <span className={`mon-conn ${meta.cls}`} role="status" aria-label={`État de la connexion : ${meta.label}`}>
      <Icon aria-hidden="true" size={14} className={meta.spin ? "ws-spin" : undefined} /> {meta.label}
    </span>
  );
}
