import { Bell, LogOut, ShieldAlert, ShieldCheck } from "lucide-react";
import { Link, useLocation } from "react-router-dom";
import { canApprove, usePendingApprovalsCount } from "../../approvals/approvalsStore";
import { useAuth } from "../../auth/AuthContext";
import { useAsync } from "../../hooks";
import { systemService } from "../../services/api";
import { currentItem } from "./navigation";

/**
 * En-tête : titre de la section, état réel des Guards (sonde /api/system/services, service IA), demandes en attente
 * (approbateurs uniquement), identité venant de /api/auth/me et déconnexion.
 */
export function Header() {
  const { user, logout } = useAuth();
  const { pathname, search } = useLocation();
  const current = currentItem(pathname, search);
  const approver = canApprove(user);
  const pending = usePendingApprovalsCount(approver);
  const { state } = useAsync((signal) => systemService.health(signal));
  const ai = state.status === "ready" ? state.data.services.find((s) => s.name === "Service IA") : undefined;
  const guards = !ai
    ? { cls: "is-unknown", label: state.status === "loading" ? "Vérification des Guards…" : "État des Guards inconnu", Icon: ShieldAlert }
    : ai.status === "UP"
      ? { cls: "is-up", label: "Guards actifs", Icon: ShieldCheck }
      : ai.status === "DEGRADED"
        ? { cls: "is-degraded", label: "Guards en mode dégradé", Icon: ShieldAlert }
        : { cls: "is-down", label: "Service IA hors service", Icon: ShieldAlert };

  return (
    <header className="as-header">
      <div className="as-header-title">
        <p className="as-header-h">{current?.title ?? current?.label ?? "AgentShield"}</p>
        {current?.subtitle && <p className="as-header-sub">{current.subtitle}</p>}
      </div>
      <div className="as-header-tools">
        <span className={`as-guards-pill ${guards.cls}`} title={ai?.detail ?? undefined}>
          <guards.Icon aria-hidden="true" size={15} /> {guards.label}
        </span>
        {approver && (
          <Link to="/approvals" className="as-icon-btn" aria-label={pending ? `${pending} demande(s) en attente d'approbation` : "Approval Center"}>
            <Bell aria-hidden="true" size={18} />
            {!!pending && <span className="as-bell-dot" aria-hidden="true" />}
          </Link>
        )}
        <span className="as-header-avatar" aria-hidden="true" title={user?.username}>{user?.username.slice(0, 2).toUpperCase()}</span>
        <button type="button" onClick={() => void logout()} className="as-logout">
          <LogOut aria-hidden="true" size={14} />
          Déconnexion
        </button>
      </div>
    </header>
  );
}
