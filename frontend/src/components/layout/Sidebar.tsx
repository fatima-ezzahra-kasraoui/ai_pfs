import { ChevronRight, PanelLeftClose, PanelLeftOpen, ShieldCheck } from "lucide-react";
import { Link, useLocation } from "react-router-dom";
import { canApprove, usePendingApprovalsCount } from "../../approvals/approvalsStore";
import { useAuth } from "../../auth/AuthContext";
import { cn } from "../../lib/utils";
import { NAV_ITEMS, hrefOf, isActive } from "./navigation";

interface Props {
  collapsed: boolean;
  onToggle: () => void;
}

/** Barre latérale mauve profond. Réduite, les libellés restent disponibles (lecteurs d'écran, info-bulle). */
export function Sidebar({ collapsed, onToggle }: Props) {
  const { user } = useAuth();
  const { pathname, search } = useLocation();
  const pending = usePendingApprovalsCount(canApprove(user));
  return (
    <div className={cn("as-sidebar flex shrink-0 flex-col", collapsed ? "w-16" : "w-60")}>
      <Link to="/workspace" className="as-brand" aria-label="AgentShield, retour au chat">
        <span className="as-brand-logo" aria-hidden="true"><ShieldCheck size={20} strokeWidth={2.2} /></span>
        {!collapsed && <strong className="as-brand-name">AgentShield</strong>}
      </Link>
      <nav aria-label="Navigation principale" className="as-nav">
        {NAV_ITEMS.map((item, index) => {
          const { label, icon: Icon, group, badge } = item;
          const active = isActive(item, pathname, search);
          const count = badge === "approvals" ? pending : null;
          return (
            <div key={`${item.to}-${item.panel ?? ""}`}>
              {!collapsed && (index === 0 || NAV_ITEMS[index - 1].group !== group) && <div className="as-nav-group">{group}</div>}
              <Link to={hrefOf(item)} title={label} aria-label={label} aria-current={active ? "page" : undefined} className={cn("as-nav-link", collapsed && "is-collapsed")}>
                <Icon aria-hidden="true" className="shrink-0" size={18} />
                <span className={cn("as-nav-label", collapsed && "sr-only")}>{label}</span>
                {count != null && count > 0 && <span className="as-nav-count" aria-hidden="true">{count}</span>}
              </Link>
            </div>
          );
        })}
      </nav>
      {user && (
        <div className="as-user">
          <span aria-hidden="true" className="as-user-avatar">{user.username.slice(0, 2).toUpperCase()}</span>
          <span className={cn("as-user-id", collapsed && "sr-only")}>
            <strong>{user.username}</strong>
            <small className="as-role"><span className="as-online" aria-hidden="true" /> Workspace protégé · {user.role}</small>
          </span>
          {!collapsed && <Link to="/settings" className="as-user-go" aria-label="Paramètres du compte"><ChevronRight aria-hidden="true" size={16} /></Link>}
        </div>
      )}
      <button type="button" onClick={onToggle} aria-expanded={!collapsed} aria-label={collapsed ? "Développer le menu" : "Réduire le menu"} className="as-collapse">
        {collapsed ? <PanelLeftOpen aria-hidden="true" size={18} /> : <PanelLeftClose aria-hidden="true" size={18} />}
        {!collapsed && <span>Réduire</span>}
      </button>
    </div>
  );
}
