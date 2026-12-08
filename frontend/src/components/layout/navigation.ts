import { CalendarDays, ChartColumn, ClipboardCheck, FlaskConical, HardDrive, LayoutDashboard, Mail, MessageSquare, ScrollText, Settings, ShieldCheck, TriangleAlert, type LucideIcon } from "lucide-react";

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  group: string;
  end?: boolean;
  /** Panneau droit du chat ouvert par ce lien (Emails, Drive, Agenda) : même page, pas de rechargement de la conversation. */
  panel?: "emails" | "drive" | "agenda";
  /** Pastille du nombre de demandes en attente (approbateurs). */
  badge?: "approvals";
  /** Titre et sous-titre affichés dans l'en-tête. */
  title?: string;
  subtitle?: string;
}

const WS_TITLE = "Chat avec votre agent IA";
const WS_SUB = "Votre agent agit sur Gmail, Google Drive et Google Agenda, sous la protection des Guards.";

export const NAV_ITEMS: NavItem[] = [
  { to: "/workspace", label: "Chat", icon: MessageSquare, group: "Espace de travail", title: WS_TITLE, subtitle: WS_SUB },
  { to: "/workspace", panel: "emails", label: "Emails", icon: Mail, group: "Espace de travail", title: WS_TITLE, subtitle: WS_SUB },
  { to: "/workspace", panel: "drive", label: "Drive", icon: HardDrive, group: "Espace de travail", title: WS_TITLE, subtitle: WS_SUB },
  { to: "/workspace", panel: "agenda", label: "Agenda", icon: CalendarDays, group: "Espace de travail", title: WS_TITLE, subtitle: WS_SUB },
  { to: "/approvals", label: "Approval Center", icon: ClipboardCheck, group: "Sécurité", badge: "approvals", title: "Centre d'approbation", subtitle: "Toutes les actions sensibles en attente d'une décision humaine." },
  { to: "/monitor", label: "Guards (Sécurité)", icon: ShieldCheck, group: "Sécurité", title: "Guards en temps réel", subtitle: "Verdicts des quatre Guards et du Decision Engine." },
  { to: "/threats", label: "Menaces et incidents", icon: TriangleAlert, group: "Sécurité", title: "Menaces et incidents" },
  { to: "/audit", label: "Journal d'audit", icon: ScrollText, group: "Sécurité", title: "Journal d'audit" },
  { to: "/", label: "Vue d'ensemble", icon: LayoutDashboard, group: "Pilotage", end: true, title: "Vue d'ensemble" },
  { to: "/analytics", label: "Detection Analytics", icon: ChartColumn, group: "Pilotage", title: "Detection Analytics" },
  { to: "/lab", label: "Attack Simulation Lab", icon: FlaskConical, group: "Pilotage", title: "Attack Simulation Lab" },
  { to: "/settings", label: "Paramètres", icon: Settings, group: "Pilotage", title: "Paramètres" },
];

export const PANELS = ["emails", "drive", "agenda"] as const;
export type PanelId = (typeof PANELS)[number];

export function panelFrom(search: string): PanelId | null {
  const p = new URLSearchParams(search).get("panel");
  return (PANELS as readonly string[]).includes(p ?? "") ? (p as PanelId) : null;
}

/** Lien actif : chemin identique et, pour le chat, même panneau ouvert. */
export function isActive(item: NavItem, pathname: string, search: string): boolean {
  if (item.to === "/workspace") return pathname.startsWith("/workspace") && (item.panel ?? null) === panelFrom(search);
  return item.end ? pathname === item.to : pathname.startsWith(item.to);
}

export function currentItem(pathname: string, search: string): NavItem | undefined {
  return NAV_ITEMS.find((i) => isActive(i, pathname, search)) ?? NAV_ITEMS.find((i) => (i.end ? pathname === i.to : pathname.startsWith(i.to)));
}

export const hrefOf = (item: NavItem) => (item.panel ? `${item.to}?panel=${item.panel}` : item.to);
