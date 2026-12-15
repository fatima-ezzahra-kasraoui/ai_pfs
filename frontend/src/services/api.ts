import type { AnalyticsMetrics, AutoReplyScanSummary, AutoReplySettings, AutoReplySettingsUpdate, AuditLogPage, AuditLogQuery, DashboardSummary, DriveFolder, GoogleAccount, Incident, IncidentPage, IncidentStatus, Integrations, PolicyView, Range, ServicesHealth, SessionUser, SystemHealth } from "../types";
import { ApiError, request, requestBlob } from "./http";

export const authService = {
  login: (username: string, password: string) => request<SessionUser>("/api/auth/login", { method: "POST", json: { username, password } }),
  me: (signal?: AbortSignal) => request<SessionUser>("/api/auth/me", {}, signal),
  logout: () => request<void>("/api/auth/logout", { method: "POST" }),
};


export const systemService = {
  health: async (signal?: AbortSignal) => {
    const data = await request<SystemHealth>("/api/system/services", {}, signal);
    if (!Array.isArray(data?.services) || !data.services.every(s => s && typeof s.name === "string" && ["UP", "DOWN", "DEGRADED"].includes(s.status))) {
      throw new ApiError(502, "Réponse de santé incompatible");
    }
    return data;
  },
};


export const policyService = {
  get: (signal?: AbortSignal) => request<PolicyView>("/api/policy", {}, signal),
};

export const analyticsService = {
  metrics: (signal?: AbortSignal) => request<AnalyticsMetrics>("/api/analytics/metrics", {}, signal),
};

/* ------------------------------------------------------------------ finalisation premium */
export interface SummaryQuery { range: Range; from?: string; to?: string; includeSimulations?: boolean }

/** Fuseau du navigateur : les intervalles horaires/journaliers sont calculés côté serveur dans ce fuseau. */
export const browserTimeZone = (): string => {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
};

export const summaryService = {
  get: (q: SummaryQuery, signal?: AbortSignal) => {
    const params = new URLSearchParams({ range: q.range, tz: browserTimeZone() });
    if (q.range === "custom" && q.from && q.to) {
      params.set("from", q.from);
      params.set("to", q.to);
    }
    if (q.includeSimulations) params.set("includeSimulations", "true");
    return request<DashboardSummary>(`/api/dashboard/summary?${params.toString()}`, {}, signal);
  },
};

export const servicesService = {
  get: (signal?: AbortSignal) => request<ServicesHealth>("/api/system/services", {}, signal),
  integrations: (signal?: AbortSignal) => request<Integrations>("/api/system/integrations", {}, signal),
  checkIntegrations: () => request<Integrations>("/api/system/integrations/check", { method: "POST" }),
  /** ADMIN : URL de consentement Google (OAuth 2.0 + PKCE ; le state et le verifier restent côté serveur). */
  googleAuthorize: () => request<{ authorizationUrl: string }>("/api/system/integrations/google/authorize", { method: "POST" }),
  googleCallback: (body: { state: string; code: string | null; error: string | null }) =>
    request<{ account: GoogleAccount }>("/api/system/integrations/google/callback", { method: "POST", json: body }),
  googleDisconnect: () => request<{ account: GoogleAccount }>("/api/system/integrations/google/disconnect", { method: "POST" }),
  googleDriveFolder: (folderId: string) =>
    request<{ driveFolder: DriveFolder }>("/api/system/integrations/google/drive-folder", { method: "POST", json: { folderId } }),
};

export const auditLogService = {
  list: (q: AuditLogQuery, signal?: AbortSignal) => {
    const params = new URLSearchParams({ page: String(q.page), size: String(q.size) });
    for (const key of ["search", "actor", "action", "outcome", "decision", "from", "to"] as const) if (q[key]) params.set(key, q[key]);
    return request<AuditLogPage>(`/api/audit/log?${params.toString()}`, {}, signal);
  },
  exportCsv: (q: Omit<AuditLogQuery, "page" | "size">, signal?: AbortSignal) => {
    const params = new URLSearchParams();
    for (const key of ["search", "actor", "action", "outcome", "decision", "from", "to"] as const) if (q[key]) params.set(key, q[key]);
    return requestBlob(`/api/audit/log/export?${params.toString()}`, signal);
  },
};

export const incidentsService = {
  list: (q: { status: string; page: number; size: number }, signal?: AbortSignal) => {
    const params = new URLSearchParams({ page: String(q.page), size: String(q.size) });
    if (q.status) params.set("status", q.status);
    return request<IncidentPage>(`/api/incidents?${params.toString()}`, {}, signal);
  },
  get: (id: string, signal?: AbortSignal) => request<Incident>(`/api/incidents/${encodeURIComponent(id)}`, {}, signal),
  open: (eventId: string, note?: string) => request<Incident>("/api/incidents", { method: "POST", json: { eventId, ...(note ? { note } : {}) } }),
  setStatus: (id: string, status: IncidentStatus, note?: string) =>
    request<Incident>(`/api/incidents/${encodeURIComponent(id)}/status`, { method: "POST", json: { status, ...(note ? { note } : {}) } }),
  addNote: (id: string, body: string) => request<Incident>(`/api/incidents/${encodeURIComponent(id)}/notes`, { method: "POST", json: { body } }),
};

/** Réponses automatiques : lecture pour tous les rôles, modification et vérification immédiate réservées à l'administrateur. */
export const autoRepliesService = {
  get: (signal?: AbortSignal) => request<AutoReplySettings>("/api/system/auto-replies", {}, signal),
  update: (body: AutoReplySettingsUpdate) => request<AutoReplySettings>("/api/system/auto-replies", { method: "PUT", json: body }),
  scan: () => request<AutoReplyScanSummary>("/api/system/auto-replies/scan", { method: "POST" }),
};

/** Centre de notifications de l'utilisateur connecté (isolation côté serveur : chacun ne voit que ses notifications). */
export type NotificationGroup = "mail" | "security" | "approvals" | "calendar" | "system";
export interface AppNotification {
  id: string;
  category: string;
  severity: "info" | "success" | "warning" | "critical";
  title: string;
  body: string | null;
  linkType: "email" | "approval" | "incident" | "conversation" | "calendar" | "settings" | null;
  linkId: string | null;
  googleAccount: string | null;
  createdAt: string;
  readAt: string | null;
}
export interface NotificationPage {
  items: AppNotification[];
  unread: number;
  unreadByGroup: Record<NotificationGroup, number>;
  hasMore: boolean;
  watch?: { lastScanAt: string | null; lastScanStatus: string | null; lastScanDetail: string | null };
}
/** Assistant proactif : suggestion d'action (rien n'est exécuté ; la demande est placée dans le champ de saisie). */
export interface AssistantSuggestion {
  id: string;
  kind: "security" | "meeting" | "document" | "reply" | "calendar_conflict" | "meeting_prep";
  priority: number;
  title: string;
  detail: string;
  prompt: string | null;
  emailId?: string;
}
export const assistantService = {
  suggestions: (signal?: AbortSignal) =>
    request<{ available: boolean; reason?: string; google?: string; suggestions: AssistantSuggestion[] }>("/api/assistant/suggestions", {}, signal),
};

export const notificationsService = {
  list: (params: { group?: NotificationGroup; unreadOnly?: boolean; before?: string; limit?: number } = {}, signal?: AbortSignal) => {
    const q = new URLSearchParams();
    if (params.group) q.set("group", params.group);
    if (params.unreadOnly) q.set("unreadOnly", "true");
    if (params.before) q.set("before", params.before);
    q.set("limit", String(params.limit ?? 30));
    return request<NotificationPage>(`/api/notifications?${q.toString()}`, {}, signal);
  },
  unreadCount: (signal?: AbortSignal) => request<{ unread: number; unreadByGroup: Record<NotificationGroup, number> }>("/api/notifications/unread-count", {}, signal),
  markRead: (id: string) => request<{ unread: number }>(`/api/notifications/${encodeURIComponent(id)}/read`, { method: "POST" }),
  markUnread: (id: string) => request<{ unread: number }>(`/api/notifications/${encodeURIComponent(id)}/unread`, { method: "POST" }),
  markAllRead: (group?: NotificationGroup) => request<{ updated: number; unread: number }>(`/api/notifications/read-all${group ? `?group=${group}` : ""}`, { method: "POST" }),
  scan: () => request<{ status: string; detail: string }>("/api/notifications/watch/scan", { method: "POST" }),
};
