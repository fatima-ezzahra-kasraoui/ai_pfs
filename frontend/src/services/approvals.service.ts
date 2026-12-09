import type { Approval, ApprovalPage, ApprovalStatus } from "../types";
import { request } from "./http";

/** Approval Center : validation humaine des actions CONFIRM (contrat : /api/approvals). Réservé aux rôles APPROVER et ADMIN. */
export const approvalsService = {
  list: (q: { status: ApprovalStatus | ""; page: number; size: number }, signal?: AbortSignal) => {
    const params = new URLSearchParams({ page: String(q.page), size: String(q.size) });
    if (q.status) params.set("status", q.status);
    return request<ApprovalPage>(`/api/approvals?${params.toString()}`, {}, signal);
  },
  get: (id: string, signal?: AbortSignal) => request<Approval>(`/api/approvals/${encodeURIComponent(id)}`, {}, signal),
  revise: (id: string, parametersHash: string, subject: string, body: string) =>
    request<Approval>(`/api/approvals/${encodeURIComponent(id)}/revise`, { method: "POST", json: { parametersHash, subject, body } }),
  /** `parametersHash` est lu dans la demande affichée : le backend refuse (409) si les paramètres ont changé. */
  approve: (id: string, parametersHash: string, comment?: string) =>
    request<Approval>(`/api/approvals/${encodeURIComponent(id)}/approve`, { method: "POST", json: { parametersHash, ...(comment ? { comment } : {}) } }),
  reject: (id: string, parametersHash: string, comment?: string) =>
    request<Approval>(`/api/approvals/${encodeURIComponent(id)}/reject`, { method: "POST", json: { parametersHash, ...(comment ? { comment } : {}) } }),
};
