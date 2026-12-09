import { CalendarPlus, Check, ExternalLink, FileUp, Forward, Mail, PenLine, ShieldCheck, Trash2, X, type LucideIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { APPROVAL_STATUS_LABEL, PARAM_LABEL, TOOL_ACTION_LABEL, TOOL_APP, approvalsStore, canApprove, decisionErrorMessage, useApprovalsVersion } from "../../approvals/approvalsStore";
import { useOptionalUser } from "../../auth/AuthContext";
import { SEVERITY_LABEL, formatDateTime } from "../../format";
import { useAsync } from "../../hooks";
import { approvalsService } from "../../services/approvals.service";
import type { Approval } from "../../types";
import type { PendingAction, SecurityExplanation } from "./types";
import { ExplanationBody } from "./VerdictCard";

const ICON: Record<string, LucideIcon> = {
  send_email: Mail, reply_email: Mail, forward_email: Forward, create_draft: PenLine, upload_drive_file: FileUp,
  save_attachment_to_drive: FileUp, delete_file: Trash2, create_calendar_event: CalendarPlus,
};

function paramText(v: unknown): string {
  if (v == null) return "—";
  if (typeof v === "string") return v;
  if (Array.isArray(v)) return v.map(paramText).join(", ");
  return JSON.stringify(v);
}

/**
 * Carte d'approbation dans le chat. Deux notions distinctes :
 *  - la décision de sécurité (Guard C → CONFIRM) : l'action respecte les règles mais exige un accord ;
 *  - l'approbation humaine : seul un APPROVER ou un ADMIN peut l'accorder (contrôle réel côté backend).
 * L'état est celui du backend (GET /api/approvals/{id}) et partagé avec l'Approval Center.
 */
export function ApprovalCard({ action, explanation, onDetails }: { action: PendingAction; explanation?: SecurityExplanation | null; onDetails?: () => void }) {
  const user = useOptionalUser();
  const approver = canApprove(user);
  const version = useApprovalsVersion();
  const { state, reload } = useAsync(
    (signal) => (approver ? approvalsService.get(action.approvalId, signal) : Promise.resolve(null)),
    [action.approvalId, approver, version],
  );
  useEffect(() => {
    if (!approver) return;
    const timer = window.setInterval(reload, 15000);
    return () => window.clearInterval(timer);
  }, [approver, reload]);
  const approval: Approval | null = state.status === "ready" ? state.data : null;
  const status = approval?.status ?? "PENDING";
  const Icon = ICON[action.tool] ?? ShieldCheck;
  const label = TOOL_ACTION_LABEL[action.tool] ?? action.tool;
  const app = TOOL_APP[action.tool];

  return (
    <section className={`ws-approval is-${status.toLowerCase()}`} aria-label={`Action à approuver : ${label}`}>
      <header className="ws-approval-head">
        <span className="ws-approval-icon" aria-hidden="true"><Icon size={17} /></span>
        <div className="ws-approval-title">
          <strong>{status === "PENDING" ? "Action à approuver" : "Décision enregistrée"} : {label}</strong>
          <small>Action sensible{app ? ` · ${app}` : ""}{action.riskLevel ? ` · risque ${(SEVERITY_LABEL[action.riskLevel] ?? action.riskLevel).toLowerCase()}` : ""}</small>
        </div>
        <span className={`ws-pill ws-pill-${status.toLowerCase()}`}>{approver ? APPROVAL_STATUS_LABEL[status] ?? status : "Soumise à un approbateur"}</span>
      </header>

      {approval?.parameters && Object.keys(approval.parameters).length > 0 && (
        <dl className="ws-approval-params">
          {Object.entries(approval.parameters).map(([k, v]) => (
            <div key={k}>
              <dt>{PARAM_LABEL[k] ?? k}</dt>
              <dd className={k === "body" || k === "content" || k === "description" ? "ws-approval-preview" : undefined}>{paramText(v)}</dd>
            </div>
          ))}
        </dl>
      )}
      {state.status === "error" && <p className="ws-muted ws-approval-note">Le détail de la demande n'a pas pu être chargé. <button type="button" className="ws-link-btn" onClick={reload}>Réessayer</button></p>}

      <div className="ws-approval-guard">
        <ShieldCheck aria-hidden="true" size={18} />
        <div>
          <strong>Décision du Guard : {explanation?.title ?? "Confirmation nécessaire"}</strong>
          {explanation ? (
            <ExplanationBody explanation={explanation} historical={status !== "PENDING"} />
          ) : (
            <span>
              Pourquoi ? {approval?.reason ?? "Cette action peut avoir un impact sur vos emails, vos fichiers ou votre agenda."} Elle ne sera exécutée qu'une seule fois, avec ces paramètres exacts, après approbation.
            </span>
          )}
          {onDetails && <button type="button" className="ws-link-btn" onClick={onDetails}>Voir les détails techniques</button>}
        </div>
      </div>

      {approver && approval ? (
        <Decide key={approval.parametersHash} approval={approval} />
      ) : !approver ? (
        <p className="ws-approval-note">Seul un approbateur (rôle APPROVER ou ADMIN) peut approuver ou refuser cette action. Elle reste suspendue d'ici là.</p>
      ) : null}

      {status === "APPROVED" && <p className="ws-approval-note">Approbation enregistrée. Ce statut ne confirme pas le succès de l’exécution.</p>}
      {approval?.decidedBy && (
        <p className="ws-muted ws-approval-note">Décidée par {approval.decidedBy}{approval.decidedAt ? ` le ${formatDateTime(approval.decidedAt)}` : ""}.</p>
      )}
      {approver && (
        <Link className="ws-link-btn" to="/approvals">Ouvrir l'Approval Center <ExternalLink aria-hidden="true" size={12} /></Link>
      )}
    </section>
  );
}

function Decide({ approval }: { approval: Approval }) {
  const [pending, setPending] = useState<"approve" | "reject" | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [subject, setSubject] = useState(paramText(approval.parameters?.subject));
  const [body, setBody] = useState(paramText(approval.parameters?.body));
  const [saved, setSaved] = useState(false);
  if (approval.status !== "PENDING") return null;
  const editable = approval.toolName === "send_email" && !approval.simulationId && typeof approval.parameters?.subject === "string" && typeof approval.parameters?.body === "string";
  async function save() {
    setBusy(true); setError(null);
    try {
      await approvalsService.revise(approval.id, approval.parametersHash, subject, body);
      setSaved(true);
      approvalsStore.changed();
    } catch (e) { setError(decisionErrorMessage(e)); }
    finally { setBusy(false); }
  }

  async function confirm() {
    if (!pending) return;
    setBusy(true);
    setError(null);
    try {
      if (pending === "approve") await approvalsService.approve(approval.id, approval.parametersHash);
      else await approvalsService.reject(approval.id, approval.parametersHash);
      approvalsStore.changed();
    } catch (e) {
      setError(decisionErrorMessage(e));
    } finally {
      setBusy(false);
      setPending(null);
    }
  }

  return (
    <div className="ws-approval-actions">
      {error && <p role="alert" className="ws-approval-error">{error}</p>}
      {saved ? <p>Modification enregistrée. Rechargez la demande avant de l’approuver.</p> : editing ? (
        <div className="ws-approval-confirm" style={{ width: "100%" }}>
          <label>Objet<input style={{ width: "100%" }} value={subject} maxLength={200} disabled={busy} onChange={e => setSubject(e.target.value)} /></label>
          <label>Contenu<textarea style={{ width: "100%", minHeight: 220 }} value={body} maxLength={20000} disabled={busy} onChange={e => setBody(e.target.value)} /></label>
          <button type="button" className="ws-btn ws-btn-primary" disabled={busy || !subject.trim() || !body.trim()} onClick={() => void save()}>Enregistrer les modifications</button>
          <button type="button" className="ws-btn ws-btn-ghost" disabled={busy} onClick={() => { setEditing(false); setSubject(paramText(approval.parameters?.subject)); setBody(paramText(approval.parameters?.body)); }}>Annuler</button>
        </div>
      ) : !pending ? (
        <>
          {editable && <button type="button" className="ws-btn ws-btn-ghost" onClick={() => setEditing(true)}><PenLine size={15} /> Modifier</button>}
          <button type="button" className="ws-btn ws-btn-primary" onClick={() => setPending("approve")}><Check aria-hidden="true" size={15} /> Approuver</button>
          <button type="button" className="ws-btn ws-btn-ghost" onClick={() => setPending("reject")}><X aria-hidden="true" size={15} /> Refuser</button>
        </>
      ) : (
        <div role="alertdialog" aria-label="Confirmation de la décision" className="ws-approval-confirm">
          <p>{pending === "approve" ? "Confirmer l'approbation : l'action sera exécutée avec ces paramètres exacts." : "Confirmer le refus : l'action ne sera pas exécutée."}</p>
          <button type="button" className="ws-btn ws-btn-primary" disabled={busy} onClick={() => void confirm()}>{pending === "approve" ? "Confirmer l'approbation" : "Confirmer le refus"}</button>
          <button type="button" className="ws-btn ws-btn-ghost" disabled={busy} onClick={() => setPending(null)}>Annuler</button>
        </div>
      )}
    </div>
  );
}
