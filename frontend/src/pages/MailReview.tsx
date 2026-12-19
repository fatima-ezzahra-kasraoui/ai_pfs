import { useState } from "react";
import { request } from "../services/http";
import "./MailReview.css";

const operations = { hold: "Mettre à l’écart", spam: "Déplacer vers les spams", restore: "Restaurer en réception" };
type Action = keyof typeof operations;
type Row = {
  ref: string; received: string; kind: "phishing" | "injection" | "review";
  source: "inbox" | "spam" | "hold"; actions: Partial<Record<Action, string>>;
};
type Result = { items?: Row[]; error?: string; done?: Action; scanned?: number; skipped?: number };
const names = { phishing: "Phishing suspecté", injection: "Consignes suspectes", review: "Contenu à vérifier" };
const locations = { inbox: "Réception", spam: "Spam", hold: "AgentShield - Quarantaine" };
const effects = {
  hold: "Le message quittera la boîte de réception. Il restera accessible sous le libellé Gmail « AgentShield - Quarantaine ».",
  spam: "Le message quittera la boîte de réception pour les spams Gmail. Il pourra ensuite être supprimé automatiquement par Gmail.",
  restore: "Le message réapparaîtra dans la boîte de réception. Ne le restaurez qu’après vérification de son origine.",
};
const errors: Record<string, string> = {
  disabled: "La connexion Gmail réelle est désactivée.",
  guard: "Le détecteur de phishing est indisponible.",
  stale: "Demande expirée ou message modifié. Actualisez la liste avant toute nouvelle action.",
};
function call(op: Action | "scan" | "list", ticket?: string) {
  return request<Result>("/api/system/integrations/google/mail-review", {
    method: "POST", json: { op, ticket, approved: !!ticket },
  });
}
export function MailReview() {
  const [rows, setRows] = useState<Row[]>([]);
  const [pending, select] = useState<{row: Row; op: Action} | null>(null);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  async function run(op: Action | "scan" | "list", ticket?: string) {
    if (busy) return;
    setBusy(true);
    setStatus(ticket ? "Vérification dans Gmail…" : "Consultation de Gmail…");
    select(null);
    try {
      const result = await call(op, ticket);
      if (result.error) {
        setStatus(errors[result.error] || "Résultat non confirmé. Vérifiez Gmail et les autorisations du compte connecté.");
        setRows([]);
      } else if (result.done && result.done === op) {
        setRows(previous => previous.filter(r => r.actions[result.done!] !== ticket));
        setStatus("Gmail a confirmé l’action. " + (op === "restore" ? "Message restauré." : "Cliquez sur « Messages déplacés » pour le retrouver."));
      } else if (result.items) {
        setRows(result.items);
        setStatus((op === "scan" ? result.scanned + " e-mail(s) en réception examinés. " : "") +
          result.items.filter(r => r.source === "inbox").length + " à vérifier · " +
          result.items.filter(r => r.source !== "inbox").length + " déplacé(s)." +
          (result.skipped ? " " + result.skipped + " vérification(s) incomplète(s)." : ""));
      } else throw new Error();
    } catch {
      setRows([]);
      setStatus("Résultat non confirmé. Vérifiez Gmail avant de réessayer.");
    } finally { setBusy(false); }
  }
  return <section className="mail-review" aria-label="Messages signalés et quarantaine">
    <h3>Messages signalés et quarantaine</h3>
    <p>La mise à l’écart conserve le message dans Gmail sous le libellé « AgentShield - Quarantaine ». Chaque déplacement demande votre accord.</p>
    <div className="mr-controls">
      <button disabled={busy} onClick={() => void run("scan")}>Analyser les 10 derniers e-mails</button>
      <button disabled={busy} onClick={() => void run("list")}>Messages déplacés</button>
    </div>
    <p role="status">{status}</p>
    {rows.length > 0 && <small>Les propositions expirent après 10 minutes.</small>}
    {rows.map(row => <article key={row.actions.hold || row.actions.restore}>
      <strong>{names[row.kind]} · {locations[row.source]}</strong>
      <p>{row.received && new Date(row.received).toLocaleString("fr-FR", {timeZone:"Africa/Casablanca"})} · Réf. {row.ref}</p>
      {row.source === "inbox" && <p>Ne cliquez sur aucun lien. Vérifiez la demande auprès de l’expéditeur par un autre moyen.</p>}
      {pending?.row === row ? <div className="mr-confirm">
        <strong>{operations[pending.op]} ?</strong><p>{effects[pending.op]}</p>
        <div className="mr-controls">
          <button disabled={busy} onClick={() => void run(pending.op, row.actions[pending.op])}>Approuver le déplacement</button>
          <button disabled={busy} onClick={() => select(null)}>Annuler</button>
        </div>
      </div> : <div className="mr-controls">
        {(Object.keys(operations) as Action[]).filter(op => row.actions[op]).map(op =>
          <button key={op} disabled={busy} onClick={() => select({row, op})}>{operations[op]}</button>)}
      </div>}
    </article>)}
  </section>;
}
