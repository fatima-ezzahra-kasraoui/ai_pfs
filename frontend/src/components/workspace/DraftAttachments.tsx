import { ExternalLink, Paperclip, Repeat2, Search, X } from "lucide-react";
import { useState } from "react";
import { ApiError } from "../../services/http";
import type { AttachmentCandidate, AttachmentChange, AttachmentChangeResult, AttachmentStatus, DraftAttachment } from "./types";

const FORMAT: Record<string, string> = {
  "application/pdf": "PDF",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "Word",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "Excel",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation": "PowerPoint",
  "text/plain": "Texte",
  "text/markdown": "Markdown",
  "text/csv": "CSV",
  "application/vnd.google-apps.document": "Google Docs",
  "application/vnd.google-apps.spreadsheet": "Google Sheets",
  "application/vnd.google-apps.presentation": "Google Slides",
};
export const formatLabel = (mime: string) => FORMAT[mime] ?? "Fichier";

export function sizeLabel(bytes: number): string {
  if (bytes < 1024) return `${bytes} o`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} Ko`;
  return `${(bytes / (1024 * 1024)).toFixed(1).replace(".", ",")} Mo`;
}

const STATUS_TEXT: Record<string, string> = {
  not_found: "Aucun fichier correspondant dans le dossier Drive autorisé : rien n'a été joint.",
  unavailable: "Google Drive n'est pas accessible : rien n'a été joint.",
  rejected: "Le fichier trouvé a été refusé par les contrôles de sécurité : rien n'a été joint.",
};

function serverMessage(e: unknown): string {
  return e instanceof ApiError ? (e.detail || (!/^HTTP \d+$/.test(e.message) ? e.message : `Pièce jointe non ajoutée (HTTP ${e.status}).`)) : "La pièce jointe n’a pas pu être modifiée. Réessayez.";
}

interface Props {
  attachments: DraftAttachment[];
  status?: AttachmentStatus | null;
  /** Absent : liste en lecture seule (demande en cours, e-mail envoyé). */
  onChange?: (change: AttachmentChange) => Promise<AttachmentChangeResult>;
}

/**
 * Pièces jointes d'un e-mail rédigé : fichiers RÉELS (nom, format, taille, source, empreinte courte), jamais un lien. Ajouter,
 * retirer ou remplacer crée une nouvelle version côté serveur et annule la demande d'approbation en attente. Si plusieurs fichiers
 * correspondent, l'utilisateur choisit : aucun choix au hasard.
 */
export function DraftAttachments({ attachments, status, onChange }: Props) {
  const [query, setQuery] = useState("");
  const [adding, setAdding] = useState(false);
  const [replacing, setReplacing] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [candidates, setCandidates] = useState<AttachmentCandidate[] | null>(null);

  const shownCandidates = candidates ?? ((status?.status === "ambiguous" || status?.status === "rejected") && attachments.length === 0 ? status.candidates ?? [] : []);
  const statusNote = attachments.length === 0 && status ? (status.status === "ambiguous" ? "" : STATUS_TEXT[status.status] ?? "") : "";

  async function run(change: AttachmentChange) {
    if (!onChange || busy) return;
    setBusy(true);
    setError("");
    try {
      const out = await onChange(change);
      if (out.status === "ambiguous") {
        setCandidates(out.candidates ?? []);
      } else {
        setCandidates(null);
        setQuery("");
        setAdding(false);
        setReplacing(null);
      }
    } catch (e) {
      setError(serverMessage(e));
    } finally {
      setBusy(false);
    }
  }

  const pick = (c: AttachmentCandidate) => void run({ kind: "add", fileId: c.fileId, ...(replacing ? { replaceFileId: replacing } : {}) });
  const search = () => {
    const q = query.trim();
    if (q) void run({ kind: "add", query: q, ...(replacing ? { replaceFileId: replacing } : {}) });
  };

  if (!attachments.length && !onChange && !statusNote) return null;

  return (
    <div className="ws-draft-attachments" aria-label="Pièces jointes">
      <div className="ws-attach-heading"><span><Paperclip size={16} aria-hidden="true" /> Pièces jointes</span><small>{attachments.length} fichier(s)</small></div>
      {!attachments.length && !statusNote && <p className="ws-attach-empty">Aucun document validé pour le moment.</p>}
      {attachments.length > 0 && (
        <ul className="ws-attach-list">
          {attachments.map((a) => (
            <li key={a.file_id} className="ws-attach-item">
              <Paperclip aria-hidden="true" size={14} />
              <span className="ws-attach-name">{a.name}</span>
              <span className="ws-attach-meta">
                {formatLabel(a.mime_type)} · {sizeLabel(a.size_bytes)} · {a.export_from ? `export ${formatLabel(a.export_from)}` : "Google Drive"}
                {" · "}<abbr title={`SHA-256 : ${a.sha256}`}>SHA {a.sha256.slice(0, 8)}</abbr>
              </span>
              {onChange && (
                <span className="ws-attach-actions">
                  <button type="button" disabled={busy} aria-label={`Remplacer ${a.name}`} onClick={() => { setReplacing(a.file_id); setAdding(true); setCandidates(null); }}>
                    <Repeat2 aria-hidden="true" size={13} /> Remplacer
                  </button>
                  <button type="button" disabled={busy} aria-label={`Retirer ${a.name}`} onClick={() => void run({ kind: "remove", fileId: a.file_id })}>
                    <X aria-hidden="true" size={13} /> Retirer
                  </button>
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
      {statusNote && <p className="ws-draft-note" role="status">{statusNote}{status?.reason ? ` (${status.reason})` : ""}</p>}
      {shownCandidates.length > 0 && onChange && (
        <div className="ws-attach-candidates" role="group" aria-label="Plusieurs fichiers correspondent">
          <p className="ws-draft-note">Plusieurs fichiers correspondent. Choisissez celui à joindre :</p>
          {shownCandidates.map((c) => (
            <button key={c.fileId} type="button" disabled={busy} onClick={() => pick(c)}>
              {busy ? "Vérification…" : c.name} <span className="ws-muted">({formatLabel(c.mimeType)}{c.modifiedTime ? `, modifié le ${new Date(c.modifiedTime).toLocaleDateString("fr-FR")}` : ""})</span>
            </button>
          ))}
        </div>
      )}
      {onChange && (adding ? (
        <form className="ws-attach-form" onSubmit={(e) => { e.preventDefault(); search(); }}>
          <label className="sr-only" htmlFor="attach-query">{replacing ? "Fichier de remplacement" : "Fichier à joindre"}</label>
          <input id="attach-query" value={query} maxLength={300} disabled={busy} placeholder={replacing ? "Fichier de remplacement (ex. CV anglais)" : "Ex. mon CV, la présentation PowerPoint"}
            onChange={(e) => setQuery(e.target.value)} />
          <button type="submit" className="ws-btn ws-btn-primary" disabled={busy || !query.trim()}><Search aria-hidden="true" size={13} /> {busy ? "Vérification…" : "Rechercher dans Drive"}</button>
          <button type="button" className="ws-btn ws-btn-ghost" disabled={busy} onClick={() => { setAdding(false); setReplacing(null); setCandidates(null); setError(""); }}>Annuler</button>
        </form>
      ) : attachments.length < 5 && (
        <button type="button" className="ws-attach-add" onClick={() => setAdding(true)} aria-label="Ajouter une pièce jointe"><Paperclip aria-hidden="true" size={13} /> Ajouter par nom</button>
      ))}
      {onChange && <a className="ws-attach-add" href="https://drive.google.com/drive/my-drive" target="_blank" rel="noopener noreferrer"><ExternalLink size={13} aria-hidden="true" /> Ouvrir Google Drive</a>}
      {error && <p role="alert" className="ws-draft-error">{error}</p>}
    </div>
  );
}
