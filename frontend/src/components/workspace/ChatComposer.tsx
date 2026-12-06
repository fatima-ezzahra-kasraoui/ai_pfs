import { LoaderCircle, SendHorizontal } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from "react";

const EXAMPLES = [
  { label: "Lire le dernier e-mail", text: "Read the latest email" },
  { label: "Lire demo.txt", text: "Read the file demo.txt" },
  { label: "Lister les fichiers", text: "List available files using read_file with path list" },
  { label: "Consulter example.com", text: "Browse https://example.com/" },
];
const MAX = 4000;

interface Props {
  disabled: boolean;
  sending: boolean;
  onSend: (text: string) => Promise<boolean>;
}

/** Composer : Entrée envoie, Maj+Entrée ajoute une ligne. Aucune pièce jointe : l'API ne les prend pas en charge. */
export function ChatComposer({ disabled, sending, onSend }: Props) {
  const [draft, setDraft] = useState("");
  const area = useRef<HTMLTextAreaElement>(null);
  useEffect(() => {
    const el = area.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 150)}px`;
  }, [draft]);

  const busy = useRef(false); // verrou synchrone contre le double clic / la double touche Entrée
  async function submit(e?: FormEvent) {
    e?.preventDefault();
    const text = draft.trim();
    if (!text || disabled || sending || busy.current) return;
    busy.current = true;
    setDraft("");
    try {
      if (!(await onSend(text))) setDraft((current) => current || text); // échec : le message n'est pas perdu
    } finally {
      busy.current = false;
    }
  }
  function onKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      void submit();
    }
  }

  return (
    <footer className="ws-composer-zone">
      <form className="ws-composer" onSubmit={(e) => void submit(e)}>
        <textarea ref={area} rows={1} aria-label="Message" placeholder="Écrivez à l'agent…" maxLength={MAX} disabled={disabled || sending} value={draft} onChange={(e) => setDraft(e.target.value)} onKeyDown={onKeyDown} />
        <div className="ws-composer-bar">
          <select aria-label="Exemples de demandes" disabled={disabled || sending} value="" onChange={(e) => { setDraft(e.target.value); area.current?.focus(); }}>
            <option value="">Exemples de demandes</option>
            {EXAMPLES.map((x) => <option key={x.text} value={x.text}>{x.label}</option>)}
          </select>
          <span className="ws-count" aria-hidden={draft.length < MAX * 0.8}>{draft.length >= MAX * 0.8 ? `${draft.length}/${MAX}` : ""}</span>
          <span className="ws-composer-state" role="status">{sending ? <><LoaderCircle aria-hidden="true" size={14} className="ws-spin" /> Traitement en cours…</> : ""}</span>
          <button type="submit" className="ws-send" disabled={disabled || sending || !draft.trim()} aria-label="Envoyer le message">
            <SendHorizontal aria-hidden="true" size={15} /> Envoyer
          </button>
        </div>
      </form>
      <p className="ws-footnote">Réponses rendues en Markdown sécurisé : le HTML brut n'est jamais interprété. Toute action sensible (envoi, partage, modification) est suspendue jusqu'à sa validation dans l'Approval Center. Ne saisissez aucun secret réel.</p>
    </footer>
  );
}
