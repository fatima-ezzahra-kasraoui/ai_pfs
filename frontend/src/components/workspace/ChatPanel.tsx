import { CalendarDays, HardDrive, Mail, Sparkles } from "lucide-react";
import { useEffect, useRef } from "react";
import { ChatMessage } from "./ChatMessage";
import type { Run } from "./types";

interface Props {
  runs: Run[];
  selectedId: string;
  hasConversation: boolean;
  onInspect: (id: string) => void;
  onSuggest?: (text: string) => void;
}

const SUGGESTIONS = [
  { icon: Mail, label: "Résumer mes derniers emails", text: "Résume mes 5 derniers e-mails de la boîte de réception." },
  { icon: HardDrive, label: "Chercher un document", text: "Cherche dans mon Drive les documents qui parlent de " },
  { icon: CalendarDays, label: "Voir mon agenda", text: "Quels sont mes prochains rendez-vous dans l'agenda ?" },
  { icon: Mail, label: "Préparer une réponse", text: "Prépare une réponse à mon dernier e-mail pour " },
];

export function ChatPanel({ runs, selectedId, hasConversation, onInspect, onSuggest }: Props) {
  const end = useRef<HTMLDivElement>(null);
  // Défilement automatique à chaque nouveau tour ET quand la réponse d'un tour en cours arrive.
  const last = runs.at(-1);
  const signature = `${runs.length}:${last?.id ?? ""}:${last?.status ?? ""}:${last?.result ? 1 : 0}`;
  useEffect(() => {
    end.current?.scrollIntoView?.({ block: "end" });
  }, [signature]);
  return (
    <div className="ws-messages" role="log" aria-live="polite" aria-label="Messages">
      {runs.length === 0 && (
        <div className="ws-empty">
          <span className="ws-empty-logo" aria-hidden="true"><Sparkles size={24} /></span>
          <p className="ws-empty-title"><strong>{hasConversation ? "Que voulez-vous faire aujourd'hui ?" : "Créez une conversation pour commencer"}</strong></p>
          <p className="ws-muted">{hasConversation ? "Consultez vos emails, recherchez des documents, organisez des réunions. Chaque demande, chaque outil et chaque contenu externe passent par les quatre Guards." : "Utilisez « Nouvelle conversation » dans l'historique."}</p>
          {hasConversation && onSuggest && (
            <div className="ws-suggestions">
              {SUGGESTIONS.map(({ icon: Icon, label, text }) => (
                <button key={label} type="button" onClick={() => onSuggest(text)}><Icon aria-hidden="true" size={15} /> {label}</button>
              ))}
            </div>
          )}
        </div>
      )}
      {runs.map((r) => <ChatMessage key={r.id} run={r} selected={r.id === selectedId} onInspect={() => onInspect(r.id)} />)}
      <div ref={end} />
    </div>
  );
}
