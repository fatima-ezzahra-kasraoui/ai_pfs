import { AlertTriangle, CalendarClock, CalendarX2, FileSearch, Lightbulb, Reply, Users } from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { assistantService, type AssistantSuggestion } from "../../services/api";

const ICON: Record<AssistantSuggestion["kind"], LucideIcon> = {
  security: AlertTriangle, meeting: Users, document: FileSearch, reply: Reply, calendar_conflict: CalendarX2, meeting_prep: CalendarClock,
};

/**
 * Assistant proactif : actions suggérées à partir des e-mails récents et de l'agenda. Un clic place la demande dans le champ de
 * saisie ; l'utilisateur la relit et l'envoie lui-même (Guards et approbation habituels). Rien n'est exécuté automatiquement.
 * E-mail signalé par les Guards : avertissement seul, sans action. Masqué si l'utilisateur n'a pas accès à la boîte de l'agent.
 */
export function ProactiveSuggestions({ onUse }: { onUse: (prompt: string) => void }) {
  const [items, setItems] = useState<AssistantSuggestion[] | null>(null);
  useEffect(() => {
    const ctrl = new AbortController();
    assistantService.suggestions(ctrl.signal).then(
      (r) => setItems(r.available ? r.suggestions : []),
      () => setItems([]),
    );
    return () => ctrl.abort();
  }, []);
  if (!items || items.length === 0) return null;
  return (
    <section className="ws-proactive" aria-label="Suggestions de l'assistant">
      <p className="ws-proactive-head"><Lightbulb aria-hidden="true" size={15} /> Suggestions à partir de vos e-mails et de votre agenda</p>
      <ul>
        {items.map((s) => {
          const Icon = ICON[s.kind] ?? Lightbulb;
          return (
            <li key={s.id} className={`ws-proactive-item is-${s.kind}`}>
              <Icon aria-hidden="true" size={15} />
              <div>
                <strong>{s.title}</strong>
                <span className="ws-muted">{s.detail}</span>
              </div>
              {s.prompt && (
                <button type="button" className="ws-btn ws-btn-ghost" onClick={() => onUse(s.prompt as string)} aria-label={`Préparer : ${s.title}`}>
                  Préparer
                </button>
              )}
            </li>
          );
        })}
      </ul>
      <p className="ws-muted ws-proactive-note">Rien n'est envoyé automatiquement : la demande s'affiche dans le champ de saisie pour que vous la relisiez.</p>
    </section>
  );
}
