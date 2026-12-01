import { ChevronsUp } from "lucide-react";

export function NewEventsBanner({ count, onShow }: { count: number; onShow: () => void }) {
  if (count === 0) return null;
  return (
    <div className="mon-banner" role="status">
      <ChevronsUp aria-hidden="true" size={16} />
      <span><strong>{count} {count > 1 ? "nouveaux événements" : "nouvel événement"}</strong> {count > 1 ? "sont disponibles" : "est disponible"}.</span>
      <button type="button" onClick={onShow}>Afficher</button>
    </div>
  );
}
