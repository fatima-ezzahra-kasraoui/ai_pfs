/** Pagination « Précédent / Suivant » ; `page` commence à 0. */
export function Pagination({ page, size, total, onGoto, label = "événement(s)" }: { page: number; size: number; total: number; onGoto: (p: number) => void; label?: string }) {
  const pages = Math.max(1, Math.ceil(total / size));
  return (
    <nav className="pagination" aria-label="Pagination">
      <button type="button" onClick={() => onGoto(page - 1)} disabled={page <= 0}>
        Précédent
      </button>
      <span aria-live="polite">
        Page {page + 1} sur {pages} — {total} {label}
      </span>
      <button type="button" onClick={() => onGoto(page + 1)} disabled={page + 1 >= pages}>
        Suivant
      </button>
    </nav>
  );
}
