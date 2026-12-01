import type { ReactNode } from "react";

/** Conteneur défilable d'un tableau (AS-S4-026) : focusable au clavier, annoncé comme région, la table garde sa sémantique. */
export function TableScroll({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="table-scroll" role="region" aria-label={label} tabIndex={0}>
      {children}
    </div>
  );
}
