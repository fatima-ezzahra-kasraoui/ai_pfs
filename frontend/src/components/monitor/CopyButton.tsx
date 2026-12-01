import { Check, Copy } from "lucide-react";
import { useState } from "react";

/** Copie une valeur dans le presse-papiers ; confirme visuellement et textuellement (aria-live). */
export function CopyButton({ value, label, className = "", children }: { value: string; label: string; className?: string; children?: React.ReactNode }) {
  const [state, setState] = useState<"idle" | "copied" | "error">("idle");
  async function copy(e: React.MouseEvent) {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setState("copied");
    } catch {
      setState("error");
    }
    window.setTimeout(() => setState("idle"), 1500);
  }
  return (
    <button type="button" className={`mon-copy ${className}`} aria-label={label} title={state === "error" ? "Copie impossible" : label} onClick={(e) => void copy(e)}>
      {state === "copied" ? <Check aria-hidden="true" size={13} /> : <Copy aria-hidden="true" size={13} />}
      {children}
      <span className="sr-only" role="status">{state === "copied" ? "Copié" : state === "error" ? "Copie impossible" : ""}</span>
    </button>
  );
}
