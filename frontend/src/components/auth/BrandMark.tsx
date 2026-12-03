/** Marque AgentShield (mêmes formes que la barre latérale). `tone="light"` pour les fonds sombres. */
export function BrandMark({ size = 36, tone = "default" }: { size?: number; tone?: "default" | "light" }) {
  const [a, b, c] = tone === "light" ? ["#8d6cb0", "#c7afdd", "#2d2140"] : ["#a88bc4", "#6d4d91", "#e2d5ee"];
  return (
    <svg viewBox="15 15 70 70" width={size} height={size} aria-hidden="true" focusable="false">
      <rect x="20" y="20" width="42" height="42" rx="10" fill={a} />
      <rect x="38" y="38" width="42" height="42" rx="10" fill={b} />
      <rect x="38" y="38" width="24" height="24" rx="5" fill={c} />
    </svg>
  );
}
