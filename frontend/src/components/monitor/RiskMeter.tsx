import { RISK_LABEL } from "./model";

/** Trois barres + libellé : le niveau est lisible sans la couleur. Aucun niveau « critique » : le contrat n'a que low, medium, high. */
export function RiskMeter({ risk }: { risk: "low" | "medium" | "high" | null }) {
  const level = risk === "high" ? 3 : risk === "medium" ? 2 : risk === "low" ? 1 : 0;
  return (
    <span className={`mon-risk mon-risk-${risk ?? "none"}`}>
      <span className="mon-bars" aria-hidden="true">{[1, 2, 3].map((i) => <i key={i} className={i <= level ? "on" : ""} />)}</span>
      {risk ? RISK_LABEL[risk] : "—"}
    </span>
  );
}
