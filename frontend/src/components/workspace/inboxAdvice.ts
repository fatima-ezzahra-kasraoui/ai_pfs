import type { EmailView, InboxMessage } from "./types";

export const contextual = (m: InboxMessage) => m.security === "context_warning" ||
  (m.security === "suspicious_content" && /^ensemble suspect \(score (?:0\.\d{2}|1\.00)\)$/i.test(m.reason));
export const withheld = (m: InboxMessage) => ["isolated_injection", "phishing_removed", "withheld"].includes(m.security);
export const locationNote = "AgentShield a masqué ce message ici. L’original reste dans Gmail, sans déplacement ni suppression.";
export const groupNote = "Une alerte concerne le groupe de messages. Elle ne signifie pas que chaque e-mail est dangereux.";
export const showSummary = (m: InboxMessage, mode: EmailView["mode"]) =>
  m.security === "checked" && !!m.summary && m.summaryKind !== "none" && (mode !== "list" || m.summaryKind === "excerpt");

export function inboxAdvice(m: InboxMessage) {
  if (contextual(m)) return { why: "Ce message fait partie du groupe à vérifier.", action: "Vérifiez l’expéditeur avant de répondre." };
  switch (m.security) {
    case "phishing_removed":
    case "phishing_warning":
      return { why: "Cet e-mail pourrait chercher à vous tromper pour obtenir des informations personnelles.",
        action: "Ne répondez pas, ne cliquez sur aucun lien et n’ouvrez aucune pièce jointe. Si vous soupçonnez une fraude, signalez le message dans Gmail." };
    case "isolated_injection":
      return { why: "Ce message semble contenir des consignes destinées à manipuler l’assistant.",
        action: "Ne suivez pas ces consignes. Si vous connaissez l’expéditeur, contactez-le par un autre moyen." };
    case "suspicious_content":
    case "withheld":
      return { why: "AgentShield a repéré du contenu suspect ou n’a pas pu vérifier le message.",
        action: "Vérifiez la demande auprès de l’expéditeur par un autre moyen avant d’agir." };
    case "unavailable":
      return { why: "AgentShield n’a pas pu vérifier ce message en entier.", action: "Réessayez l’analyse avant d’agir." };
    case "checked": return { why: "Aucun avertissement", action: "" };
    default: return { why: "Vérification incomplète", action: "Réessayez l’analyse." };
  }
}

export function inboxCopy(view: EmailView): string {
  const parts = ["Smart Inbox · Gmail"];
  if (view.contextWarning || view.items.some(contextual)) parts.push(groupNote);
  for (const m of view.items) {
    const advice = inboxAdvice(m);
    parts.push([withheld(m) ? "Message masqué dans AgentShield" : [m.subject || "(Sans objet)", m.sender].filter(Boolean).join(" — "),
      m.received, showSummary(m, view.mode) ? (m.summaryKind === "ai" ? "Synthèse IA — " : "Extrait — ") + m.summary : "",
      view.mode === "digest" && m.security === "checked" ? ({reply:"Réponse suggérée", information:"Information", review:"À examiner", unknown:""})[m.priority] : "",
      advice.why, advice.action, withheld(m) ? locationNote : ""].filter(Boolean).join("\n"));
  }
  return parts.join("\n\n");
}
