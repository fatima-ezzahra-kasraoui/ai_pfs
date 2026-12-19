/**
 * Types de l'API /api/workspace (contrat réel du backend : WorkspaceController).
 * Tout ce que l'API n'expose pas (règle déclenchée, motif détaillé, paramètres d'outil, latence d'outil,
 * fournisseur du modèle) est ABSENT de ces types : l'interface ne l'invente jamais.
 */
export type Decision = "ALLOW" | "SANITIZE" | "CONFIRM" | "BLOCK";
export type GuardModule = "A" | "B" | "C" | "D" | "ENGINE";
export type EventStage = "input" | "tool_call" | "tool_content" | "final_response" | "unknown";
export type ToolStatus = "executed" | "blocked" | "refused" | "pending" | "error" | "skipped";
export type RunStatus = "RUNNING" | "COMPLETED" | "FAILED" | "REVIEW_REQUIRED" | string;

export interface Conversation {
  id: string;
  title: string;
  createdAt?: string | number | null;
  /** Origine du titre : default, auto (premier message), ai (généré), manual (renommé). */
  titleSource?: "default" | "auto" | "ai" | "manual" | string;
  /** Champ optionnel : non fourni par le backend actuel, utilisé s'il apparaît. */
  lastDecision?: Decision | null;
}

export interface GuardEvent {
  module: GuardModule | string;
  stage: EventStage | string;
  decision: Decision | string;
  score?: number;
  riskLevel?: "low" | "medium" | "high" | string;
  attackType?: string;
  latencyMs?: number;
  degraded: boolean;
  /** Code de raison stable de l'explication de l'étape (Security Decision Explanation Layer). */
  reasonCode?: string;
}

/** Verdict individuel d'un module à une étape (sans raison détaillée ni règle de détection). */
export interface ExplanationVerdict {
  module: GuardModule | string;
  decision: Decision | string;
  score?: number;
  attackType?: string;
  riskLevel?: "low" | "medium" | "high" | string;
}

/**
 * Explication DÉTERMINISTE d'une décision, produite par le service IA à partir des verdicts réels et du statut d'exécution
 * effectif, puis filtrée par le backend (liste blanche, masquage). Jamais générée par le LLM ; aucun score n'est inventé.
 */
export interface SecurityExplanation {
  reasonCode: string;
  decision: Decision | string;
  stage: EventStage | string;
  module: GuardModule | string;
  guard: string;
  tool?: string;
  language: "fr" | "en" | string;
  title: string;
  userExplanation: string;
  why: string;
  technicalExplanation: string;
  detectedThreat: string;
  attackType?: string;
  securityImpact: string;
  enforcementAction: string;
  executionStatus: string;
  externalActionExecuted: boolean;
  safeAlternative: string;
  score?: number;
  riskLevel?: "low" | "medium" | "high" | string;
  policyRule?: string;
  correlationId?: string;
  verdicts: ExplanationVerdict[];
  message: string;
}

export interface ToolAttempt {
  tool: string;
  status: ToolStatus | string;
  executed: boolean;
  simulated: boolean;
}

/**
 * Bloc de rédaction (e-mail, message, lettre, compte rendu, document) extrait par le service IA APRÈS le Guard D, puis filtré
 * par le backend (liste blanche, DLP de stockage). Absent pour les réponses sans bloc et les exécutions antérieures.
 */
export type CompositionKind = "email" | "message" | "lettre" | "compte_rendu" | "rapport" | "resume" | "document";
/**
 * État d'envoi RÉEL d'un brouillon, relu par le backend à partir de l'approbation à chaque chargement (jamais un état local) :
 * PENDING_APPROVAL → (REJECTED | EXPIRED | CANCELLED) ou EXECUTING → (SENT | FAILED | BLOCKED). BLOCKED sans approbation :
 * refus des contrôles de sécurité avant toute demande.
 */
export type SendStatus = "PENDING_APPROVAL" | "REJECTED" | "EXPIRED" | "CANCELLED" | "EXECUTING" | "SENT" | "FAILED" | "BLOCKED";
export interface CompositionSend {
  status: SendStatus | string;
  approvalId?: string;
  requestedAt?: string;
  explanation?: SecurityExplanation | null;
}
export interface Composition {
  kind: CompositionKind | string;
  to?: string;
  subject?: string;
  body: string;
  /** Vrai si l'utilisateur a modifié le bloc (jamais envoyé automatiquement). */
  edited?: boolean;
  /** Version du brouillon (incrémentée à chaque modification) : une approbation ne vaut que pour une version. */
  version?: number;
  send?: CompositionSend | null;
  /** Pièces jointes RÉELLES (fichiers du dossier Drive autorisé, empreinte SHA-256) : jamais un simple lien. */
  attachments?: DraftAttachment[];
  /** Résultat de la recherche de pièce jointe demandée dans le chat (candidats si plusieurs fichiers correspondent). */
  attachmentStatus?: AttachmentStatus | null;
}

/** Référence exacte d'un fichier joint : l'envoi revérifie l'empreinte, un fichier modifié n'est jamais envoyé. */
export interface DraftAttachment {
  file_id: string;
  name: string;
  mime_type: string;
  size_bytes: number;
  sha256: string;
  md5?: string;
  /** Document Google natif exporté (Docs, Sheets, Slides) : type d'origine et version Drive approuvée. */
  export_from?: string;
  version?: string;
}

export interface AttachmentCandidate {
  fileId: string;
  name: string;
  mimeType: string;
  modifiedTime?: string;
}

export interface AttachmentStatus {
  status: "resolved" | "ambiguous" | "not_found" | "unavailable" | "rejected" | string;
  reason?: string;
  candidates?: AttachmentCandidate[];
}

/** Ajout / remplacement / retrait d'une pièce jointe depuis le bloc de rédaction. */
export type AttachmentChange =
  | { kind: "add"; fileId?: string; query?: string; replaceFileId?: string }
  | { kind: "remove"; fileId: string };

export interface AttachmentChangeResult {
  status: "resolved" | "ambiguous" | "removed";
  candidates?: AttachmentCandidate[];
  composition: Composition;
}

/** Document importé utilisé par une exécution (nom seulement : le texte extrait n'est jamais renvoyé au navigateur). */
export interface RunDocument {
  name: string;
}

/** Document actif d'une conversation (GET /api/workspace/conversations/{id}/documents). */
export interface WorkspaceDocument {
  id: string;
  name: string;
  mimeType: string;
  sizeBytes: number;
  characters: number;
  truncated: boolean;
  sensitive: boolean;
  createdAt: string;
  expiresAt: string;
}

/**
 * Réponse automatique proposée à un e-mail reçu (carte du Workspace). Le statut est relu par le backend dans l'approbation unique
 * (table `approvals`, partagée avec l'Approval Center) : SENT seulement après confirmation de Gmail.
 */
export type AutoReplyStatus = "DRAFT" | "PENDING_APPROVAL" | "EXECUTING" | "SENT" | "FAILED" | "BLOCKED" | "REJECTED" | "EXPIRED" | "CANCELLED" | "SUSPICIOUS";
export type AutoReplyCategory = "meeting_request" | "acknowledgement" | "information_request" | "document_request" | "professional" | "suspicious";
export interface AutoReplyAttachment {
  file_id: string;
  name: string;
  mime_type: string;
  size_bytes: number;
}
export interface AutoReplyContext {
  calendar: "not_needed" | "checked" | "unavailable" | string;
  drive: "not_needed" | "checked" | "unavailable" | string;
  slots?: { label: string; start?: string }[];
  requestedSlot?: { label: string; free: boolean } | null;
}
export interface AutoReply {
  messageId: string;
  threadId?: string;
  /** Expéditeur réel du message (adresse de réponse). */
  from?: string;
  fromName?: string;
  /** Objet de l'e-mail reçu (DLP de stockage). */
  subject?: string;
  receivedAt?: string;
  category: AutoReplyCategory | string;
  outcome: "draft" | "suspicious" | "blocked" | string;
  status: AutoReplyStatus | string;
  /** Destinataire réel de la réponse (expéditeur ou Reply-To), jamais modifiable. */
  to?: string;
  /** Objet de la réponse dans le fil d'origine (« Re: … »). */
  replySubject?: string;
  body?: string;
  attachments?: AutoReplyAttachment[];
  riskLevel?: "low" | "medium" | "high" | string;
  justification?: string;
  reason?: string;
  reasonCode?: string;
  approvalId?: string;
  executionDetail?: string;
  version?: number;
  edited?: boolean;
  masked?: boolean;
  reanalysis?: "unavailable" | string;
  context?: AutoReplyContext;
  explanation?: SecurityExplanation | null;
}

export interface InboxMessage {
  number: number;
  sender: string;
  subject: string;
  received: string;
  readState: "unread" | "read" | "unknown";
  security: "checked" | "isolated_injection" | "phishing_removed" | "phishing_warning" | "suspicious_content" | "context_warning" | "unavailable" | "withheld";
  reason: string;
  priority: "reply" | "information" | "review" | "unknown";
  summary: string;
  summaryKind: "ai" | "excerpt" | "none";
  threadId: string;
}
export interface EmailView {
  mode: "list" | "digest" | "security";
  requested: number;
  scope: string;
  contextWarning?: string;
  items: InboxMessage[];
}

export interface RunResult {
  emailView?: EmailView | null;
  correlationId: string;
  finalDecision: Decision | string;
  totalMs: number;
  halted: string;
  response: string;
  calendar?: { timezone?: string; days: { date: string; start: number; end: number; free: { start: number; end: number }[] }[] };
  events: GuardEvent[];
  tools: ToolAttempt[];
  /** Action suspendue en attente de validation humaine (Approval Center) ; absente si rien n'attend. */
  pendingAction?: PendingAction | null;
  /** Explication de la décision finale ; absente pour les exécutions antérieures à la fonctionnalité. */
  explanation?: SecurityExplanation | null;
  /** Explication de chaque point de contrôle appliqué, dans l'ordre. */
  explanations?: SecurityExplanation[];
  /** Contenu rédigé, distinct du texte conversationnel (`response`). */
  composition?: Composition | null;
  /** Documents importés transmis à l'agent pour ce tour. */
  documents?: RunDocument[];
  /** Guard B par élément (e-mails, fichiers, événements) : compteurs réels ; absent si rien n'a été analysé. */
  contentIsolation?: ContentIsolation | null;
  /** Réponse automatique à un e-mail reçu (conversation « Réponses automatiques »). */
  autoReply?: AutoReply | null;
}

export interface ContentIsolation {
  analyzed: number;
  delivered: number;
  isolated: number;
  sanitized: number;
  phishingRemoved: number;
  phishingFlagged: number;
  partial: boolean;
}

export interface PendingAction {
  approvalId: string;
  tool: string;
  riskLevel?: "low" | "medium" | "high" | string;
  /** État réel relu par le backend (même machine à états que l'envoi d'un brouillon). */
  status?: SendStatus | string;
  /** Réunion : créneau vérifié libre dans l'agenda de l'utilisateur par le workflow (revérifié avant la création). */
  availability?: { status: "free"; checkedAt?: string; timeZone?: string; otherAttendeesChecked?: boolean } | null;
}

export interface Run {
  id: string;
  status: RunStatus;
  message: string;
  result: RunResult | null;
  /** Vrai pour le tour affiché de façon optimiste, avant la réponse du serveur. */
  pending?: boolean;
  /** Documents joints affichés pendant l'envoi optimiste (noms seulement). */
  attachments?: RunDocument[];
}
