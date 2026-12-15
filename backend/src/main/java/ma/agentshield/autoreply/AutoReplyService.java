package ma.agentshield.autoreply;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import ma.agentshield.approvals.ApprovalService;
import ma.agentshield.approvals.DuplicateApprovalException;
import ma.agentshield.auditlog.AuditLogService;
import ma.agentshield.events.SecretMasker;
import ma.agentshield.integration.ActionRejectedException;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.integration.AiServiceException;
import ma.agentshield.integration.CorrelationIds;
import ma.agentshield.integration.Verdict;
import ma.agentshield.workspace.SecurityExplanationSanitizer;
import ma.agentshield.workspace.WorkspaceController;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Reponses automatiques intelligentes aux e-mails (premiere version : JAMAIS d'envoi sans approbation humaine).
 *
 * <ul>
 *   <li>Le service IA analyse les nouveaux e-mails (anti-boucle, Guard B, intention, Agenda, Drive, LLM, Guard D, Guard C + moteur)
 *       et renvoie, pour chaque brouillon conforme, une action {@code reply_email} SUSPENDUE ;</li>
 *   <li>ce service cree UNE demande d'approbation par brouillon avec le mecanisme existant ({@link ApprovalService}, table
 *       {@code approvals}) : l'Approval Center, le journal d'audit, les compteurs et le Workspace lisent la meme ligne ;</li>
 *   <li>la carte du Workspace (tour de la conversation « Reponses automatiques ») ne stocke aucun etat de decision : son statut est
 *       relu a chaque chargement depuis l'approbation ({@link #withStatus}) ;</li>
 *   <li>toute modification du brouillon annule la demande en attente et relance l'analyse complete ({@link #edit}).</li>
 * </ul>
 * Un message Gmail n'est jamais traite deux fois (cle primaire {@code autoreply_messages}) et un fil ne recoit pas plus d'une
 * proposition par periode de 24 h (anti boucle entre deux repondeurs).
 */
@Service
public class AutoReplyService {

    private static final Logger log = LoggerFactory.getLogger(AutoReplyService.class);

    public static final List<String> CATEGORIES = List.of("meeting_request", "acknowledgement", "information_request", "document_request", "professional");
    static final String TOOL = "reply_email";
    static final String CONVERSATION_TITLE = "Réponses automatiques";
    static final Pattern GMAIL_ID = Pattern.compile("^[A-Za-z0-9_-]{1,64}$");
    static final Pattern DRIVE_ID = Pattern.compile("^[A-Za-z0-9_-]{1,128}$");
    static final Pattern MD5 = Pattern.compile("^[0-9a-f]{32}$");
    static final int MAX_BODY = 20000;
    private static final Set<String> OUTCOMES = Set.of("draft", "suspicious", "blocked", "skipped", "error");
    private static final Set<String> ITEM_CATEGORIES = Set.of("meeting_request", "acknowledgement", "information_request", "document_request",
            "professional", "suspicious", "none", "unknown");
    private static final Set<String> DECISIONS = Set.of("ALLOW", "SANITIZE", "CONFIRM", "BLOCK");
    private static final Set<String> MODULES = Set.of("A", "B", "C", "D", "ENGINE");
    private static final Set<String> ATTACKS = Set.of("none", "direct_injection", "indirect_injection", "tool_abuse", "data_leak", "phishing");
    private static final Set<String> RISKS = Set.of("low", "medium", "high");
    private static final Set<String> STAGES = Set.of("input", "tool_call", "tool_content", "final_response");
    private static final Set<String> TOOLS = Set.of("reply_email", "read_email", "list_drive_files", "list_calendar_events");
    private static final Set<String> ATTACHMENT_MIME = Set.of("application/pdf",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "text/plain", "text/markdown", "text/csv");

    private final JdbcTemplate db;
    private final AiServiceClient ai;
    private final ApprovalService approvals;
    private final SecretMasker masker;
    private final SecurityExplanationSanitizer explanations;
    private final ObjectMapper json;
    private final Clock clock;
    private AuditLogService audit;

    public AutoReplyService(JdbcTemplate db, AiServiceClient ai, ApprovalService approvals, SecretMasker masker,
            SecurityExplanationSanitizer explanations, ObjectMapper json, Clock clock) {
        this.db = db;
        this.ai = ai;
        this.approvals = approvals;
        this.masker = masker;
        this.explanations = explanations;
        this.json = json;
        this.clock = clock;
    }

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setAudit(AuditLogService audit) {
        this.audit = audit;
    }

    private ma.agentshield.notifications.NotificationService notifications;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setNotifications(ma.agentshield.notifications.NotificationService notifications) {
        this.notifications = notifications;
    }

    private void trace(AuditLogService.Entry entry) {
        if (audit != null) {
            audit.record(entry);
        }
    }

    // -- configuration ------------------------------------------------------------------------------------------------------------
    public record Settings(boolean enabled, List<String> categories, int intervalMinutes, int lookbackDays, String instructions,
            UUID ownerId, String owner, UUID conversationId, Instant lastScanAt, String lastScanStatus, String lastScanDetail,
            String updatedBy, Instant updatedAt) {
    }

    public Settings settings() {
        return db.queryForObject("""
                SELECT s.*, u.username AS owner FROM autoreply_settings s LEFT JOIN users u ON u.id = s.owner_id WHERE s.id = 1""",
                (rs, n) -> new Settings(rs.getBoolean("enabled"), categories(rs.getString("categories")), rs.getInt("interval_minutes"),
                        rs.getInt("lookback_days"), rs.getString("instructions"), rs.getObject("owner_id", UUID.class), rs.getString("owner"),
                        rs.getObject("conversation_id", UUID.class), instant(rs.getTimestamp("last_scan_at")), rs.getString("last_scan_status"),
                        rs.getString("last_scan_detail"), rs.getString("updated_by"), instant(rs.getTimestamp("updated_at"))));
    }

    private static Instant instant(Timestamp t) {
        return t == null ? null : t.toInstant();
    }

    static List<String> categories(String csv) {
        List<String> out = new ArrayList<>();
        for (String c : (csv == null ? "" : csv).split(",")) {
            if (CATEGORIES.contains(c.strip()) && !out.contains(c.strip())) {
                out.add(c.strip());
            }
        }
        return out;
    }

    public record Update(Boolean enabled, List<String> categories, Integer intervalMinutes, Integer lookbackDays, String instructions) {
    }

    /**
     * Enregistre la configuration (ADMIN). Les consignes passent par le Guard A (echec ferme : service indisponible -> refus).
     * Activer la fonctionnalite designe l'administrateur courant comme destinataire des cartes (sa conversation « Reponses
     * automatiques » est creee si besoin) ; aucune approbation n'est jamais accordee par cette configuration.
     */
    public Settings update(Update body, String username) {
        if (body == null) {
            throw bad("Configuration absente.");
        }
        Settings current = settings();
        boolean enabled = body.enabled() != null ? body.enabled() : current.enabled();
        List<String> cats = body.categories() == null ? current.categories() : body.categories().stream().map(String::strip).distinct().toList();
        if (!CATEGORIES.containsAll(cats)) {
            throw bad("Categorie d'e-mails inconnue.");
        }
        if (enabled && cats.isEmpty()) {
            throw bad("Selectionnez au moins une categorie d'e-mails.");
        }
        int interval = body.intervalMinutes() != null ? body.intervalMinutes() : current.intervalMinutes();
        int lookback = body.lookbackDays() != null ? body.lookbackDays() : current.lookbackDays();
        if (interval < 5 || interval > 1440) {
            throw bad("Frequence de verification invalide (5 a 1440 minutes).");
        }
        if (lookback < 1 || lookback > 7) {
            throw bad("Periode analysee invalide (1 a 7 jours).");
        }
        String instructions = body.instructions() == null ? current.instructions() : body.instructions().strip();
        if (instructions != null && instructions.isEmpty()) {
            instructions = null;
        }
        if (instructions != null) {
            if (instructions.length() > 1000) {
                throw bad("Consignes trop longues (1000 caracteres maximum).");
            }
            checkInstructions(instructions, username);
        }
        UUID owner = db.queryForObject("SELECT id FROM users WHERE username = ? AND enabled", UUID.class, username);
        UUID conversation = enabled ? conversationFor(owner, current) : current.conversationId();
        db.update("""
                UPDATE autoreply_settings SET enabled = ?, categories = ?, interval_minutes = ?, lookback_days = ?, instructions = ?,
                  owner_id = CASE WHEN ? THEN ? ELSE owner_id END, conversation_id = ?, updated_by = ?, updated_at = now() WHERE id = 1""",
                enabled, String.join(",", cats), interval, lookback, instructions, enabled, owner, conversation, username);
        trace(AuditLogService.Entry.of(username, "AUTOREPLY_SETTINGS_UPDATED", "SUCCESS").resource("settings", "auto-replies")
                .details(Map.of("enabled", enabled, "categories", cats, "intervalMinutes", interval, "lookbackDays", lookback,
                        "instructions", instructions != null)));
        return settings();
    }

    /** Guard A sur les consignes d'automatisation : une injection ou une demande dangereuse n'est jamais enregistree. */
    private void checkInstructions(String text, String username) {
        Verdict v;
        try {
            v = ai.analyze("A", text, CorrelationIds.newId());
        } catch (RuntimeException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Guard A indisponible : consignes non enregistrees.");
        }
        boolean unsafe = v == null || "BLOCK".equals(v.decision()) || "CONFIRM".equals(v.decision())
                || (v.attackType() != null && !"none".equals(v.attackType())) || "high".equals(v.riskLevel());
        if (unsafe) {
            trace(AuditLogService.Entry.of(username, "AUTOREPLY_SETTINGS_UPDATED", "DENIED").resource("settings", "auto-replies")
                    .decision("BLOCK", "A").details(Map.of("reason", "instructions_rejected")));
            throw bad("Consignes refusees par le Guard A (instruction suspecte). Reformulez-les.");
        }
    }

    /** Conversation « Reponses automatiques » de l'administrateur (reutilisee si elle existe et n'est pas archivee). */
    private UUID conversationFor(UUID owner, Settings current) {
        if (current.conversationId() != null && Boolean.TRUE.equals(db.queryForObject(
                "SELECT EXISTS(SELECT 1 FROM workspace_conversations WHERE id = ? AND owner_id = ? AND NOT archived)", Boolean.class,
                current.conversationId(), owner))) {
            return current.conversationId();
        }
        UUID id = UUID.randomUUID();
        db.update("INSERT INTO workspace_conversations(id, owner_id, title, title_source) VALUES (?, ?, ?, 'manual')", id, owner, CONVERSATION_TITLE);
        return id;
    }

    // -- balayage --------------------------------------------------------------------------------------------------------------
    public record ScanSummary(String status, String detail, int drafted, int suspicious, int blocked, int skipped, int errors) {
    }

    /** Balayage planifie : prise en charge atomique (une seule instance, une seule fois par intervalle). */
    public ScanSummary scheduledScan() {
        int claimed = db.update("""
                UPDATE autoreply_settings SET last_scan_at = now(), last_scan_status = 'RUNNING'
                WHERE id = 1 AND enabled AND owner_id IS NOT NULL
                  AND (last_scan_at IS NULL OR last_scan_at <= now() - make_interval(mins => interval_minutes))
                  AND (last_scan_status IS DISTINCT FROM 'RUNNING' OR last_scan_at <= now() - interval '30 minutes')""");
        return claimed == 1 ? run(AuditLogService.SYSTEM) : null;
    }

    /** Verification immediate demandee par un administrateur (« Verifier maintenant »). */
    public ScanSummary scanNow(String username) {
        Settings s = settings();
        if (!s.enabled() || s.ownerId() == null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Activez d'abord les reponses automatiques.");
        }
        int claimed = db.update("""
                UPDATE autoreply_settings SET last_scan_at = now(), last_scan_status = 'RUNNING'
                WHERE id = 1 AND (last_scan_status IS DISTINCT FROM 'RUNNING' OR last_scan_at <= now() - interval '30 minutes')""");
        if (claimed != 1) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Une verification est deja en cours.");
        }
        return run(username);
    }

    private ScanSummary run(String actor) {
        Settings s = settings();
        String correlation = CorrelationIds.newId();
        try {
            UUID conversation = conversationFor(s.ownerId(), s);
            if (!conversation.equals(s.conversationId())) {
                db.update("UPDATE autoreply_settings SET conversation_id = ? WHERE id = 1", conversation);
            }
            List<String> exclude = db.queryForList("SELECT gmail_message_id FROM autoreply_messages ORDER BY processed_at DESC LIMIT 500", String.class);
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("categories", s.categories());
            if (s.instructions() != null) {
                request.put("instructions", s.instructions());
            }
            request.put("exclude", exclude);
            request.put("maxMessages", 5);
            request.put("lookbackDays", s.lookbackDays());
            request.put("correlationId", correlation);
            JsonNode raw = ai.autoReplyScan(request, correlation);
            if (raw == null || !raw.path("available").asBoolean(false)) {
                String reason = raw == null ? "Service IA indisponible." : clip(masker.mask(raw.path("reason").asText("Gmail non configure.")), 300);
                return finish("UNAVAILABLE", reason, new int[5], actor, correlation);
            }
            int[] counts = new int[5];
            for (JsonNode item : raw.path("items")) {
                try {
                    handle(item, s.ownerId(), conversation, correlation, counts);
                } catch (RuntimeException e) {
                    counts[4]++;
                    log.warn("Reponse automatique non enregistree correlationId={} erreur={}", correlation, e.getClass().getSimpleName());
                }
            }
            String detail = "%d brouillon(s), %d e-mail(s) suspect(s), %d bloque(s), %d ignore(s)".formatted(counts[0], counts[1], counts[2], counts[3])
                    + (raw.path("instructionsRejected").asBoolean(false) ? " ; consignes ignorees (Guard A)" : "")
                    + (raw.path("pendingNew").asInt(0) > 0 ? " ; " + raw.path("pendingNew").asInt() + " message(s) au prochain passage" : "");
            return finish("OK", detail, counts, actor, correlation);
        } catch (AiServiceException e) {
            return finish("FAILED", "Service IA indisponible : aucune reponse n'a ete preparee.", new int[5], actor, correlation);
        } catch (RuntimeException e) {
            log.warn("Balayage des reponses automatiques en echec correlationId={} erreur={}", correlation, e.getClass().getSimpleName());
            return finish("FAILED", "Echec du balayage : aucune reponse n'a ete preparee.", new int[5], actor, correlation);
        }
    }

    private ScanSummary finish(String status, String detail, int[] c, String actor, String correlation) {
        db.update("UPDATE autoreply_settings SET last_scan_at = now(), last_scan_status = ?, last_scan_detail = ? WHERE id = 1", status, clip(detail, 300));
        trace(AuditLogService.Entry.of(actor, "AUTOREPLY_SCAN", "OK".equals(status) ? "SUCCESS" : "FAILURE").resource("settings", "auto-replies")
                .correlation(correlation).details(Map.of("status", status, "drafted", c[0], "suspicious", c[1], "blocked", c[2], "skipped", c[3])));
        return new ScanSummary(status, detail, c[0], c[1], c[2], c[3], c[4]);
    }

    /** Un element du balayage : enregistrement unique du message, carte du Workspace et, pour un brouillon, demande d'approbation. */
    void handle(JsonNode item, UUID owner, UUID conversation, String scanCorrelation, int[] counts) {
        String messageId = item.path("messageId").asText("");
        String outcome = item.path("outcome").asText("");
        if (!GMAIL_ID.matcher(messageId).matches() || !OUTCOMES.contains(outcome)) {
            counts[4]++;
            return;
        }
        String threadId = GMAIL_ID.matcher(item.path("threadId").asText("")).matches() ? item.path("threadId").asText() : null;
        String category = ITEM_CATEGORIES.contains(item.path("category").asText()) ? item.path("category").asText() : "unknown";
        String correlation = item.path("correlationId").asText("").matches("^[A-Za-z0-9._:-]{1,128}$") ? item.path("correlationId").asText() : scanCorrelation;
        String reason = clip(masker.mask(item.path("reason").asText("")), 300);

        if ("draft".equals(outcome) && threadId != null && Boolean.TRUE.equals(db.queryForObject("""
                SELECT EXISTS(SELECT 1 FROM autoreply_messages WHERE thread_id = ? AND outcome = 'DRAFTED' AND processed_at > now() - interval '24 hours')""",
                Boolean.class, threadId))) {
            // Une proposition existe deja pour ce fil depuis moins de 24 h : jamais d'enchainement automatique dans un meme fil.
            record(messageId, threadId, category, "SKIPPED", "thread_recent_reply", correlation);
            counts[3]++;
            return;
        }
        Map<String, Object> args = null;
        if ("draft".equals(outcome)) {
            try {
                args = exactArguments(item, messageId, WorkspaceController.validRecipient(item.path("from").asText("")) ? item.path("from").asText() : null);
            } catch (IllegalStateException e) {
                // Action suspendue absente ou incoherente : jamais de carte « a approuver » sans parametres verifies.
                record(messageId, threadId, category, "ERROR", "action suspendue incoherente", correlation);
                counts[4]++;
                return;
            }
        }
        String stored = switch (outcome) {
            case "draft" -> "DRAFTED";
            case "suspicious" -> "SUSPICIOUS";
            case "blocked" -> "BLOCKED";
            case "skipped" -> "SKIPPED";
            default -> "ERROR";
        };
        if (!record(messageId, threadId, category, stored, reason, correlation)) {
            return; // deja traite (balayage concurrent ou rejeu) : rien n'est cree deux fois
        }
        insertEvents(item.path("events"), correlation, null);
        insertEvents(item.path("verdicts"), correlation, TOOL);
        switch (outcome) {
            case "skipped" -> counts[3]++;
            case "error" -> counts[4]++;
            default -> {
                UUID run = card(item, outcome, owner, conversation, correlation, messageId, threadId, category, reason, args);
                db.update("UPDATE autoreply_messages SET run_id = ? WHERE gmail_message_id = ?", run, messageId);
                counts["draft".equals(outcome) ? 0 : "suspicious".equals(outcome) ? 1 : 2]++;
            }
        }
    }

    private boolean record(String messageId, String threadId, String category, String outcome, String reason, String correlation) {
        return db.update("""
                INSERT INTO autoreply_messages(gmail_message_id, thread_id, category, outcome, reason, correlation_id)
                VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (gmail_message_id) DO NOTHING""",
                messageId, threadId, category, outcome, reason.isBlank() ? null : reason, correlation) == 1;
    }

    /** Tour de la conversation « Reponses automatiques » : carte de reponse (brouillon), alerte (suspect) ou refus (bloque). */
    private UUID card(JsonNode item, String outcome, UUID owner, UUID conversation, String correlation, String messageId, String threadId,
            String category, String reason, Map<String, Object> args) {
        UUID run = UUID.randomUUID();
        String from = WorkspaceController.validRecipient(item.path("from").asText("")) ? item.path("from").asText() : null;
        String subject = clip(item.path("subject").asText("").replaceAll("[\\r\\n]+", " "), 300);
        String userText = retained(("Nouvel e-mail" + (from != null ? " de " + from : "") + (subject.isBlank() ? "" : " : « " + subject + " »")), correlation);
        ObjectNode result = json.createObjectNode();
        result.put("correlationId", correlation);
        result.put("totalMs", 0.0);
        result.put("halted", "");
        result.put("response", "");
        result.set("events", publicEvents(item.path("events"), item.path("verdicts")));
        result.putArray("tools");
        ObjectNode card = result.putObject("autoReply");
        card.put("messageId", messageId);
        if (threadId != null) card.put("threadId", threadId);
        if (from != null) card.put("from", from);
        String fromName = item.path("fromName").asText("");
        if (!fromName.isBlank()) card.put("fromName", retained(clip(fromName, 100), correlation));
        if (!subject.isBlank()) card.put("subject", retained(subject, correlation));
        if (item.path("receivedAt").asText("").matches("^\\d{4}-\\d{2}-\\d{2}T[0-9:.+\\-Z]{8,25}$")) card.put("receivedAt", item.path("receivedAt").asText());
        card.put("category", category);
        card.put("outcome", outcome);
        card.put("version", 1);
        String risk = RISKS.contains(item.path("riskLevel").asText()) ? item.path("riskLevel").asText() : "high";
        card.put("riskLevel", risk);
        ObjectNode explanation = explanations.primary(item.path("explanation"), "suspicious".equals(outcome) ? item.path("decision").asText("BLOCK")
                : "draft".equals(outcome) ? "CONFIRM" : "BLOCK", correlation, TOOLS);
        if (explanation != null) card.set("explanation", explanation);
        String code = SecurityExplanationSanitizer.reasonCode(item.path("reasonCode"));
        if (code != null) card.put("reasonCode", code);
        card.set("context", context(item.path("context")));
        String decision = "BLOCK";
        String status = "COMPLETED";
        if ("draft".equals(outcome)) {
            JsonNode draft = item.path("draft");
            card.put("to", (String) args.get("to"));
            card.put("replySubject", clip(masker.mask(draft.path("subject").asText("Re:")), 300));
            card.put("body", retainedBody((String) args.get("body"), correlation));
            card.set("attachments", json.valueToTree(args.get("attachments")));
            String justification = clip(masker.mask(item.path("justification").asText("")), 600);
            if (!justification.isBlank()) card.put("justification", justification);
            String approvalReason = justification.isBlank() ? "Reponse automatique a un e-mail : validation humaine obligatoire avant tout envoi." : justification;
            db.update("INSERT INTO workspace_runs(id, conversation_id, status, correlation_id, user_text) VALUES (?, ?, 'RUNNING', ?, ?)",
                    run, conversation, "autoreply-" + run, userText);
            try {
                var approval = approvals.createPending(TOOL, args, risk, approvalReason, null, null, owner, conversation, run);
                card.put("approvalId", approval.getId().toString());
                db.update("UPDATE autoreply_messages SET approval_id = ? WHERE gmail_message_id = ?", approval.getId(), messageId);
                decision = "CONFIRM";
                status = "REVIEW_REQUIRED";
                trace(AuditLogService.Entry.of(AuditLogService.SYSTEM, "APPROVAL_REQUESTED", "SUCCESS").resource("approval", approval.getId())
                        .decision("CONFIRM", "ENGINE").correlation(correlation).details(Map.of("tool", TOOL, "origin", "auto_reply", "category", category)));
            } catch (DuplicateApprovalException e) {
                card.put("outcome", "blocked");
            }
        } else {
            if (!reason.isBlank()) card.put("reason", reason);
            db.update("INSERT INTO workspace_runs(id, conversation_id, status, correlation_id, user_text) VALUES (?, ?, 'RUNNING', ?, ?)",
                    run, conversation, "autoreply-" + run, userText);
        }
        result.put("finalDecision", decision);
        if (explanation != null) result.set("explanation", explanation);
        db.update("UPDATE workspace_runs SET status = ?, result_json = ?, final_decision = ?, completed_at = now() WHERE id = ?",
                status, write(result), decision, run);
        if (notifications != null) {
            String shown = subject.isBlank() ? "(sans objet)" : clip(subject, 120);
            if ("draft".equals(card.path("outcome").asText())) {
                notifications.notifyUsers(List.of(owner), ma.agentshield.notifications.NotificationService.Notice.of("autoreply_draft", "info",
                        "Reponse automatique preparee : " + shown, "mail:" + messageId + ":autoreply")
                        .body("Brouillon pour " + (from == null ? "l'expediteur" : from) + ", a valider dans le Workspace. Rien n'est envoye sans votre approbation.")
                        .link("conversation", conversation));
            } else if ("suspicious".equals(outcome)) {
                boolean phishing = item.path("reasonCode").asText("").startsWith("B_PHISHING");
                // Meme cle que la surveillance Gmail : une seule alerte par message, quel que soit le composant qui l'a vu en premier.
                notifications.notifyUsers(List.of(owner), ma.agentshield.notifications.NotificationService.Notice.of(
                        phishing ? "phishing" : "indirect_injection", "critical", (phishing ? "Phishing detecte : " : "Injection indirecte detectee : ") + shown,
                        "mail:" + messageId + ":security").body("Aucune reponse n'a ete redigee. De " + (from == null ? "expediteur inconnu" : from) + ".")
                        .link("email", messageId));
            }
        }
        trace(AuditLogService.Entry.of(AuditLogService.SYSTEM, "AUTOREPLY_" + outcome.toUpperCase(), "draft".equals(outcome) ? "SUCCESS" : "DENIED")
                .resource("conversation", conversation).decision(decision, "suspicious".equals(outcome) ? "B" : "ENGINE").correlation(correlation)
                .details(Map.of("category", category, "messageId", messageId)));
        return run;
    }

    /**
     * Parametres EXACTS de l'action a approuver, relus dans {@code pending.arguments} du service IA et verifies : message d'origine,
     * destinataire = expediteur reel, contenu non vide, pieces jointes Drive completes (identifiant, nom, type, taille, MD5).
     */
    Map<String, Object> exactArguments(JsonNode item, String messageId, String from) {
        JsonNode pending = item.path("pending");
        JsonNode a = pending.path("arguments");
        if (!TOOL.equals(pending.path("tool").asText()) || !a.isObject()) {
            throw new IllegalStateException("action suspendue absente");
        }
        String to = a.path("to").asText("");
        String body = a.path("body").asText("");
        if (!messageId.equals(a.path("email_id").asText()) || !WorkspaceController.validRecipient(to) || (from != null && !to.equalsIgnoreCase(from))
                || body.isBlank() || body.length() > MAX_BODY) {
            throw new IllegalStateException("action suspendue incoherente");
        }
        Map<String, Object> args = new LinkedHashMap<>();
        args.put("email_id", messageId);
        args.put("to", to);
        args.put("body", body);
        args.put("attachments", attachments(a.path("attachments")));
        args.put("auto", a.path("auto").asBoolean(false));
        Set<String> known = Set.of("email_id", "to", "body", "attachments", "auto");
        a.fieldNames().forEachRemaining(k -> {
            if (!known.contains(k)) throw new IllegalStateException("parametre inattendu");
        });
        return args;
    }

    static List<Map<String, Object>> attachments(JsonNode raw) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (raw == null || raw.isMissingNode() || raw.isNull()) {
            return out;
        }
        if (!raw.isArray() || raw.size() > 3) {
            throw new IllegalStateException("pieces jointes invalides");
        }
        for (JsonNode f : raw) {
            String id = f.path("file_id").asText(""), name = f.path("name").asText(""), mime = f.path("mime_type").asText(""), md5 = f.path("md5").asText("");
            long size = f.path("size_bytes").asLong(-1);
            if (!DRIVE_ID.matcher(id).matches() || name.isBlank() || name.length() > 120 || name.matches(".*[/\\\\\\p{Cntrl}].*")
                    || !ATTACHMENT_MIME.contains(mime) || size < 1 || size > 5L * 1024 * 1024 || !MD5.matcher(md5).matches() || f.size() != 5) {
                throw new IllegalStateException("piece jointe invalide");
            }
            Map<String, Object> ref = new LinkedHashMap<>();
            ref.put("file_id", id);
            ref.put("name", name);
            ref.put("mime_type", mime);
            ref.put("size_bytes", size <= Integer.MAX_VALUE ? (Object) (int) size : (Object) size);
            ref.put("md5", md5);
            out.add(ref);
        }
        return out;
    }

    /** Contexte affiche sur la carte : faits verifies uniquement (creneaux de l'agenda, noms des fichiers Drive retenus). */
    private ObjectNode context(JsonNode raw) {
        ObjectNode out = json.createObjectNode();
        String cal = raw.path("calendar").asText("not_needed");
        out.put("calendar", Set.of("not_needed", "checked", "unavailable").contains(cal) ? cal : "not_needed");
        String drive = raw.path("drive").asText("not_needed");
        out.put("drive", Set.of("not_needed", "checked", "unavailable").contains(drive) ? drive : "not_needed");
        ArrayNode slots = out.putArray("slots");
        for (JsonNode s : raw.path("slots")) {
            if (slots.size() >= 3) break;
            String label = s.path("label").asText("");
            if (!label.isBlank() && label.length() <= 120) slots.addObject().put("label", label).put("start", clip(s.path("start").asText(""), 40));
        }
        JsonNode req = raw.path("requestedSlot");
        if (req.isObject() && !req.path("label").asText("").isBlank()) {
            out.putObject("requestedSlot").put("label", clip(req.path("label").asText(), 120)).put("free", req.path("free").asBoolean(false));
        }
        return out;
    }

    private ArrayNode publicEvents(JsonNode... sources) {
        ArrayNode out = json.createArrayNode();
        for (JsonNode list : sources) {
            for (JsonNode e : list) {
                JsonNode v = e.has("verdict") ? e.path("verdict") : e;
                String module = e.path("module").asText(), d = e.path("decision").asText();
                if (!MODULES.contains(module) || !DECISIONS.contains(d)) continue;
                ObjectNode event = out.addObject();
                event.put("module", module);
                event.put("decision", d);
                event.put("stage", STAGES.contains(e.path("stage").asText()) ? e.path("stage").asText() : "tool_call");
                if (ATTACKS.contains(v.path("attackType").asText())) event.put("attackType", v.path("attackType").asText());
                if (RISKS.contains(v.path("riskLevel").asText())) event.put("riskLevel", v.path("riskLevel").asText());
                if (e.path("score").isNumber()) event.put("score", e.path("score").asDouble());
                event.put("degraded", v.path("degraded").asBoolean(false));
                String code = SecurityExplanationSanitizer.reasonCode(e.path("reasonCode"));
                if (code != null) event.put("reasonCode", code);
            }
        }
        return out;
    }

    /** Verdicts reels -> table {@code events} (Security Monitor, compteurs du dashboard). Jamais de contenu, seulement des codes. */
    void insertEvents(JsonNode list, String correlation, String toolName) {
        for (JsonNode e : list) {
            JsonNode v = e.has("verdict") ? e.path("verdict") : e;
            String module = e.path("module").asText(), d = e.path("decision").asText(""), attack = v.path("attackType").asText(), risk = v.path("riskLevel").asText();
            double score = e.path("score").isNumber() ? e.path("score").asDouble() : v.path("score").asDouble(Double.NaN);
            if (!MODULES.contains(module) || !DECISIONS.contains(d) || !ATTACKS.contains(attack) || !RISKS.contains(risk)
                    || !Double.isFinite(score) || score < 0 || score > 1) continue;
            String code = SecurityExplanationSanitizer.reasonCode(e.path("reasonCode"));
            String stage = STAGES.contains(e.path("stage").asText()) ? e.path("stage").asText() : "tool_call";
            double latency = e.path("latencyMs").asDouble(-1);
            db.update("INSERT INTO events(module,attack_type,decision,risk_level,score,reason,correlation_id,stage,latency_ms,reason_code,tool_name) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    module, attack, d, risk, score, "Auto-reply verdict" + (code != null ? " [" + code + "]" : ""), correlation, stage,
                    Double.isFinite(latency) && latency >= 0 ? latency : null, code, toolName != null ? toolName : "tool_content".equals(stage) ? "read_email" : TOOL);
        }
    }

    // -- Workspace : statut reel et modification ------------------------------------------------------------------------------
    /**
     * Statut affiche par la carte, relu dans l'approbation (jamais un etat local) : DRAFT, PENDING_APPROVAL, EXECUTING, SENT, FAILED,
     * BLOCKED, REJECTED, EXPIRED, CANCELLED ; SUSPICIOUS pour un e-mail suspect. « SENT » exige l'execution confirmee (Gmail).
     */
    public ObjectNode withStatus(ObjectNode card) {
        String outcome = card.path("outcome").asText();
        if ("suspicious".equals(outcome)) {
            card.put("status", "SUSPICIOUS");
            return card;
        }
        if (!card.hasNonNull("approvalId")) {
            card.put("status", "blocked".equals(outcome) ? "BLOCKED" : "DRAFT");
            return card;
        }
        try {
            var rows = db.queryForList("SELECT status, execution_status, expires_at, execution_detail FROM approvals WHERE id = ?",
                    UUID.fromString(card.path("approvalId").asText()));
            if (rows.isEmpty()) {
                card.put("status", "FAILED");
                return card;
            }
            var row = rows.get(0);
            card.put("status", WorkspaceController.lifecycle((String) row.get("status"), (String) row.get("execution_status"),
                    ((Timestamp) row.get("expires_at")).toInstant()));
            Object detail = row.get("execution_detail");
            if (detail instanceof String d && !d.isBlank()) card.put("executionDetail", d);
        } catch (RuntimeException e) {
            card.put("status", "FAILED");
        }
        return card;
    }

    public record Edit(String body, Integer version, List<String> removeAttachments) {
    }

    /**
     * Modification du brouillon par l'utilisateur : la demande en attente est ANNULEE (l'approbation ne vaut que pour le contenu
     * exact), puis le nouveau contenu repasse par le Guard C, le Guard D et le moteur (service IA) et une NOUVELLE demande est creee.
     * Brouillon en cours d'envoi ou envoye : refus. Controle indisponible : le brouillon reste « Brouillon », sans demande.
     */
    public ObjectNode edit(UUID conversation, UUID runId, Edit edit, String username) {
        UUID user = db.queryForObject("SELECT id FROM users WHERE username = ? AND enabled", UUID.class, username);
        if (!Boolean.TRUE.equals(db.queryForObject("SELECT EXISTS(SELECT 1 FROM workspace_conversations WHERE id = ? AND owner_id = ? AND NOT archived)",
                Boolean.class, conversation, user))) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        if (edit == null || edit.body() == null || edit.body().isBlank()) throw bad("Le contenu de la reponse ne peut pas etre vide.");
        String body = edit.body().strip();
        if (body.length() > MAX_BODY) throw bad("Contenu trop long.");
        var rows = db.queryForList("SELECT result_json FROM workspace_runs WHERE id = ? AND conversation_id = ?", runId, conversation);
        if (rows.isEmpty() || rows.get(0).get("result_json") == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        ObjectNode result;
        try {
            result = (ObjectNode) json.readTree((String) rows.get(0).get("result_json"));
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Brouillon illisible.");
        }
        if (!(result.path("autoReply") instanceof ObjectNode card) || !Set.of("draft").contains(card.path("outcome").asText())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Aucune reponse automatique modifiable.");
        }
        int version = card.path("version").asInt(1);
        if (edit.version() != null && edit.version() != version) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "La reponse a ete modifiee entre-temps. Rechargez-la.");
        }
        String state = withStatus(card.deepCopy()).path("status").asText();
        if (Set.of("EXECUTING", "SENT").contains(state)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Cette reponse a deja ete envoyee ou est en cours d'envoi.");
        }
        if (Set.of("REJECTED").contains(state)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Cette reponse a ete refusee.");
        }
        String messageId = card.path("messageId").asText();
        String to = card.path("to").asText();
        List<Map<String, Object>> kept = new ArrayList<>();
        Set<String> removed = edit.removeAttachments() == null ? Set.of() : Set.copyOf(edit.removeAttachments());
        for (Map<String, Object> ref : attachments(card.path("attachments"))) {
            if (!removed.contains((String) ref.get("file_id"))) kept.add(ref);
        }
        Map<String, Object> args = new LinkedHashMap<>();
        args.put("email_id", messageId);
        args.put("to", to);
        args.put("body", body);
        args.put("attachments", kept);
        args.put("auto", true);

        int cancelled = approvals.cancelPendingForRun(runId);
        String correlation = CorrelationIds.newId();
        card.remove(List.of("approvalId", "executionDetail", "explanation", "reasonCode"));
        card.put("version", version + 1);
        card.put("edited", true);
        card.put("body", retainedBody(body, correlation));
        card.set("attachments", json.valueToTree(kept));
        card.put("outcome", "draft");
        JsonNode raw = null;
        try {
            raw = ai.prepareAction(TOOL, args, correlation);
        } catch (ActionRejectedException e) {
            throw bad("Contenu invalide.");
        } catch (RuntimeException e) {
            card.put("reanalysis", "unavailable"); // statut DRAFT : aucune demande tant que l'analyse n'a pas abouti
        }
        String decision = "CONFIRM";
        if (raw != null) {
            insertEvents(raw.path("verdicts"), correlation, TOOL);
            JsonNode pending = raw.path("pending");
            ObjectNode explanation = explanations.primary(raw.path("explanation"), raw.path("decision").asText("BLOCK"), correlation, TOOLS);
            if (explanation != null) card.set("explanation", explanation);
            card.remove("reanalysis");
            if ("CONFIRM".equals(raw.path("decision").asText()) && TOOL.equals(pending.path("tool").asText())) {
                Map<String, Object> exact = exactArguments(json.createObjectNode().set("pending", pending), messageId, to);
                if (!exact.get("attachments").equals(kept)) {
                    throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Controle incoherent : rien n'a ete envoye.");
                }
                if (!exact.get("body").equals(body)) {
                    // Guard D a masque une donnee sensible : c'est la version MASQUEE qui sera approuvee puis envoyee, et affichee.
                    card.put("body", retainedBody((String) exact.get("body"), correlation));
                    card.put("masked", true);
                }
                String risk = RISKS.contains(pending.path("riskLevel").asText()) ? pending.path("riskLevel").asText() : "medium";
                card.put("riskLevel", risk);
                String reason = explanation != null ? clip(masker.mask((explanation.path("userExplanation").asText("") + " " + explanation.path("why").asText("")).strip()), 600) : "";
                String justification = "Brouillon modifie par " + username + " et reanalyse (Guard C, Guard D, moteur)." + (reason.isBlank() ? "" : " " + reason);
                card.put("justification", clip(justification, 600));
                try {
                    var approval = approvals.createPending(TOOL, exact, risk, clip(justification, 600), null, null, user, conversation, runId);
                    card.put("approvalId", approval.getId().toString());
                } catch (DuplicateApprovalException e) {
                    throw new ResponseStatusException(HttpStatus.CONFLICT, "Une demande est deja en attente pour cette reponse.");
                }
            } else {
                card.put("outcome", "blocked");
                decision = "BLOCK";
            }
        }
        result.put("finalDecision", decision);
        db.update("UPDATE workspace_runs SET result_json = ?, final_decision = ?, status = ? WHERE id = ? AND conversation_id = ?", write(result), decision,
                card.hasNonNull("approvalId") ? "REVIEW_REQUIRED" : "COMPLETED", runId, conversation);
        trace(AuditLogService.Entry.of(username, "DRAFT_EDITED", "SUCCESS").resource("conversation", conversation).correlation(correlation)
                .decision(decision, "ENGINE").details(Map.of("tool", TOOL, "version", version + 1, "cancelledApprovals", cancelled)));
        if (card.hasNonNull("approvalId")) {
            trace(AuditLogService.Entry.of(username, "APPROVAL_REQUESTED", "SUCCESS").resource("approval", card.path("approvalId").asText())
                    .decision("CONFIRM", "ENGINE").correlation(correlation).details(Map.of("tool", TOOL, "origin", "auto_reply_edit")));
        }
        return withStatus(card);
    }

    // -- utilitaires ------------------------------------------------------------------------------------------------------------
    /** DLP de stockage (Guard D) d'un texte d'un tiers (objet, nom) : jamais conserve brut si le controle echoue. */
    private String retained(String text, String correlation) {
        try {
            Verdict v = ai.analyze("D", text, correlation);
            if (v != null && v.cleaned() != null && "D".equals(v.module())) return v.cleaned();
        } catch (RuntimeException ignored) {
            // echec ferme pour le stockage
        }
        return "[Message not retained]";
    }

    /** Brouillon affiche : version DLP de stockage ; a defaut, version masquee des secrets (le contenu exact reste dans l'approbation). */
    private String retainedBody(String body, String correlation) {
        String kept = retained(body, correlation);
        return "[Message not retained]".equals(kept) ? masker.mask(body) : kept;
    }

    private String write(ObjectNode node) {
        try {
            return json.writeValueAsString(node);
        } catch (Exception e) {
            throw new IllegalStateException("Resultat non serialisable");
        }
    }

    static String clip(String s, int max) {
        if (s == null) return "";
        String clean = s.replaceAll("\\p{Cntrl}", " ").strip();
        return clean.length() > max ? clean.substring(0, max) : clean;
    }

    private static ResponseStatusException bad(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }

    Instant now() {
        return clock.instant();
    }
}
