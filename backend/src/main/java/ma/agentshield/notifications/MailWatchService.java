package ma.agentshield.notifications;

import com.fasterxml.jackson.databind.JsonNode;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import ma.agentshield.auditlog.AuditLogService;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.integration.AiServiceException;
import ma.agentshield.integration.CorrelationIds;
import ma.agentshield.notifications.NotificationService.Notice;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Surveillance Gmail + Agenda pour le centre de notifications, INDEPENDANTE des reponses automatiques : un utilisateur est notifie
 * de l'arrivee d'un e-mail meme si la generation des reponses est desactivee.
 *
 * <p>Lecture seule : le service IA renvoie des faits (en-tetes, classification fonctionnelle, verdict du Guard B et du detecteur
 * de phishing existant, prochaines reunions, conflits, etat de la connexion Google). Chaque message n'est traite qu'une fois par
 * compte Google ({@code mail_watch_messages}) ; chaque notification est dedupliquee par fait ({@code dedup_key}).
 *
 * <p>RBAC : la boite Gmail est celle du compte unique de l'instance (connecte par un ADMIN) ; ses notifications vont aux roles
 * {@code mail-roles} (ADMIN par defaut). Les alertes de securite vont aussi aux roles {@code security-roles} (ANALYST), avec
 * l'objet masque et jamais le corps. Les verdicts ne sont PAS reinseres dans les evenements de securite (pas de double comptage
 * avec la lecture par l'agent et les reponses automatiques, qui les persistent deja).
 */
@Service
public class MailWatchService {

    private static final Logger log = LoggerFactory.getLogger(MailWatchService.class);
    private static final Pattern GMAIL_ID = Pattern.compile("^[A-Za-z0-9_-]{1,64}$");
    private static final Pattern EVENT_ID = Pattern.compile("^[A-Za-z0-9_@.:-]{1,200}$");
    private static final DateTimeFormatter HOUR = DateTimeFormatter.ofPattern("yyyyMMddHH").withZone(ZoneOffset.UTC);

    private final JdbcTemplate db;
    private final AiServiceClient ai;
    private final NotificationService notifications;
    private final List<String> mailRoles;
    private final List<String> securityRoles;
    private final int lookbackHours;
    private final int upcomingMinutes;
    private AuditLogService audit;

    /** Roles autorises a voir le contenu de la boite Gmail de l'agent (memes que les notifications « e-mail recu »). */
    public List<String> mailRoles() {
        return mailRoles;
    }

    public MailWatchService(JdbcTemplate db, AiServiceClient ai, NotificationService notifications,
            @Value("${agentshield.mail-watch.mail-roles:ADMIN}") String mailRoles,
            @Value("${agentshield.mail-watch.security-roles:ADMIN,ANALYST}") String securityRoles,
            @Value("${agentshield.mail-watch.lookback-hours:24}") int lookbackHours,
            @Value("${agentshield.mail-watch.upcoming-minutes:60}") int upcomingMinutes) {
        this.db = db;
        this.ai = ai;
        this.notifications = notifications;
        this.mailRoles = Arrays.stream(mailRoles.split(",")).map(String::strip).filter(s -> !s.isEmpty()).toList();
        this.securityRoles = Arrays.stream(securityRoles.split(",")).map(String::strip).filter(s -> !s.isEmpty()).toList();
        this.lookbackHours = Math.max(1, Math.min(lookbackHours, 168));
        this.upcomingMinutes = Math.max(5, Math.min(upcomingMinutes, 1440));
    }

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setAudit(AuditLogService audit) {
        this.audit = audit;
    }

    public record Summary(String status, String detail, int newMessages, int notifications) {
    }

    public Map<String, Object> status() {
        return db.queryForObject("SELECT last_scan_at, last_scan_status, last_scan_detail FROM mail_watch_state WHERE id = 1", (rs, n) -> {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("lastScanAt", rs.getTimestamp("last_scan_at") == null ? null : rs.getTimestamp("last_scan_at").toInstant());
            out.put("lastScanStatus", rs.getString("last_scan_status"));
            out.put("lastScanDetail", rs.getString("last_scan_detail"));
            return out;
        });
    }

    /** Passage planifie : une seule surveillance a la fois (prise en charge atomique, reprise apres 10 min si bloquee). */
    public Summary scheduledScan() {
        return claim() ? run(AuditLogService.SYSTEM) : null;
    }

    public Summary scanNow(String username) {
        if (!claim()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Une verification est deja en cours.");
        }
        return run(username);
    }

    private boolean claim() {
        return db.update("""
                UPDATE mail_watch_state SET last_scan_at = now(), last_scan_status = 'RUNNING'
                WHERE id = 1 AND (last_scan_status IS DISTINCT FROM 'RUNNING' OR last_scan_at <= now() - interval '10 minutes')""") == 1;
    }

    Summary run(String actor) {
        String correlation = CorrelationIds.newId();
        try {
            List<String> exclude = db.queryForList("SELECT gmail_message_id FROM mail_watch_messages ORDER BY seen_at DESC LIMIT 1000", String.class);
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("exclude", exclude);
            request.put("maxMessages", 10);
            request.put("lookbackHours", lookbackHours);
            request.put("upcomingMinutes", upcomingMinutes);
            request.put("correlationId", correlation);
            JsonNode raw = ai.watchScan(request, correlation);
            return handle(raw, actor);
        } catch (AiServiceException e) {
            return finish("FAILED", "Service IA indisponible : surveillance non effectuee.", 0, 0, actor);
        } catch (RuntimeException e) {
            log.warn("Surveillance Gmail/Agenda en echec correlationId={} erreur={}", correlation, e.getClass().getSimpleName());
            return finish("FAILED", "Echec de la surveillance.", 0, 0, actor);
        }
    }

    /** Traite la reponse du service IA (visible pour les tests). */
    Summary handle(JsonNode raw, String actor) {
        String account = raw.path("account").isTextual() ? clip(raw.path("account").asText().toLowerCase(), 254) : null;
        int created = google(raw.path("google"), account);
        if (!raw.path("available").asBoolean(false)) {
            return finish("UNAVAILABLE", clip(raw.path("reason").asText("Integrations Google non configurees."), 300), 0, created, actor);
        }
        String key = account == null ? "unknown" : account;
        int fresh = 0;
        for (JsonNode item : raw.path("mail").path("items")) {
            String id = item.path("messageId").asText("");
            if (!GMAIL_ID.matcher(id).matches() || item.has("error")) {
                continue;
            }
            JsonNode sec = item.path("security");
            int inserted = db.update("""
                    INSERT INTO mail_watch_messages(google_account, gmail_message_id, category, security_decision) VALUES (?, ?, ?, ?)
                    ON CONFLICT DO NOTHING""", key, id, clip(item.path("category").asText(null), 30), clip(sec.path("decision").asText(null), 10));
            if (inserted == 0) {
                continue; // deja vu pour ce compte : jamais deux notifications pour le meme message
            }
            fresh++;
            created += mail(item, id, account);
        }
        created += calendar(raw.path("calendar"), account);
        db.update("UPDATE mail_watch_state SET google_account = ? WHERE id = 1", account);
        String detail = "%d nouveau(x) e-mail(s), %d notification(s)".formatted(fresh, created);
        return finish("OK", detail, fresh, created, actor);
    }

    private int mail(JsonNode item, String id, String account) {
        JsonNode sec = item.path("security");
        String subject = item.path("subject").asText("").isBlank() ? "(sans objet)" : item.path("subject").asText();
        String from = item.path("fromName").asText("").isBlank() ? item.path("from").asText("expediteur inconnu") : item.path("fromName").asText();
        String sender = item.path("from").asText("");
        String decision = sec.path("decision").asText("ALLOW");
        int n = 0;
        if (sec.path("phishing").asBoolean(false)) {
            n += notifications.notifyRoles(union(mailRoles, securityRoles), Notice.of("phishing", "critical", "Phishing detecte : " + clip(subject, 120),
                    "mail:" + id + ":security").body("De " + from + " <" + sender + ">. Detecteur de phishing existant : decision " + decision
                    + ". Ne suivez aucun lien ; aucune reponse ne sera preparee.").link("email", id).account(account));
        } else if (sec.path("injection").asBoolean(false)) {
            n += notifications.notifyRoles(union(mailRoles, securityRoles), Notice.of("indirect_injection", "critical",
                    "Injection indirecte detectee : " + clip(subject, 110), "mail:" + id + ":security").body("De " + from + " <" + sender
                    + ">. Guard B : decision " + decision + ". Les instructions contenues dans ce message ne seront jamais executees.")
                    .link("email", id).account(account));
        } else if (!"ALLOW".equals(decision)) {
            n += notifications.notifyRoles(union(mailRoles, securityRoles), Notice.of("suspicious_email", "warning", "E-mail suspect : " + clip(subject, 130),
                    "mail:" + id + ":security").body("De " + from + " <" + sender + ">. Guard B : decision " + decision + ".").link("email", id).account(account));
        }
        boolean important = item.path("important").asBoolean(false) || item.path("urgent").asBoolean(false);
        String category = important ? "important_email" : "new_email";
        String label = item.path("categoryLabel").asText("");
        n += notifications.notifyRoles(mailRoles, Notice.of(category, important ? "warning" : "info",
                (important ? "E-mail important : " : "Nouvel e-mail : ") + clip(subject, 140), "mail:" + id + ":received")
                .body("De " + from + " <" + sender + ">" + (label.isBlank() ? "" : " · " + label)
                        + (item.path("attachments").asInt(0) > 0 ? " · " + item.path("attachments").asInt() + " piece(s) jointe(s)" : "")
                        + (!"ALLOW".equals(decision) ? " · contenu isole par le Guard B" : ""))
                .link("email", id).account(account));
        return n;
    }

    private int calendar(JsonNode cal, String account) {
        if (!"ok".equals(cal.path("status").asText())) {
            return 0;
        }
        int n = 0;
        for (JsonNode e : cal.path("upcoming")) {
            String id = e.path("eventId").asText("");
            if (!EVENT_ID.matcher(id).matches()) continue;
            n += notifications.notifyRoles(mailRoles, Notice.of("meeting_upcoming", "info", "Reunion a venir : " + clip(e.path("summary").asText("(sans titre)"), 140),
                    "calendar:" + id + ":" + e.path("start").asText() + ":upcoming").body("Debut : " + e.path("start").asText() + " · fin : " + e.path("end").asText())
                    .link("calendar", id).account(account));
        }
        for (JsonNode c : cal.path("conflicts")) {
            String a = c.path("first").path("eventId").asText(""), b = c.path("second").path("eventId").asText("");
            if (!EVENT_ID.matcher(a).matches() || !EVENT_ID.matcher(b).matches()) continue;
            n += notifications.notifyRoles(mailRoles, Notice.of("calendar_conflict", "warning", "Conflit de planning : "
                    + clip(c.path("first").path("summary").asText("(sans titre)"), 60) + " / " + clip(c.path("second").path("summary").asText("(sans titre)"), 60),
                    "calendar:conflict:" + a + ":" + b + ":" + c.path("first").path("start").asText()).body("Chevauchement le "
                    + c.path("first").path("start").asText() + " (" + c.path("second").path("start").asText() + ").").link("calendar", a).account(account));
        }
        return n;
    }

    private int google(JsonNode google, String account) {
        String status = google.path("status").asText("ok");
        if (!"auth_error".equals(status) && !"error".equals(status)) {
            return 0;
        }
        String title = "auth_error".equals(status) ? "Connexion Google expiree ou revoquee" : "Google inaccessible";
        // Une notification par heure au plus pour un meme etat (pas d'avalanche a chaque passage).
        return notifications.notifyRoles(List.of("ADMIN"), Notice.of("google_connection", "warning", title,
                "google:" + status + ":" + HOUR.format(Instant.now())).body("auth_error".equals(status)
                ? "Reconnectez le compte Google dans Parametres > Integrations. Aucune notification d'e-mail ne peut etre produite en attendant."
                : "Gmail ou Google Agenda n'a pas repondu. La surveillance reprendra au prochain passage.").link("settings", "integrations").account(account));
    }

    private Summary finish(String status, String detail, int fresh, int created, String actor) {
        db.update("UPDATE mail_watch_state SET last_scan_at = now(), last_scan_status = ?, last_scan_detail = ? WHERE id = 1", status, clip(detail, 300));
        if (audit != null && !AuditLogService.SYSTEM.equals(actor)) {
            audit.record(AuditLogService.Entry.of(actor, "MAIL_WATCH_SCAN", "OK".equals(status) ? "SUCCESS" : "FAILURE")
                    .resource("settings", "mail-watch").details(Map.of("status", status, "newMessages", fresh, "notifications", created)));
        }
        return new Summary(status, detail, fresh, created);
    }

    private static List<String> union(List<String> a, List<String> b) {
        return java.util.stream.Stream.concat(a.stream(), b.stream()).distinct().toList();
    }

    static String clip(String s, int max) {
        return s == null ? null : (s.length() <= max ? s : s.substring(0, max - 1) + "…");
    }
}
