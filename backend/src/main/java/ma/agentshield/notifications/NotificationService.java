package ma.agentshield.notifications;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import ma.agentshield.events.SecretMasker;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Centre de notifications : persistance PostgreSQL, deduplication, isolation par utilisateur et RBAC.
 *
 * <ul>
 *   <li>une notification appartient a UN destinataire ; toutes les lectures filtrent sur l'utilisateur connecte ;</li>
 *   <li>{@code (recipient_id, dedup_key)} est unique : un meme fait (message Gmail, approbation, evenement) ne produit jamais
 *       deux notifications pour la meme personne, meme si plusieurs composants le signalent (surveillance et reponses
 *       automatiques, par exemple) ;</li>
 *   <li>titre et texte passent par le {@link SecretMasker} : aucun secret en clair, jamais le corps d'un e-mail ;</li>
 *   <li>une erreur d'ecriture n'interrompt jamais l'action metier qui l'a declenchee (journal uniquement).</li>
 * </ul>
 */
@Service
public class NotificationService {

    private static final Logger log = LoggerFactory.getLogger(NotificationService.class);

    public static final Set<String> CATEGORIES = Set.of("new_email", "important_email", "suspicious_email", "phishing", "indirect_injection",
            "autoreply_draft", "approval_required", "approval_approved", "action_executed", "approval_rejected", "action_failed",
            "meeting_upcoming", "calendar_conflict", "google_connection", "document_success");
    /** Familles affichees par le filtre du panneau. */
    public static final Map<String, Set<String>> GROUPS = Map.of(
            "mail", Set.of("new_email", "important_email", "autoreply_draft"),
            "security", Set.of("suspicious_email", "phishing", "indirect_injection"),
            "approvals", Set.of("approval_required", "approval_approved", "action_executed", "approval_rejected", "action_failed", "document_success"),
            "calendar", Set.of("meeting_upcoming", "calendar_conflict"),
            "system", Set.of("google_connection"));
    private static final Set<String> SEVERITIES = Set.of("info", "success", "warning", "critical");
    private static final Set<String> LINKS = Set.of("email", "approval", "incident", "conversation", "calendar", "settings");
    private static final Set<String> ROLES = Set.of("ADMIN", "ANALYST", "APPROVER");

    private final JdbcTemplate db;
    private final SecretMasker masker;

    public NotificationService(JdbcTemplate db, SecretMasker masker) {
        this.db = db;
        this.masker = masker;
    }

    /** Fait a notifier. {@code dedupKey} identifie le fait (et non la notification) : il est stable entre les composants. */
    public record Notice(String category, String severity, String title, String body, String linkType, String linkId,
            String googleAccount, String dedupKey) {

        public static Notice of(String category, String severity, String title, String dedupKey) {
            return new Notice(category, severity, title, null, null, null, null, dedupKey);
        }

        public Notice body(String value) {
            return new Notice(category, severity, title, value, linkType, linkId, googleAccount, dedupKey);
        }

        public Notice link(String type, Object id) {
            return new Notice(category, severity, title, body, type, id == null ? null : id.toString(), googleAccount, dedupKey);
        }

        public Notice account(String value) {
            return new Notice(category, severity, title, body, linkType, linkId, value, dedupKey);
        }
    }

    /** Notifie des utilisateurs precis ; renvoie le nombre de notifications REELLEMENT creees (doublons ignores). */
    public int notifyUsers(Collection<UUID> recipients, Notice n) {
        if (recipients == null || recipients.isEmpty() || !valid(n)) {
            return 0;
        }
        int created = 0;
        for (UUID recipient : new LinkedHashSet<>(recipients)) {
            if (recipient == null) {
                continue;
            }
            try {
                created += db.update("""
                        INSERT INTO notifications(recipient_id, category, severity, title, body, link_type, link_id, google_account, dedup_key)
                        SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM users WHERE id = ? AND enabled)
                        ON CONFLICT (recipient_id, dedup_key) DO NOTHING""",
                        recipient, n.category(), n.severity(), clip(masker.mask(n.title()), 200), n.body() == null ? null : clip(masker.mask(n.body()), 600),
                        n.linkType(), n.linkId() == null ? null : clip(n.linkId(), 128), n.googleAccount() == null ? null : clip(n.googleAccount(), 254),
                        clip(n.dedupKey(), 200), recipient);
            } catch (RuntimeException e) {
                log.warn("Notification non enregistree categorie={} erreur={}", n.category(), e.getClass().getSimpleName());
            }
        }
        return created;
    }

    /** Notifie tous les utilisateurs actifs ayant l'un des roles (RBAC), plus les destinataires explicites. */
    public int notifyRoles(Collection<String> roles, Notice n, UUID... extra) {
        List<UUID> recipients = new ArrayList<>(usersWithRoles(roles));
        for (UUID u : extra) {
            if (u != null) recipients.add(u);
        }
        return notifyUsers(recipients, n);
    }

    /**
     * Variante transactionnelle : la notification n'est ecrite qu'APRES la validation de la transaction en cours (une approbation
     * annulee par un rollback ne produit jamais de notification, et une erreur d'ecriture ne peut pas annuler l'action metier).
     */
    public void notifyRolesAfterCommit(Collection<String> roles, Notice n, UUID... extra) {
        if (org.springframework.transaction.support.TransactionSynchronizationManager.isSynchronizationActive()) {
            org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(
                    new org.springframework.transaction.support.TransactionSynchronization() {
                        @Override
                        public void afterCommit() {
                            notifyRoles(roles, n, extra);
                        }
                    });
        } else {
            notifyRoles(roles, n, extra);
        }
    }

    public List<UUID> usersWithRoles(Collection<String> roles) {
        List<String> safe = roles == null ? List.of() : roles.stream().map(r -> r.strip().toUpperCase()).filter(ROLES::contains).distinct().toList();
        if (safe.isEmpty()) {
            return List.of();
        }
        String marks = String.join(",", java.util.Collections.nCopies(safe.size(), "?"));
        return db.queryForList("SELECT id FROM users WHERE enabled AND role IN (" + marks + ")", UUID.class, safe.toArray());
    }

    private static boolean valid(Notice n) {
        return n != null && CATEGORIES.contains(n.category()) && SEVERITIES.contains(n.severity()) && n.title() != null && !n.title().isBlank()
                && n.dedupKey() != null && !n.dedupKey().isBlank() && (n.linkType() == null || LINKS.contains(n.linkType()));
    }

    // -- lecture (utilisateur connecte uniquement) ------------------------------------------------------------------------------
    public record View(UUID id, String category, String severity, String title, String body, String linkType, String linkId,
            String googleAccount, Instant createdAt, Instant readAt) {
    }

    public record Page(List<View> items, int unread, Map<String, Integer> unreadByGroup, boolean hasMore) {
    }

    public Page list(String username, String group, boolean unreadOnly, Instant before, int limit) {
        UUID me = userId(username);
        int size = Math.max(1, Math.min(limit, 100));
        StringBuilder sql = new StringBuilder("SELECT * FROM notifications WHERE recipient_id = ?");
        List<Object> args = new ArrayList<>(List.of(me));
        if (group != null && !group.isBlank()) {
            Set<String> cats = GROUPS.get(group);
            if (cats == null) {
                throw new IllegalArgumentException("Filtre inconnu.");
            }
            sql.append(" AND category IN (").append(String.join(",", java.util.Collections.nCopies(cats.size(), "?"))).append(")");
            args.addAll(cats);
        }
        if (unreadOnly) {
            sql.append(" AND read_at IS NULL");
        }
        if (before != null) {
            sql.append(" AND created_at < ?");
            args.add(Timestamp.from(before));
        }
        sql.append(" ORDER BY created_at DESC, id LIMIT ?");
        args.add(size + 1);
        List<View> rows = db.query(sql.toString(), (rs, i) -> new View(rs.getObject("id", UUID.class), rs.getString("category"),
                rs.getString("severity"), rs.getString("title"), rs.getString("body"), rs.getString("link_type"), rs.getString("link_id"),
                rs.getString("google_account"), rs.getTimestamp("created_at").toInstant(),
                rs.getTimestamp("read_at") == null ? null : rs.getTimestamp("read_at").toInstant()), args.toArray());
        boolean more = rows.size() > size;
        return new Page(more ? rows.subList(0, size) : rows, unreadCount(me), unreadByGroup(me), more);
    }

    public int unreadCount(String username) {
        return unreadCount(userId(username));
    }

    private int unreadCount(UUID me) {
        Integer n = db.queryForObject("SELECT count(*) FROM notifications WHERE recipient_id = ? AND read_at IS NULL", Integer.class, me);
        return n == null ? 0 : n;
    }

    public Map<String, Integer> unreadByGroup(String username) {
        return unreadByGroup(userId(username));
    }

    private Map<String, Integer> unreadByGroup(UUID me) {
        Map<String, Integer> byCategory = new java.util.HashMap<>();
        db.query("SELECT category, count(*) AS n FROM notifications WHERE recipient_id = ? AND read_at IS NULL GROUP BY category",
                rs -> {
                    byCategory.put(rs.getString("category"), rs.getInt("n"));
                }, me);
        Map<String, Integer> out = new LinkedHashMap<>();
        for (String g : List.of("mail", "security", "approvals", "calendar", "system")) {
            out.put(g, GROUPS.get(g).stream().mapToInt(c -> byCategory.getOrDefault(c, 0)).sum());
        }
        return out;
    }

    /** Marque UNE notification de l'utilisateur comme lue ; {@code false} si elle n'existe pas ou appartient a un autre. */
    public boolean markRead(String username, UUID id, boolean read) {
        UUID me = userId(username);
        return db.update(read
                ? "UPDATE notifications SET read_at = COALESCE(read_at, now()) WHERE id = ? AND recipient_id = ?"
                : "UPDATE notifications SET read_at = NULL WHERE id = ? AND recipient_id = ?", id, me) == 1;
    }

    public int markAllRead(String username, String group) {
        UUID me = userId(username);
        if (group == null || group.isBlank()) {
            return db.update("UPDATE notifications SET read_at = now() WHERE recipient_id = ? AND read_at IS NULL", me);
        }
        Set<String> cats = GROUPS.get(group);
        if (cats == null) {
            throw new IllegalArgumentException("Filtre inconnu.");
        }
        List<Object> args = new ArrayList<>(List.of(me));
        args.addAll(cats);
        return db.update("UPDATE notifications SET read_at = now() WHERE recipient_id = ? AND read_at IS NULL AND category IN ("
                + String.join(",", java.util.Collections.nCopies(cats.size(), "?")) + ")", args.toArray());
    }

    /** Compte inconnu ou desactive : identifiant aleatoire qui ne correspond a aucune notification (liste vide, rien a modifier). */
    private UUID userId(String username) {
        List<UUID> ids = db.queryForList("SELECT id FROM users WHERE username = ? AND enabled", UUID.class, username);
        return ids.isEmpty() ? UUID.randomUUID() : ids.get(0);
    }

    static String clip(String s, int max) {
        return s == null ? null : (s.length() <= max ? s : s.substring(0, max - 1) + "…");
    }
}
