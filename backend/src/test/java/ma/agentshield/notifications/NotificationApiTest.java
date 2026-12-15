package ma.agentshield.notifications;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import ma.agentshield.approvals.ApprovalService;
import ma.agentshield.auth.Role;
import ma.agentshield.auth.UserAccount;
import ma.agentshield.auth.UserAccountRepository;
import ma.agentshield.support.PostgresTestConfig;
import ma.agentshield.support.StubAiService;
import ma.agentshield.support.TestCredentials;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/**
 * Centre de notifications : surveillance Gmail/Agenda independante des reponses automatiques, deduplication, compteur non lu,
 * marquage, persistance PostgreSQL, RBAC (boite Gmail -> ADMIN ; alertes de securite -> ADMIN et ANALYST ; approbations ->
 * APPROVER et ADMIN), isolation entre utilisateurs, changement de compte Google, probleme de connexion Google.
 * Service IA SIMULE (StubAiService) : aucune donnee Google reelle.
 */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class NotificationApiTest {

    private static final StubAiService AI = new StubAiService();
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final AtomicReference<Map<String, Object>> WATCH = new AtomicReference<>(Map.of());

    @DynamicPropertySource
    static void aiService(DynamicPropertyRegistry registry) {
        registry.add("agentshield.ai-service.base-url", AI::baseUrl);
    }

    @AfterAll
    static void stop() {
        AI.stop();
    }

    @Autowired
    private MockMvc mvc;
    @Autowired
    private UserAccountRepository users;
    @Autowired
    private JdbcTemplate db;
    @Autowired
    private MailWatchService watch;
    @Autowired
    private ApprovalService approvals;

    @BeforeEach
    void setUp() {
        for (var u : List.of(new String[] {"nt-admin", "ADMIN"}, new String[] {"nt-approver", "APPROVER"}, new String[] {"nt-analyst", "ANALYST"})) {
            if (!users.existsByUsername(u[0])) users.save(new UserAccount(u[0], TestCredentials.random(), Role.valueOf(u[1]), u[0] + "@exemple.test"));
        }
        db.update("DELETE FROM notifications");
        db.update("DELETE FROM mail_watch_messages");
        db.update("UPDATE mail_watch_state SET last_scan_status = NULL, last_scan_at = NULL WHERE id = 1");
        db.update("UPDATE autoreply_settings SET enabled = FALSE WHERE id = 1"); // reponses automatiques DESACTIVEES
        AI.respondWith("/internal/watch/scan", body -> {
            try {
                return new String[] {"200", JSON.writeValueAsString(WATCH.get())};
            } catch (Exception e) {
                return new String[] {"500", "{}"};
            }
        });
    }

    private static RequestPostProcessor admin() {
        return user("nt-admin").roles("ADMIN");
    }

    private static RequestPostProcessor analyst() {
        return user("nt-analyst").roles("ANALYST");
    }

    private static RequestPostProcessor approver() {
        return user("nt-approver").roles("APPROVER");
    }

    private static Map<String, Object> mail(String id, String subject, String decision, boolean phishing, boolean injection, boolean important) {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("messageId", id);
        m.put("threadId", "t-" + id);
        m.put("from", "prof@ensa.test");
        m.put("fromName", "Professeur");
        m.put("subject", subject);
        m.put("receivedAt", "2026-12-15T08:00:00+00:00");
        m.put("unread", true);
        m.put("important", important);
        m.put("attachments", 0);
        m.put("category", "document_request");
        m.put("categoryLabel", "Demande de documents");
        m.put("urgent", false);
        m.put("needsReply", true);
        m.put("security", Map.of("decision", decision, "phishing", phishing, "injection", injection, "riskLevel", phishing ? "high" : "low"));
        return m;
    }

    private static Map<String, Object> scan(String account, List<Map<String, Object>> items, Map<String, Object> calendar, String google) {
        return Map.of("available", true, "account", account, "google", Map.of("status", google), "mail", Map.of("status", "ok", "items", items),
                "calendar", calendar);
    }

    private JsonNode list(RequestPostProcessor who, String query) throws Exception {
        return JSON.readTree(mvc.perform(get("/api/notifications" + query).with(who)).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }

    @Test
    void mailWatchNotifiesNewMailEvenWithAutoRepliesDisabledAndDeduplicates() throws Exception {
        WATCH.set(scan("agent@ensa.test", List.of(mail("m1", "Rapport AgentShield", "ALLOW", false, false, false)),
                Map.of("status", "ok", "upcoming", List.of(), "conflicts", List.of()), "ok"));
        var first = watch.scanNow("nt-admin");
        assertThat(first.newMessages()).isEqualTo(1);
        JsonNode page = list(admin(), "");
        assertThat(page.path("unread").asInt()).isEqualTo(1);
        assertThat(page.path("items").get(0).path("category").asText()).isEqualTo("new_email");
        assertThat(page.path("items").get(0).path("linkType").asText()).isEqualTo("email");
        assertThat(page.path("items").get(0).path("linkId").asText()).isEqualTo("m1");
        // Deuxieme passage avec le meme message : aucune nouvelle notification (persistance PostgreSQL de l'etat « vu »).
        var second = watch.scanNow("nt-admin");
        assertThat(second.newMessages()).isZero();
        assertThat(list(admin(), "").path("unread").asInt()).isEqualTo(1);
        // Le service IA recoit les messages deja vus a exclure.
        assertThat(AI.received("/internal/watch/scan").get(AI.received("/internal/watch/scan").size() - 1)).contains("\"m1\"");
        // RBAC : la boite Gmail de l'agent n'est pas montree a un ANALYST ni a un APPROVER.
        assertThat(list(analyst(), "").path("items")).isEmpty();
        assertThat(list(approver(), "").path("items")).isEmpty();
    }

    @Test
    void phishingAndInjectionReachSecurityRolesOnceWithoutBody() throws Exception {
        WATCH.set(scan("agent@ensa.test", List.of(mail("p1", "Compte suspendu", "BLOCK", true, false, false),
                mail("i1", "Facture", "BLOCK", false, true, false)), Map.of("status", "not_configured"), "ok"));
        watch.scanNow("nt-admin");
        JsonNode analystPage = list(analyst(), "?group=security");
        assertThat(analystPage.path("items")).hasSize(2);
        assertThat(analystPage.path("items").findValuesAsText("category")).containsExactlyInAnyOrder("phishing", "indirect_injection");
        JsonNode adminPage = list(admin(), "");
        // ADMIN : alerte de securite + arrivee du message ; jamais de corps d'e-mail.
        assertThat(adminPage.path("items").findValuesAsText("category")).contains("phishing", "indirect_injection", "new_email");
        assertThat(adminPage.toString()).doesNotContain("Connectez-vous");
        assertThat(adminPage.path("unreadByGroup").path("security").asInt()).isEqualTo(2);
    }

    @Test
    void markReadMarkAllAndIsolationBetweenUsers() throws Exception {
        WATCH.set(scan("agent@ensa.test", List.of(mail("a1", "Un", "ALLOW", false, false, true), mail("a2", "Deux", "ALLOW", false, false, false)),
                Map.of("status", "not_configured"), "ok"));
        watch.scanNow("nt-admin");
        JsonNode page = list(admin(), "");
        assertThat(page.path("unread").asInt()).isEqualTo(2);
        assertThat(page.path("items").findValuesAsText("category")).contains("important_email", "new_email");
        String id = page.path("items").get(0).path("id").asText();
        // Un autre utilisateur ne peut pas marquer la notification d'un administrateur.
        mvc.perform(post("/api/notifications/" + id + "/read").with(analyst()).with(csrf())).andExpect(status().isNotFound());
        mvc.perform(post("/api/notifications/" + id + "/read").with(admin()).with(csrf())).andExpect(status().isOk())
                .andExpect(jsonPath("$.unread").value(1));
        mvc.perform(get("/api/notifications/unread-count").with(admin())).andExpect(status().isOk()).andExpect(jsonPath("$.unread").value(1));
        mvc.perform(post("/api/notifications/" + id + "/unread").with(admin()).with(csrf())).andExpect(jsonPath("$.unread").value(2));
        mvc.perform(post("/api/notifications/read-all").with(admin()).with(csrf())).andExpect(jsonPath("$.unread").value(0));
        assertThat(list(admin(), "?unreadOnly=true").path("items")).isEmpty();
        mvc.perform(get("/api/notifications?group=inconnu").with(admin())).andExpect(status().isBadRequest());
        mvc.perform(get("/api/notifications")).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/notifications/watch/scan").with(analyst()).with(csrf())).andExpect(status().isForbidden());
    }

    @Test
    void googleAccountChangeIsTrackedSeparately() throws Exception {
        WATCH.set(scan("a@ensa.test", List.of(mail("x1", "Compte A", "ALLOW", false, false, false)), Map.of("status", "not_configured"), "ok"));
        watch.scanNow("nt-admin");
        WATCH.set(scan("b@ensa.test", List.of(mail("x1", "Compte B", "ALLOW", false, false, false)), Map.of("status", "not_configured"), "ok"));
        assertThat(watch.scanNow("nt-admin").newMessages()).isEqualTo(1);
        assertThat(db.queryForObject("SELECT count(DISTINCT google_account) FROM mail_watch_messages", Integer.class)).isEqualTo(2);
        // Meme fait (meme identifiant Gmail) : une seule notification par destinataire, l'historique garde le compte d'origine.
        assertThat(db.queryForList("SELECT google_account FROM notifications WHERE category = 'new_email'", String.class)).containsOnly("a@ensa.test");
    }

    @Test
    void googleConnectionProblemAndCalendarFactsAreNotified() throws Exception {
        WATCH.set(Map.of("available", true, "account", "agent@ensa.test", "google", Map.of("status", "auth_error"),
                "mail", Map.of("status", "error", "items", List.of()),
                "calendar", Map.of("status", "ok", "upcoming", List.of(Map.of("eventId", "ev1", "summary", "Soutenance", "start", "2026-12-15T10:00:00+01:00",
                        "end", "2026-12-15T11:00:00+01:00")), "conflicts", List.of(Map.of(
                        "first", Map.of("eventId", "ev1", "summary", "Soutenance", "start", "2026-12-15T10:00:00+01:00"),
                        "second", Map.of("eventId", "ev2", "summary", "Point", "start", "2026-12-15T10:30:00+01:00"))))));
        watch.scanNow("nt-admin");
        watch.scanNow("nt-admin"); // meme heure, memes evenements : aucun doublon
        JsonNode page = list(admin(), "");
        assertThat(page.path("items").findValuesAsText("category")).containsExactlyInAnyOrder("google_connection", "meeting_upcoming", "calendar_conflict");
    }

    @Test
    void unavailableWatchCreatesNoFakeNotification() throws Exception {
        WATCH.set(Map.of("available", false, "reason", "outils reels desactives", "google", Map.of("status", "not_configured"),
                "mail", Map.of("status", "not_configured", "items", List.of()), "calendar", Map.of("status", "not_configured")));
        assertThat(watch.scanNow("nt-admin").status()).isEqualTo("UNAVAILABLE");
        assertThat(list(admin(), "").path("items")).isEmpty();
    }

    @Test
    void workspaceApprovalNotifiesApproversAndRequester() throws Exception {
        UUID requester = users.findByUsername("nt-analyst").orElseThrow().getId();
        var a = approvals.createPending("send_email", Map.of("to", "prof@ensa.test", "subject", "Rapport", "body", "Bonjour"), "medium",
                "action sortante", null, null, requester, null, null);
        assertThat(list(approver(), "?group=approvals").path("items").get(0).path("linkId").asText()).isEqualTo(a.getId().toString());
        assertThat(list(analyst(), "?group=approvals").path("items")).hasSize(1);
        assertThat(list(admin(), "?group=approvals").path("items")).hasSize(1);
    }
}
