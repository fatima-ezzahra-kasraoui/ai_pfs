package ma.agentshield.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import ma.agentshield.support.PostgresTestConfig;
import ma.agentshield.support.StubAiService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/**
 * Connexion du compte Google depuis l'interface : ADMIN seulement, relais vers le service IA sans aucun secret,
 * URL d'autorisation limitee a accounts.google.com, erreurs du service IA relayees avec un message sur.
 */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class GoogleAccountApiTest {

    private static final StubAiService AI = new StubAiService();
    private static final String ACCOUNT_OBJECT = "{\"source\":\"ui\",\"email\":\"agent.test@exemple.test\","
            + "\"connectedAt\":\"2026-12-14T16:00:00+00:00\",\"connectedBy\":\"admin\",\"scopes\":[\"gmail.readonly\"],"
            + "\"connectable\":true,\"reason\":null,\"error\":null,\"refresh_token\":\"REFRESH-SECRET-VALUE\"}";
    private static final String ACCOUNT = "{\"account\":" + ACCOUNT_OBJECT + "}";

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

    private static RequestPostProcessor admin() {
        return user("admin").roles("ADMIN");
    }

    @Test
    void onlyAnAdminCanStartTheConnectionAndTheUrlMustBeGoogles() throws Exception {
        AI.respond("/internal/integrations/google/authorize", 200,
                "{\"authorizationUrl\":\"https://accounts.google.com/o/oauth2/v2/auth?client_id=x&state=s\"}");
        for (String role : new String[] {"ANALYST", "APPROVER"}) {
            mvc.perform(post("/api/system/integrations/google/authorize").with(csrf()).with(user("u").roles(role))
                    .header("Origin", "http://localhost")).andExpect(status().isForbidden());
        }
        mvc.perform(post("/api/system/integrations/google/authorize").with(csrf()).with(admin())
                        .header("Origin", "http://localhost"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorizationUrl").value("https://accounts.google.com/o/oauth2/v2/auth?client_id=x&state=s"));
        String sent = AI.received("/internal/integrations/google/authorize").getLast();
        assertThat(sent).contains("\"actor\":\"admin\"").contains("\"origin\":\"http://localhost\"");

        AI.respond("/internal/integrations/google/authorize", 200, "{\"authorizationUrl\":\"https://evil.example/auth\"}");
        mvc.perform(post("/api/system/integrations/google/authorize").with(csrf()).with(admin())
                .header("Origin", "http://localhost")).andExpect(status().isBadGateway());
    }

    @Test
    void withoutCsrfOrOriginTheRequestIsRefused() throws Exception {
        mvc.perform(post("/api/system/integrations/google/authorize").with(admin()).header("Origin", "http://localhost"))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/system/integrations/google/authorize").with(csrf()).with(admin()))
                .andExpect(status().isBadRequest());
    }

    @Test
    void callbackRelaysTheAccountWithoutAnySecret() throws Exception {
        AI.respond("/internal/integrations/google/callback", 200, ACCOUNT);
        String body = mvc.perform(post("/api/system/integrations/google/callback").with(csrf()).with(admin())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"state\":\"state-value-0123456789\",\"code\":\"4/0Abc\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.account.source").value("ui"))
                .andExpect(jsonPath("$.account.email").value("agent.test@exemple.test"))
                .andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain("REFRESH-SECRET-VALUE").doesNotContain("refresh_token");
        assertThat(AI.received("/internal/integrations/google/callback").getLast()).contains("\"actor\":\"admin\"");
    }

    @Test
    void upstreamErrorsAreRelayedWithASafeMessage() throws Exception {
        AI.respond("/internal/integrations/google/callback", 422,
                "{\"status\":422,\"code\":\"UNPROCESSABLE_ENTITY\",\"message\":\"x\",\"detail\":\"demande de connexion inconnue ou expirée\"}");
        mvc.perform(post("/api/system/integrations/google/callback").with(csrf()).with(admin())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"state\":\"state-value-0123456789\",\"code\":\"c\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("demande de connexion inconnue ou expirée"));

        AI.respond("/internal/integrations/google/disconnect", 409,
                "{\"status\":409,\"code\":\"CONFLICT\",\"message\":\"x\",\"detail\":\"aucun compte connecté depuis l'interface\"}");
        mvc.perform(post("/api/system/integrations/google/disconnect").with(csrf()).with(admin()))
                .andExpect(status().isConflict());
    }

    @Test
    void theIntegrationsViewShowsWhichAccountIsUsed() throws Exception {
        AI.respond("/internal/integrations", 200,
                "{\"realTools\":true,\"items\":[],\"restrictions\":{},\"account\":" + ACCOUNT_OBJECT + "}");
        mvc.perform(get("/api/system/integrations").with(user("analyste").roles("ANALYST")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.account.source").value("ui"))
                .andExpect(jsonPath("$.account.email").value("agent.test@exemple.test"))
                .andExpect(jsonPath("$.account.refresh_token").doesNotExist());
    }

    @Test
    void disconnectedSourceAndDriveFolderAreRelayedWithoutUnknownFields() throws Exception {
        AI.respond("/internal/integrations", 200, "{\"realTools\":true,\"items\":[],\"restrictions\":{},"
                + "\"account\":{\"source\":\"disconnected\",\"disconnectedAt\":\"2026-12-14T18:00:00+00:00\",\"disconnectedBy\":\"admin\","
                + "\"connectable\":true,\"labFallback\":false},"
                + "\"driveFolder\":{\"configured\":true,\"source\":\"admin\",\"folderId\":\"goodFolder12345\",\"name\":\"Rapports SOC\","
                + "\"accessible\":false,\"reason\":\"dossier introuvable\",\"secret\":\"x\"}}");
        mvc.perform(get("/api/system/integrations").with(user("analyste").roles("ANALYST")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.account.source").value("disconnected"))
                .andExpect(jsonPath("$.account.disconnectedBy").value("admin"))
                .andExpect(jsonPath("$.driveFolder.folderId").value("goodFolder12345"))
                .andExpect(jsonPath("$.driveFolder.accessible").value(false))
                .andExpect(jsonPath("$.driveFolder.secret").doesNotExist());
    }

    @Test
    void onlyAnAdminCanChooseTheDriveFolderAndInvalidIdsNeverReachTheAiService() throws Exception {
        AI.respond("/internal/integrations/google/drive-folder", 200,
                "{\"driveFolder\":{\"configured\":true,\"source\":\"admin\",\"folderId\":\"goodFolder12345\",\"name\":\"Rapports\",\"accessible\":true}}");
        mvc.perform(post("/api/system/integrations/google/drive-folder").with(csrf()).with(user("u").roles("ANALYST"))
                .contentType(MediaType.APPLICATION_JSON).content("{\"folderId\":\"goodFolder12345\"}")).andExpect(status().isForbidden());
        int before = AI.received("/internal/integrations/google/drive-folder").size();
        mvc.perform(post("/api/system/integrations/google/drive-folder").with(csrf()).with(admin())
                .contentType(MediaType.APPLICATION_JSON).content("{\"folderId\":\"../../etc\"}")).andExpect(status().isBadRequest());
        assertThat(AI.received("/internal/integrations/google/drive-folder")).hasSize(before);
        mvc.perform(post("/api/system/integrations/google/drive-folder").with(csrf()).with(admin())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"folderId\":\"goodFolder12345\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.driveFolder.source").value("admin"))
                .andExpect(jsonPath("$.driveFolder.accessible").value(true));
        assertThat(AI.received("/internal/integrations/google/drive-folder").getLast()).contains("\"actor\":\"admin\"");

        AI.respond("/internal/integrations/google/drive-folder", 422,
                "{\"status\":422,\"code\":\"UNPROCESSABLE_ENTITY\",\"message\":\"x\",\"detail\":\"dossier refusé : introuvable\"}");
        mvc.perform(post("/api/system/integrations/google/drive-folder").with(csrf()).with(admin())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"folderId\":\"oldAccount12345\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("dossier refusé : introuvable"));
    }
}
