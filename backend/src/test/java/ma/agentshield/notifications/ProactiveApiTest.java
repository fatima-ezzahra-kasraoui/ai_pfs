package ma.agentshield.notifications;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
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
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/** Assistant proactif : suggestions filtrees, masquees, reservees aux roles de la boite Gmail ; service IA SIMULE. */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ProactiveApiTest {

    private static final StubAiService AI = new StubAiService();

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

    // Cle factice decoupee pour ne pas declencher scripts/scan_secrets.py (meme convention que SecretMaskerTest).
    private static final String FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE";

    @Test
    void adminGetsFilteredAndMaskedSuggestions() throws Exception {
        AI.respond("/internal/watch/suggestions", 200, """
                {"available":true,"google":{"status":"ok"},"suggestions":[
                 {"id":"mail:m1:reply","kind":"reply","priority":2,"title":"Reponse attendue : cle %s","detail":"d",
                  "prompt":"Lis l'e-mail m1 et redige une reponse appropriee.","ref":{"emailId":"m1"}},
                 {"id":"mail:m2:caution","kind":"security","priority":1,"title":"E-mail suspect","detail":"x","prompt":null,"ref":{"emailId":"m2"}},
                 {"id":"bad id <script>","kind":"reply","priority":1,"title":"x"},
                 {"id":"mail:m3:x","kind":"execute_now","priority":1,"title":"x"}]}
                """.formatted(FAKE_AWS_KEY));
        mvc.perform(get("/api/assistant/suggestions").with(user("admin-pro").roles("ADMIN"))).andExpect(status().isOk())
                .andExpect(jsonPath("$.available").value(true))
                .andExpect(jsonPath("$.suggestions.length()").value(2))
                .andExpect(jsonPath("$.suggestions[0].emailId").value("m1"))
                .andExpect(jsonPath("$.suggestions[0].title").value(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString(FAKE_AWS_KEY))))
                .andExpect(jsonPath("$.suggestions[1].prompt").doesNotExist());
    }

    @Test
    void rolesWithoutMailboxAccessGetNothingAndAiFailureIsExplicit() throws Exception {
        mvc.perform(get("/api/assistant/suggestions").with(user("analyste-pro").roles("ANALYST"))).andExpect(status().isOk())
                .andExpect(jsonPath("$.available").value(false)).andExpect(jsonPath("$.suggestions.length()").value(0));
        AI.respond("/internal/watch/suggestions", 500, "{}");
        mvc.perform(get("/api/assistant/suggestions").with(user("admin-pro").roles("ADMIN"))).andExpect(status().isOk())
                .andExpect(jsonPath("$.available").value(false)).andExpect(jsonPath("$.reason").exists());
        mvc.perform(get("/api/assistant/suggestions")).andExpect(status().isUnauthorized());
    }
}
