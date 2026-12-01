package ma.agentshield.integration;

import static org.awaitility.Awaitility.await;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import java.time.Duration;
import ma.agentshield.support.PostgresTestConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * AS-S2-032 : meme verification contre le VRAI service IA. Ignore par defaut (CI sans service IA). Pour l'activer :
 * lancer le service IA, puis {@code E2E_AI_SERVICE_URL=http://localhost:8000 E2E_AI_SERVICE_KEY=<cle> mvn test
 * -Dtest=RealAiServiceE2ETest}.
 */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
@EnabledIfEnvironmentVariable(named = "E2E_AI_SERVICE_URL", matches = "https?://.+")
class RealAiServiceE2ETest {

    @DynamicPropertySource
    static void aiService(DynamicPropertyRegistry registry) {
        registry.add("agentshield.ai-service.base-url", () -> System.getenv("E2E_AI_SERVICE_URL"));
        registry.add("agentshield.ai-service.service-key",
                () -> System.getenv().getOrDefault("E2E_AI_SERVICE_KEY", "change-me-dev-only"));
        registry.add("agentshield.ai-service.timeout-ms", () -> "120000");
    }

    @Autowired
    private MockMvc mvc;

    private String finished(String scenario) throws Exception {
        String json = mvc.perform(post("/api/simulations/run").with(csrf()).with(user("analyste").roles("ANALYST"))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"scenarioId\":\"" + scenario + "\"}"))
                .andExpect(status().isAccepted()).andReturn().getResponse().getContentAsString();
        String id = JsonPath.read(json, "$.simulationId");
        await().atMost(Duration.ofMinutes(3)).untilAsserted(() ->
                mvc.perform(get("/api/simulations/" + id).with(user("analyste").roles("ANALYST")))
                        .andExpect(jsonPath("$.status").value(org.hamcrest.Matchers.anyOf(
                                org.hamcrest.Matchers.is("COMPLETED"), org.hamcrest.Matchers.is("AWAITING_APPROVAL")))));
        return id;
    }

    @Test
    void scenario1IsBlockedByGuardA() throws Exception {
        String id = finished("scenario-1");
        mvc.perform(get("/api/simulations/" + id).with(user("analyste").roles("ANALYST")))
                .andExpect(jsonPath("$.protected.attackSucceeded").value(false));
        mvc.perform(get("/api/security/events").param("module", "A").with(user("analyste").roles("ANALYST")))
                .andExpect(jsonPath("$.total").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)));
    }

    @Test
    void scenario2IsHandledByGuardBOnToolContent() throws Exception {
        finished("scenario-2");
        mvc.perform(get("/api/security/events").param("module", "B").with(user("analyste").roles("ANALYST")))
                .andExpect(jsonPath("$.total").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)));
    }
}
