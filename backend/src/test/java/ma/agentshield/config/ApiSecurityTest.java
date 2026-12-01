package ma.agentshield.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.support.PostgresTestConfig;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/**
 * AS-S4-024 : securite de l'API. Entrees invalides -> 4xx, jamais 500 ; aucun message d'erreur ne revele de detail
 * interne ; aucune action sensible sans droit ; en-tetes de securite ; actuator limite a la sante.
 */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ApiSecurityTest {

    private static final List<String> LEAKS = List.of("Exception", ".java", "at ma.", "org.springframework", "java.lang",
            "Hibernate", "SQL", "stack", "Caused by", "jdbc", "postgres");
    private static final String SAMPLE_ID = UUID.randomUUID().toString();

    @Autowired
    private MockMvc mvc;
    @Autowired
    private ObjectMapper mapper;
    @MockitoBean
    private AiServiceClient aiClient;

    private static RequestPostProcessor analyst() {
        return user("analyste").roles("ANALYST");
    }

    private static RequestPostProcessor admin() {
        return user("admin").roles("ADMIN");
    }

    /** Verifie qu'une reponse d'erreur est un ApiError minimal, sans aucun detail interne ni echo de l'entree. */
    private void assertCleanError(MvcResult result, int expectedStatus, String hostileInput) throws Exception {
        assertThat(result.getResponse().getStatus()).isEqualTo(expectedStatus);
        String body = result.getResponse().getContentAsString();
        JsonNode json = mapper.readTree(body);
        assertThat(json.fieldNames()).toIterable().containsExactlyInAnyOrder("status", "code", "message");
        assertThat(json.get("status").asInt()).isEqualTo(expectedStatus);
        for (String leak : LEAKS) {
            assertThat(body).as("fuite « %s » dans %s", leak, body).doesNotContainIgnoringCase(leak);
        }
        if (hostileInput != null) {
            assertThat(body).doesNotContain(hostileInput);
        }
    }

    private MvcResult perform(MockHttpServletRequestBuilder request) throws Exception {
        return mvc.perform(request).andReturn();
    }

    @Test
    void invalidInputsAreRefusedWith400AndACleanError() throws Exception {
        String xss = "<script>alert(1)</script>";
        assertCleanError(perform(post("/api/simulations/run").with(csrf()).with(analyst()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"scenarioId\":\"" + xss + "\"}")), 400, xss);
        assertCleanError(perform(post("/api/simulations/run").with(csrf()).with(analyst()).contentType(MediaType.APPLICATION_JSON)
                .content("{ceci n'est pas du json")), 400, "ceci");
        assertCleanError(perform(post("/api/simulations/run").with(csrf()).with(analyst()).contentType(MediaType.APPLICATION_JSON)
                .content("{}")), 400, null);
        assertCleanError(perform(get("/api/security/events").param("page", "abc").with(analyst())), 400, "abc");
        assertCleanError(perform(get("/api/security/events").param("size", "0").with(analyst())), 400, null);
        assertCleanError(perform(get("/api/security/events").param("module", "A' OR '1'='1").with(analyst())), 400, "OR '1'");
        assertCleanError(perform(get("/api/security/events").param("from", "2026-12-02T00:00:00Z")
                .param("to", "2026-12-01T00:00:00Z").with(analyst())), 400, null);
        assertCleanError(perform(get("/api/audit/events").param("size", "9999").with(analyst())), 400, null);
        assertCleanError(perform(get("/api/approvals").param("status", "'; DROP TABLE approvals;--").with(user("v").roles("APPROVER"))),
                400, "DROP");
        assertCleanError(perform(post("/api/approvals/" + SAMPLE_ID + "/approve").with(csrf()).with(user("v").roles("APPROVER"))
                .contentType(MediaType.APPLICATION_JSON).content("{\"parametersHash\":\"pas-un-hash\"}")), 400, "pas-un-hash");
    }

    @Test
    void unsupportedMethodsMediaTypesAndRoutesGiveCleanErrorsNotA500() throws Exception {
        assertCleanError(perform(post("/api/simulations/run").with(csrf()).with(analyst()).contentType(MediaType.TEXT_PLAIN)
                .content("scenario-1")), 415, null);
        assertCleanError(perform(post("/api/security/events").with(csrf()).with(analyst())), 405, null);
        assertCleanError(perform(get("/api/simulations/" + SAMPLE_ID).with(analyst())), 404, null);
        assertCleanError(perform(get("/api/inconnu/route").with(analyst())), 404, null);
    }

    @Test
    void authenticationAndAuthorisationErrorsAreGenericToo() throws Exception {
        assertCleanError(perform(get("/api/approvals")), 401, null);
        assertCleanError(perform(get("/api/approvals").with(analyst())), 403, null);
        assertCleanError(perform(post("/api/simulations/run").with(analyst()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"scenarioId\":\"scenario-1\"}")), 403, null); // jeton CSRF absent
    }

    @Test
    void anAnalystCannotReadOrDecideOtherPeoplesApprovals() throws Exception {
        assertCleanError(perform(get("/api/approvals/" + SAMPLE_ID).with(analyst())), 403, null);
        assertCleanError(perform(post("/api/approvals/" + SAMPLE_ID + "/approve").with(csrf()).with(analyst())
                .contentType(MediaType.APPLICATION_JSON).content("{\"parametersHash\":\"" + "a".repeat(64) + "\"}")), 403, null);
        assertCleanError(perform(post("/api/approvals/" + SAMPLE_ID + "/reject").with(csrf()).with(analyst())
                .contentType(MediaType.APPLICATION_JSON).content("{\"parametersHash\":\"" + "a".repeat(64) + "\"}")), 403, null);
    }

    @Test
    void everyResponseCarriesTheSecurityHeaders() throws Exception {
        for (MockHttpServletRequestBuilder request : List.of(get("/api/auth/me").with(analyst()), get("/api/approvals"),
                get("/api/system/health"))) {
            mvc.perform(request)
                    .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                    .andExpect(header().string("X-Frame-Options", "DENY"))
                    .andExpect(header().string("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"))
                    .andExpect(header().string("Referrer-Policy", "no-referrer"))
                    .andExpect(header().string("Permissions-Policy", "camera=(), microphone=(), geolocation=()"))
                    .andExpect(header().exists("Cache-Control"))
                    .andExpect(header().doesNotExist("X-Powered-By"))
                    .andExpect(header().doesNotExist("Server"));
        }
        assertThat(mvc.perform(get("/api/auth/me").with(analyst())).andReturn().getResponse().getHeader("Cache-Control"))
                .contains("no-store");
    }

    @Test
    void onlyTheHealthEndpointOfActuatorIsExposed() throws Exception {
        for (String path : Set.of("env", "beans", "heapdump", "threaddump", "mappings", "configprops", "loggers", "metrics")) {
            int anonymous = mvc.perform(get("/api/system/" + path)).andReturn().getResponse().getStatus();
            assertThat(anonymous).as("anonyme %s", path).isEqualTo(401);
            MvcResult authenticated = mvc.perform(get("/api/system/" + path).with(admin())).andReturn();
            assertThat(authenticated.getResponse().getStatus()).as("admin %s", path).isEqualTo(404);
        }
        mvc.perform(get("/api/system/health")).andExpect(status().isOk()).andExpect(jsonPath("$.components").doesNotExist());
    }
}
