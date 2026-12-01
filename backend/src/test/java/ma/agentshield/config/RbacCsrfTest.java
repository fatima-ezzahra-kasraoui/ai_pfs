package ma.agentshield.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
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

/** AS-S3-010 : jeton CSRF (cookie + en-tete), CORS strict et roles sur les endpoints sensibles. */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class RbacCsrfTest {

    @Autowired
    private MockMvc mvc;

    @MockitoBean
    private AiServiceClient aiClient;

    private static final String RUN = "/api/simulations/run";
    private static final String BODY = "{\"scenarioId\":\"scenario-99\"}"; // inconnu : 400 si l'acces est accorde

    @Test
    void aPostWithoutCsrfTokenIsRefusedEvenWithAValidRole() throws Exception {
        mvc.perform(post(RUN).with(user("analyste").roles("ANALYST")).contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("FORBIDDEN"));
    }

    @Test
    void aPostWithAWrongCsrfHeaderIsRefused() throws Exception {
        mvc.perform(post(RUN).with(user("analyste").roles("ANALYST")).header("X-XSRF-TOKEN", "faux")
                        .cookie(new Cookie("XSRF-TOKEN", "autre")).contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isForbidden());
    }

    @Test
    void theCsrfCookieIsIssuedOnTheFirstResponseAndReadableByTheFrontend() throws Exception {
        MvcResult result = mvc.perform(get("/api/auth/me").with(user("analyste").roles("ANALYST"))).andReturn();
        String header = String.join(";", result.getResponse().getHeaders("Set-Cookie"));
        assertThat(header).contains("XSRF-TOKEN=").contains("SameSite=Strict").contains("Path=/");
        assertThat(header).doesNotContain("HttpOnly");
    }

    @Test
    void withoutASessionTheAnswerIs401NotARoleError() throws Exception {
        mvc.perform(get("/api/approvals")).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/approvals/00000000-0000-0000-0000-000000000001/approve").with(csrf()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void anAnalystCannotReachTheApprovalsEndpoints() throws Exception {
        mvc.perform(get("/api/approvals").with(user("a").roles("ANALYST"))).andExpect(status().isForbidden());
        mvc.perform(post("/api/approvals/00000000-0000-0000-0000-000000000001/approve").with(csrf())
                        .with(user("a").roles("ANALYST")).contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void anApproverCannotReadTheAuditTrail() throws Exception {
        mvc.perform(get("/api/audit/events").with(user("v").roles("APPROVER"))).andExpect(status().isForbidden());
        mvc.perform(get("/api/audit/events").with(user("a").roles("ANALYST"))).andExpect(status().isOk());
    }

    @Test
    void corsRefusesAnUnknownOriginAndAcceptsTheFrontendOrigin() throws Exception {
        mvc.perform(options(RUN).header("Origin", "https://evil.example").header("Access-Control-Request-Method", "POST"))
                .andExpect(status().isForbidden());
        mvc.perform(options(RUN).header("Origin", "http://localhost:5173").header("Access-Control-Request-Method", "POST")
                        .header("Access-Control-Request-Headers", "X-XSRF-TOKEN"))
                .andExpect(status().isOk());
    }
}
