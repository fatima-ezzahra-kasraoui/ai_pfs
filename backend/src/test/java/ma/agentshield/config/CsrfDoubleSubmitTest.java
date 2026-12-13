package ma.agentshield.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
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
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/**
 * AS-S3-010 : double soumission du jeton CSRF avec le vrai depot a cookie. Contexte Spring volontairement isole :
 * {@code csrf()} de spring-security-test remplace le depot du CsrfFilter dans le contexte mis en cache et partage ;
 * ce test ne doit donc jamais partager son contexte avec des tests qui l'utilisent, et n'utilise pas {@code csrf()}.
 */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
@TestPropertySource(properties = "agentshield.test.isolated-context=csrf-double-submit")
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class CsrfDoubleSubmitTest {

    private static final String RUN = "/api/simulations/run";
    private static final String BODY = "{\"scenarioId\":\"scenario-99\"}"; // inconnu : 400 si l'acces est accorde

    @Autowired
    private MockMvc mvc;

    @MockitoBean
    private AiServiceClient aiClient;

    @Test
    void aPostWithTheIssuedCookieAndTheSameHeaderPassesTheCsrfCheck() throws Exception {
        MvcResult first = mvc.perform(get("/api/auth/me").with(user("analyste").roles("ANALYST"))).andReturn();
        Cookie issued = first.getResponse().getCookie("XSRF-TOKEN");
        assertThat(issued).as("cookie XSRF-TOKEN emis").isNotNull();
        mvc.perform(post(RUN).with(user("analyste").roles("ANALYST")).header("X-XSRF-TOKEN", issued.getValue())
                        .cookie(issued).contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isBadRequest()); // le scenario est inconnu : preuve que le controleur est atteint
    }

    @Test
    void aPostWithTheHeaderButWithoutTheCookieIsRefused() throws Exception {
        mvc.perform(post(RUN).with(user("analyste").roles("ANALYST")).header("X-XSRF-TOKEN", "jeton")
                        .contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isForbidden());
    }
}
