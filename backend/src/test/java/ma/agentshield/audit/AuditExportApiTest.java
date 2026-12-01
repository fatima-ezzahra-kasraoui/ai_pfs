package ma.agentshield.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import ma.agentshield.approvals.ApprovalRepository;
import ma.agentshield.events.Decision;
import ma.agentshield.events.Event;
import ma.agentshield.events.EventRepository;
import ma.agentshield.events.GuardModule;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.support.PostgresTestConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/** AS-S4-028 : export reserve a ADMIN, filtres, aucun secret, formules neutralisees. */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuditExportApiTest {

    private static final String URL = "/api/audit/events/export";

    @Autowired
    private MockMvc mvc;
    @Autowired
    private EventRepository events;
    @Autowired
    private ApprovalRepository approvals;
    @MockitoBean
    private AiServiceClient aiClient;

    @BeforeEach
    void seed() {
        approvals.deleteAll();
        events.deleteAll();
        Event formula = new Event(GuardModule.A, "direct_injection", Decision.BLOCK, "high", 0.95, "r");
        formula.setCorrelationId("=HYPERLINK(\"http://evil.example\",\"clic\")");
        events.save(formula);
        Event secret = new Event(GuardModule.D, "data_leak", Decision.SANITIZE, "medium", 0.8, "r");
        secret.setCorrelationId("corr-" + "sk-" + "FAKE-1234");
        events.save(secret);
        events.save(new Event(GuardModule.B, "indirect_injection", Decision.BLOCK, "high", 0.9, "r"));
    }

    private static RequestPostProcessor admin() {
        return user("admin").roles("ADMIN");
    }

    private String csv(String... params) throws Exception {
        var request = get(URL).with(admin());
        for (int i = 0; i < params.length; i += 2) {
            request = request.param(params[i], params[i + 1]);
        }
        return mvc.perform(request).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
    }

    @Test
    void onlyAdminCanExport() throws Exception {
        mvc.perform(get(URL)).andExpect(status().isUnauthorized());
        mvc.perform(get(URL).with(user("a").roles("ANALYST"))).andExpect(status().isForbidden());
        mvc.perform(get(URL).with(user("v").roles("APPROVER"))).andExpect(status().isForbidden());
        mvc.perform(get(URL).with(admin())).andExpect(status().isOk());
    }

    @Test
    void theResponseIsAnAttachmentCsvThatIsNeverCached() throws Exception {
        mvc.perform(get(URL).with(admin()))
                .andExpect(header().string("Content-Type", org.hamcrest.Matchers.startsWith("text/csv")))
                .andExpect(header().string("Content-Disposition", "attachment; filename=\"audit-events.csv\""))
                .andExpect(header().string("Cache-Control", "no-store"));
    }

    @Test
    void containsTheHeaderAndOneLinePerEvent() throws Exception {
        String[] lines = csv().split("\r\n");
        assertThat(lines[0]).isEqualTo("id,timestamp,actor,action,module,decision,result,reference");
        assertThat(lines).hasSize(4);
    }

    @Test
    void aCellStartingWithAnEqualsSignIsNeutralised() throws Exception {
        String body = csv();
        assertThat(body).contains("\"'=HYPERLINK(");
        assertThat(body.lines().filter(l -> l.contains("HYPERLINK")).allMatch(l -> !l.matches(".*(^|,)=HYPERLINK.*"))).isTrue();
    }

    @Test
    void noSecretIsEverExported() throws Exception {
        String body = csv();
        assertThat(body).doesNotContain("sk-" + "FAKE-1234");
        assertThat(body).contains("[MASQUE]");
    }

    @Test
    void theSameFiltersAsTheListApplyToTheExport() throws Exception {
        assertThat(csv("module", "B").split("\r\n")).hasSize(2);
        assertThat(csv("decision", "SANITIZE").split("\r\n")).hasSize(2);
        assertThat(csv("search", "n-existe-pas").split("\r\n")).hasSize(1); // en-tete seul
    }

    @Test
    void aTooLongSearchIs400() throws Exception {
        mvc.perform(get(URL).with(admin()).param("search", "x".repeat(201))).andExpect(status().isBadRequest());
    }
}
