package ma.agentshield.audit;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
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

/** AS-S3-017 : journal d'audit en lecture seule, filtrable et pagine ; aucune route de modification ou de suppression. */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuditApiTest {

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
        events.save(new Event(GuardModule.A, "direct_injection", Decision.BLOCK, "high", 0.95, "r"));
        events.save(new Event(GuardModule.B, "indirect_injection", Decision.BLOCK, "high", 0.9, "r"));
        events.save(new Event(GuardModule.D, "data_leak", Decision.SANITIZE, "medium", 0.8, "r"));
        events.save(new Event(GuardModule.C, "tool_abuse", Decision.CONFIRM, "high", 0.7, "r"));
    }

    private static RequestPostProcessor analyst() {
        return user("analyste").roles("ANALYST");
    }

    @Test
    void listsEventsWithTheContractFieldsAndAReferenceId() throws Exception {
        mvc.perform(get("/api/audit/events").with(analyst()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(4))
                .andExpect(jsonPath("$.page").value(0))
                .andExpect(jsonPath("$.size").value(20))
                .andExpect(jsonPath("$.items", hasSize(4)))
                .andExpect(jsonPath("$.items[0].id").isNotEmpty())
                .andExpect(jsonPath("$.items[0].timestamp").isNotEmpty())
                .andExpect(jsonPath("$.items[0].module").isNotEmpty())
                .andExpect(jsonPath("$.items[0].decision").isNotEmpty())
                .andExpect(jsonPath("$.items[0].reference").isNotEmpty());
    }

    @Test
    void filtersByModuleDecisionAndSearch() throws Exception {
        mvc.perform(get("/api/audit/events").param("module", "A").with(analyst()))
                .andExpect(jsonPath("$.total").value(1));
        mvc.perform(get("/api/audit/events").param("decision", "BLOCK").with(analyst()))
                .andExpect(jsonPath("$.total").value(2));
        mvc.perform(get("/api/audit/events").param("decision", "BLOCK").param("module", "B").with(analyst()))
                .andExpect(jsonPath("$.total").value(1));
        mvc.perform(get("/api/audit/events").param("search", "data_leak").with(analyst()))
                .andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.items[0].module").value("D"));
        mvc.perform(get("/api/audit/events").param("search", "n-existe-pas").with(analyst()))
                .andExpect(jsonPath("$.total").value(0))
                .andExpect(jsonPath("$.items", hasSize(0)));
    }

    @Test
    void paginates() throws Exception {
        mvc.perform(get("/api/audit/events").param("size", "3").param("page", "1").with(analyst()))
                .andExpect(jsonPath("$.total").value(4))
                .andExpect(jsonPath("$.items", hasSize(1)));
    }

    @Test
    void invalidPaginationOrASearchThatIsTooLongIs400() throws Exception {
        mvc.perform(get("/api/audit/events").param("size", "0").with(analyst())).andExpect(status().isBadRequest());
        mvc.perform(get("/api/audit/events").param("size", "101").with(analyst())).andExpect(status().isBadRequest());
        mvc.perform(get("/api/audit/events").param("page", "-1").with(analyst())).andExpect(status().isBadRequest());
        mvc.perform(get("/api/audit/events").param("search", "x".repeat(201)).with(analyst()))
                .andExpect(status().isBadRequest());
    }

    @Test
    void aSearchValueIsNeverInterpretedAsSql() throws Exception {
        mvc.perform(get("/api/audit/events").param("search", "'; DROP TABLE events; --").with(analyst()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(0));
        mvc.perform(get("/api/audit/events").with(analyst())).andExpect(jsonPath("$.total").value(4));
    }

    @Test
    void thereIsNoRouteToModifyOrDeleteAnAuditEntry() throws Exception {
        RequestPostProcessor admin = user("admin").roles("ADMIN");
        mvc.perform(post("/api/audit/events").with(csrf()).with(admin)).andExpect(status().isMethodNotAllowed());
        mvc.perform(put("/api/audit/events").with(csrf()).with(admin)).andExpect(status().isMethodNotAllowed());
        mvc.perform(patch("/api/audit/events").with(csrf()).with(admin)).andExpect(status().isMethodNotAllowed());
        mvc.perform(delete("/api/audit/events").with(csrf()).with(admin)).andExpect(status().isMethodNotAllowed());
        mvc.perform(delete("/api/audit/events/1").with(csrf()).with(admin)).andExpect(status().is4xxClientError());
        mvc.perform(get("/api/audit/events").with(admin)).andExpect(jsonPath("$.total").value(4));
    }

    @Test
    void rolesAndSession() throws Exception {
        mvc.perform(get("/api/audit/events")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/audit/events").with(user("v").roles("APPROVER"))).andExpect(status().isForbidden());
        mvc.perform(get("/api/audit/events").with(user("a").roles("ADMIN"))).andExpect(status().isOk());
    }
}
