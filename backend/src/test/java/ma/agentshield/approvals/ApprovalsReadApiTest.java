package ma.agentshield.approvals;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import ma.agentshield.auth.Role;
import ma.agentshield.auth.UserAccount;
import ma.agentshield.auth.UserAccountRepository;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.support.PostgresTestConfig;
import org.junit.jupiter.api.AfterEach;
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

/** AS-S3-012 : liste filtrable, detail, parametres masques, auteur de la decision, acces APPROVER/ADMIN seulement. */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ApprovalsReadApiTest {

    @Autowired
    private MockMvc mvc;
    @Autowired
    private ApprovalRepository approvals;
    @Autowired
    private UserAccountRepository users;
    @MockitoBean
    private AiServiceClient aiClient;

    private UserAccount decider;

    @BeforeEach
    void clean() {
        approvals.deleteAll();
        decider = users.save(new UserAccount("decideur-" + UUID.randomUUID(), "hash", Role.APPROVER, "d@exemple.test"));
    }

    @AfterEach
    void cleanUsers() {
        approvals.deleteAll();
        users.delete(decider);
    }

    private static RequestPostProcessor approver() {
        return user("valideur").roles("APPROVER");
    }

    private Approval save(String tool, ApprovalStatus status, Instant createdAt, Instant expiresAt) {
        Approval a = new Approval(tool, "a".repeat(64), "high", "action sensible", expiresAt);
        a.setStatus(status);
        a.setParametersJson("{\"path\":\"/documents/a.docx\"}");
        approvals.saveAndFlush(a);
        // createdAt n'est pas modifiable par l'entite : on le fixe en SQL pour tester l'ordre.
        return a;
    }

    @Test
    void listsNewestFirstWithPaginationFields() throws Exception {
        Approval first = save("delete_file", ApprovalStatus.PENDING, null, Instant.now().plus(Duration.ofMinutes(20)));
        Thread.sleep(5);
        Approval second = save("send_email", ApprovalStatus.PENDING, null, Instant.now().plus(Duration.ofMinutes(20)));

        mvc.perform(get("/api/approvals").with(approver()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.page").value(0))
                .andExpect(jsonPath("$.size").value(20))
                .andExpect(jsonPath("$.total").value(2))
                .andExpect(jsonPath("$.items", hasSize(2)))
                .andExpect(jsonPath("$.items[0].id").value(second.getId().toString()))
                .andExpect(jsonPath("$.items[1].id").value(first.getId().toString()))
                .andExpect(jsonPath("$.items[0].status").value("PENDING"))
                .andExpect(jsonPath("$.items[0].parametersHash").value("a".repeat(64)))
                .andExpect(jsonPath("$.items[0].decidedBy").doesNotExist());
    }

    @Test
    void filtersByStatusAndTreatsAnOverduePendingRequestAsExpired() throws Exception {
        save("a_pending", ApprovalStatus.PENDING, null, Instant.now().plus(Duration.ofMinutes(20)));
        save("b_overdue", ApprovalStatus.PENDING, null, Instant.now().minus(Duration.ofMinutes(1)));
        save("c_rejected", ApprovalStatus.REJECTED, null, Instant.now().plus(Duration.ofMinutes(20)));

        mvc.perform(get("/api/approvals").param("status", "PENDING").with(approver()))
                .andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.items[0].toolName").value("a_pending"));
        mvc.perform(get("/api/approvals").param("status", "EXPIRED").with(approver()))
                .andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.items[0].toolName").value("b_overdue"))
                .andExpect(jsonPath("$.items[0].status").value("EXPIRED"));
        mvc.perform(get("/api/approvals").param("status", "REJECTED").with(approver()))
                .andExpect(jsonPath("$.total").value(1));
    }

    @Test
    void paginates() throws Exception {
        for (int i = 0; i < 3; i++) {
            save("t" + i, ApprovalStatus.PENDING, null, Instant.now().plus(Duration.ofMinutes(20)));
        }
        mvc.perform(get("/api/approvals").param("size", "2").param("page", "1").with(approver()))
                .andExpect(jsonPath("$.total").value(3))
                .andExpect(jsonPath("$.items", hasSize(1)));
    }

    @Test
    void invalidFiltersAre400() throws Exception {
        mvc.perform(get("/api/approvals").param("status", "NOPE").with(approver())).andExpect(status().isBadRequest());
        mvc.perform(get("/api/approvals").param("size", "0").with(approver())).andExpect(status().isBadRequest());
        mvc.perform(get("/api/approvals").param("size", "101").with(approver())).andExpect(status().isBadRequest());
        mvc.perform(get("/api/approvals").param("page", "-1").with(approver())).andExpect(status().isBadRequest());
    }

    @Test
    void theDetailMasksSecretsEvenIfTheStoredCopyContainsOne() throws Exception {
        Approval a = save("send_email", ApprovalStatus.PENDING, null, Instant.now().plus(Duration.ofMinutes(20)));
        a.setParametersJson("{\"to\":\"x@exemple.test\",\"api_key\":\"sk-FAKE-1234\"}");
        approvals.saveAndFlush(a);

        mvc.perform(get("/api/approvals/" + a.getId()).with(user("admin").roles("ADMIN")))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("sk-FAKE-1234"))))
                .andExpect(jsonPath("$.parameters.to").value("x@exemple.test"))
                .andExpect(jsonPath("$.toolName").value("send_email"))
                .andExpect(jsonPath("$.riskLevel").value("high"))
                .andExpect(jsonPath("$.expiresAt").isNotEmpty());
    }

    @Test
    void theDetailShowsWhoDecidedAndWhen() throws Exception {
        Approval a = save("delete_file", ApprovalStatus.APPROVED, null, Instant.now().plus(Duration.ofMinutes(20)));
        a.setDecidedBy(decider.getId());
        a.setDecidedAt(Instant.now());
        approvals.saveAndFlush(a);

        mvc.perform(get("/api/approvals/" + a.getId()).with(approver()))
                .andExpect(jsonPath("$.status").value("APPROVED"))
                .andExpect(jsonPath("$.decidedBy").value(decider.getUsername()))
                .andExpect(jsonPath("$.decidedAt").isNotEmpty());
    }

    @Test
    void unknownOrInvalidIdsAre404() throws Exception {
        mvc.perform(get("/api/approvals/" + UUID.randomUUID()).with(approver())).andExpect(status().isNotFound());
        mvc.perform(get("/api/approvals/pas-un-uuid").with(approver())).andExpect(status().isNotFound());
    }

    @Test
    void onlyApproversAndAdminsCanRead() throws Exception {
        Approval a = save("delete_file", ApprovalStatus.PENDING, null, Instant.now().plus(Duration.ofMinutes(20)));
        mvc.perform(get("/api/approvals")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/approvals").with(user("a").roles("ANALYST"))).andExpect(status().isForbidden());
        mvc.perform(get("/api/approvals/" + a.getId()).with(user("a").roles("ANALYST"))).andExpect(status().isForbidden());
        mvc.perform(get("/api/approvals").with(user("admin").roles("ADMIN"))).andExpect(status().isOk());
        assertThat(approvals.count()).isEqualTo(1);
    }
}
