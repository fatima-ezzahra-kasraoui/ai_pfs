package ma.agentshield.approvals;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import ma.agentshield.auth.Role;
import ma.agentshield.auth.UserAccount;
import ma.agentshield.auth.UserAccountRepository;
import ma.agentshield.events.EventRepository;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.simulations.Simulation;
import ma.agentshield.simulations.SimulationRepository;
import ma.agentshield.simulations.SimulationStatus;
import ma.agentshield.support.PostgresTestConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/** AS-S3-014 : expiration automatique, avec un instant simule (aucune attente reelle). */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ApprovalExpiryTest {

    @Autowired
    private ApprovalExpiryService expiry;
    @Autowired
    private ApprovalService service;
    @Autowired
    private ApprovalRepository approvals;
    @Autowired
    private SimulationRepository simulations;
    @Autowired
    private UserAccountRepository users;
    @Autowired
    private EventRepository events;
    @Autowired
    private MockMvc mvc;
    @MockitoBean
    private AiServiceClient aiClient;

    private UserAccount approver;

    @BeforeEach
    void setUp() {
        approvals.deleteAll();
        events.deleteAll();
        simulations.deleteAll();
        approver = users.save(new UserAccount("valideur-" + UUID.randomUUID(), "hash", Role.APPROVER, "v@exemple.test"));
    }

    @AfterEach
    void tearDown() {
        approvals.deleteAll();
        simulations.deleteAll();
        users.delete(approver);
    }

    private Simulation awaiting() {
        Simulation s = new Simulation("scenario-4", null);
        s.setStatus(SimulationStatus.AWAITING_APPROVAL);
        return simulations.saveAndFlush(s);
    }

    @Test
    void aRequestPastItsDeadlineBecomesExpiredAndItsSimulationEnds() {
        Simulation sim = awaiting();
        Approval a = service.createPending("delete_file", Map.of("path", "/a"), "high", "r", sim.getId(), null);

        assertThat(expiry.expireDue(Instant.now())).isZero(); // pas encore echue
        assertThat(approvals.findById(a.getId()).orElseThrow().getStatus()).isEqualTo(ApprovalStatus.PENDING);

        assertThat(expiry.expireDue(Instant.now().plus(Duration.ofMinutes(31)))).isEqualTo(1); // horloge simulee
        assertThat(approvals.findById(a.getId()).orElseThrow().getStatus()).isEqualTo(ApprovalStatus.EXPIRED);
        Simulation after = simulations.findById(sim.getId()).orElseThrow();
        assertThat(after.getStatus()).isEqualTo(SimulationStatus.COMPLETED);
        assertThat(after.getCompletedAt()).isNotNull();
        assertThat(expiry.expireDue(Instant.now().plus(Duration.ofMinutes(31)))).isZero(); // idempotent
    }

    @Test
    void aDecidedRequestIsNeverTouchedByTheExpiry() {
        Approval a = service.createPending("delete_file", Map.of("path", "/a"), "high", "r", null, null);
        approvals.claim(a.getId(), ApprovalStatus.REJECTED, approver.getId(), Instant.now(), null, ApprovalStatus.PENDING);

        assertThat(expiry.expireDue(Instant.now().plus(Duration.ofHours(2)))).isZero();
        assertThat(approvals.findById(a.getId()).orElseThrow().getStatus()).isEqualTo(ApprovalStatus.REJECTED);
    }

    @Test
    void anExpiredRequestCanNoLongerBeApproved() throws Exception {
        Approval a = service.createPending("delete_file", Map.of("path", "/a"), "high", "r", null, null);
        expiry.expireDue(Instant.now().plus(Duration.ofMinutes(31)));

        mvc.perform(post("/api/approvals/" + a.getId() + "/approve").with(csrf())
                        .with(user(approver.getUsername()).roles("APPROVER")).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"parametersHash\":\"" + a.getParametersHash() + "\"}"))
                .andExpect(status().isConflict());
        verify(aiClient, never()).resumeApproval(anyString(), anyString(), any(), any());
    }
}
