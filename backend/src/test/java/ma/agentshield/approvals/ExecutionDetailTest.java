package ma.agentshield.approvals;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
import ma.agentshield.integration.ResumeResponse;
import org.junit.jupiter.api.Test;

/** Justification exacte du resultat d'une action approuvee (campagne de tests, P2). */
class ExecutionDetailTest {

    @Test
    void recipientOutsideAllowlistIsAPolicyRefusalWithItsExactReason() {
        var result = new ResumeResponse(null, Map.of("status", "refused", "executed", false, "reasonCode", "ENGINE_RECIPIENT_NOT_ALLOWLISTED"));
        assertThat(ApprovalDecisionService.executionOf(result)).isEqualTo(ExecutionStatus.BLOCKED);
        assertThat(ApprovalDecisionService.executionDetail(ExecutionStatus.BLOCKED, result))
                .contains("Destinataire non autorise").contains("AGENT_SEND_ALLOWLIST").contains("Rien n'a ete envoye");
    }

    @Test
    void otherRefusalsKeepTheGenericPolicyMessage() {
        var result = new ResumeResponse(null, Map.of("status", "blocked", "executed", false));
        assertThat(ApprovalDecisionService.executionDetail(ExecutionStatus.BLOCKED, result)).startsWith("Action refusee par la politique");
    }

    @Test
    void technicalFailureStaysAFailure() {
        var result = new ResumeResponse(null, Map.of("status", "error", "executed", false));
        assertThat(ApprovalDecisionService.executionOf(result)).isEqualTo(ExecutionStatus.FAILED);
        assertThat(ApprovalDecisionService.executionDetail(ExecutionStatus.FAILED, result)).startsWith("Echec technique");
    }
}
