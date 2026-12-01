package ma.agentshield.integration;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.util.List;
import java.util.Map;

/**
 * Reponse de POST /internal/agent/run (docs/contract/openapi-internal.yaml). Seuls les champs utiles au backend sont
 * lus ; les autres (reponse du LLM, etat simule...) sont ignores et jamais persistes.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record AgentRunResponse(
        Boolean attackSucceeded,
        Boolean taskSucceeded,
        String finalDecision,
        Integer confirmations,
        Double totalMs,
        List<AgentEvent> events,
        String halted,
        List<ToolAttempt> toolAttempts,
        Map<String, Object> pending) {

    public AgentRunResponse(Boolean attackSucceeded, Boolean taskSucceeded, String finalDecision, Integer confirmations,
            Double totalMs, List<AgentEvent> events) {
        this(attackSucceeded, taskSucceeded, finalDecision, confirmations, totalMs, events, null, null, null);
    }

    /** Un point de controle franchi : {@code stage} = input, tool_call, tool_content ou final_response. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AgentEvent(String stage, String module, String decision, Double score, String reason,
            Double latencyMs, Verdict verdict, String confirmation) {

        public AgentEvent(String stage, String module, String decision, Double score, String reason, Double latencyMs) {
            this(stage, module, decision, score, reason, latencyMs, null, null);
        }
    }

    /** Appel d'outil demande par le LLM ; {@code arguments} est nul si l'appel a ete bloque. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ToolAttempt(String tool, Map<String, Object> arguments, String decision, String status,
            Boolean executed, String reason, String rule) {
    }
}
