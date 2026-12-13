package ma.agentshield.integration;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.Map;

/** Reponse de {@code POST /internal/approvals/{id}/resume} (contrat interne) : verdict du Guard C / moteur et resultat de l'outil. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record ResumeResponse(JsonNode verdict, Map<String, Object> result) {
}
