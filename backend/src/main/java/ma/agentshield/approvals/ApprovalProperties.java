package ma.agentshield.approvals;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** Delai de validite d'une demande d'approbation ({@code APPROVAL_TTL}, format ISO-8601, ex. PT30M). */
@ConfigurationProperties(prefix = "agentshield.approvals")
public record ApprovalProperties(@DefaultValue("PT30M") Duration ttl) {
}
