package ma.agentshield.approvals;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/** Corps de approve / reject (contrat) : l'empreinte lue dans la demande prouve que l'approbateur a vu ces parametres. */
public record ApprovalDecisionRequest(
        @NotBlank @Pattern(regexp = "^[0-9a-f]{64}$") String parametersHash,
        @Size(max = 500) String comment) {
}
