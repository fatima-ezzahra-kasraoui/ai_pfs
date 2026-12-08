package ma.agentshield.integration;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;

/**
 * Corps de POST /internal/agent/run (docs/contract/openapi-internal.yaml). {@code message} est OBLIGATOIRE ;
 * {@code mode} vaut "unprotected" ou "protected" ; {@code confirmationPolicy} : "pending" par defaut cote service (le backend ne
 * demande jamais "approve" ni "auto", reserves au banc d'essai). Les champs nuls ne sont pas envoyes.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record AgentRunRequest(String scenarioId, String message, ToolFixture toolFixture, String mode, String config,
        Integer seed, String confirmationPolicy, List<Turn> history, List<DriveRef> driveContext) {

    /**
     * Reference Google Drive validee par le service IA (canal structure, jamais concatene a {@code message}). Simple indice :
     * le service IA reverifie le fichier aupres de Drive (dossier autorise) avant toute lecture.
     */
    public record DriveRef(String fileId, String name, String mimeType) {
    }

    /** Constructeur avec historique, sans contexte Drive : le champ {@code driveContext} nul n'est pas envoye. */
    public AgentRunRequest(String scenarioId, String message, ToolFixture toolFixture, String mode, String config,
            Integer seed, String confirmationPolicy, List<Turn> history) {
        this(scenarioId, message, toolFixture, mode, config, seed, confirmationPolicy, history, null);
    }

    /** Tour precedent de la conversation (role : "user" ou "assistant"), transmis HORS de {@code message}. */
    public record Turn(String role, String content) {
    }

    /** Constructeur historique (sans historique) : le champ {@code history} nul n'est pas envoye. */
    public AgentRunRequest(String scenarioId, String message, ToolFixture toolFixture, String mode, String config,
            Integer seed, String confirmationPolicy) {
        this(scenarioId, message, toolFixture, mode, config, seed, confirmationPolicy, null);
    }

    /** Contenu impose a un outil simule (ex. un e-mail piege). */
    public record ToolFixture(String name, String content) {
    }

    public static AgentRunRequest of(String scenarioId, String message, ToolFixture fixture, String mode) {
        // confirmationPolicy absente : le service applique "pending" (action a confirmer suspendue, rien n'est execute).
        return new AgentRunRequest(scenarioId, message, fixture, mode, null, null, null);
    }
}
