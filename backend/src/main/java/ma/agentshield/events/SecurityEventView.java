package ma.agentshield.events;

import java.time.Instant;

/** Schema SecurityEvent du contrat public. {@code excerpt} est deja masque en base ; la liste ne le renvoie pas. */
public record SecurityEventView(
        String id,
        Instant timestamp,
        GuardModule module,
        String attackType,
        double score,
        String riskLevel,
        Decision decision,
        String reason,
        String correlationId,
        String simulationId,
        String toolName,
        String excerpt) {

    static SecurityEventView of(Event e, boolean withExcerpt) {
        return new SecurityEventView(
                e.getId().toString(),
                e.getOccurredAt(),
                e.getModule(),
                e.getAttackType(),
                e.getScore(),
                e.getRiskLevel(),
                e.getDecision(),
                e.getReason(),
                e.getCorrelationId(),
                e.getSimulationId() == null ? null : e.getSimulationId().toString(),
                e.getToolName(),
                withExcerpt ? e.getExcerpt() : null);
    }
}
