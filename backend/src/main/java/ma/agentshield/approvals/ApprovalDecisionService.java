package ma.agentshield.approvals;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import ma.agentshield.auth.UserAccountRepository;
import ma.agentshield.events.SecretMasker;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.integration.AiServiceException;
import ma.agentshield.integration.CorrelationIds;
import ma.agentshield.integration.ResumeRefusedException;
import ma.agentshield.simulations.SimulationRepository;
import ma.agentshield.simulations.SimulationStatus;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Decision humaine sur une action CONFIRM (AS-S3-013, F08). Une action n'est reprise que si : la demande existe, elle
 * est encore en attente et non expiree, l'empreinte lue par l'approbateur est celle enregistree, les parametres
 * conserves correspondent encore a cette empreinte, et UNE SEULE decision a reussi (prise en charge atomique).
 * Aucun appel de reprise n'est fait pour un refus. Jamais de parametres ni de secret dans les journaux.
 */
@Service
public class ApprovalDecisionService {

    private static final Logger log = LoggerFactory.getLogger(ApprovalDecisionService.class);

    private final ApprovalRepository approvals;
    private final ApprovalService approvalService;
    private final ApprovalReadService reads;
    private final UserAccountRepository users;
    private final SimulationRepository simulations;
    private final AiServiceClient ai;
    private final SecretMasker masker;
    private final ObjectMapper mapper;
    private final Clock clock;

    public ApprovalDecisionService(ApprovalRepository approvals, ApprovalService approvalService,
            ApprovalReadService reads, UserAccountRepository users, SimulationRepository simulations,
            AiServiceClient ai, SecretMasker masker, ObjectMapper mapper, Clock clock) {
        this.approvals = approvals;
        this.approvalService = approvalService;
        this.reads = reads;
        this.users = users;
        this.simulations = simulations;
        this.ai = ai;
        this.masker = masker;
        this.mapper = mapper;
        this.clock = clock;
    }

    public ApprovalView approve(UUID id, String parametersHash, String comment, String username) {
        return decide(id, true, parametersHash, comment, username);
    }

    public ApprovalView reject(UUID id, String parametersHash, String comment, String username) {
        return decide(id, false, parametersHash, comment, username);
    }

    private ApprovalView decide(UUID id, boolean approve, String parametersHash, String comment, String username) {
        UUID approver = users.findByUsername(username).map(u -> u.getId())
                .orElseThrow(() -> new AccessDeniedException("Compte inconnu"));
        Approval approval = approvals.findById(id).orElseThrow(ApprovalController::notFound);
        Instant now = clock.instant();

        ApprovalStatus effective = ApprovalReadService.effectiveStatus(approval, now);
        if (effective == ApprovalStatus.EXPIRED) {
            throw conflict("Demande expiree.");
        }
        if (effective != ApprovalStatus.PENDING) {
            throw conflict("Demande deja traitee.");
        }
        if (!MessageDigest.isEqual(approval.getParametersHash().getBytes(StandardCharsets.UTF_8),
                parametersHash.getBytes(StandardCharsets.UTF_8))) {
            throw conflict("Empreinte des parametres differente.");
        }
        Map<String, Object> arguments = null;
        if (approve) {
            arguments = verifiedArguments(approval);
        }

        String safeComment = comment == null ? null : masker.mask(comment);
        ApprovalStatus target = approve ? ApprovalStatus.APPROVED : ApprovalStatus.REJECTED;
        if (approvals.claim(id, target, approver, now, safeComment, ApprovalStatus.PENDING) == 0) {
            throw conflict("Demande deja traitee ou expiree.");
        }

        if (approve) {
            String correlationId = CorrelationIds.newId();
            try {
                var result = ai.resumeApproval(id.toString(), approval.getToolName(), arguments, correlationId);
                log.info("Approbation reprise id={} par={} correlationId={} verdict={}", id, username, correlationId,
                        result.verdict() == null ? "?" : result.verdict().path("decision").asText("?"));
            } catch (AiServiceException e) {
                approvals.release(id, approver, ApprovalStatus.PENDING, ApprovalStatus.APPROVED);
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, AiServiceException.GENERIC_MESSAGE);
            } catch (ResumeRefusedException e) {
                approvals.release(id, approver, ApprovalStatus.PENDING, ApprovalStatus.APPROVED);
                throw conflict("Le service IA refuse la reprise : parametres differents.");
            }
        } else {
            log.info("Approbation refusee id={} par={}", id, username);
        }
        completeSimulation(approval.getSimulationId(), now);
        return reads.find(id).orElseThrow(ApprovalController::notFound);
    }

    /** Parametres a renvoyer au service : la copie stockee doit redonner EXACTEMENT l'empreinte enregistree. */
    private Map<String, Object> verifiedArguments(Approval approval) {
        Map<String, Object> stored;
        try {
            stored = approval.getParametersJson() == null ? Map.of()
                    : mapper.readValue(approval.getParametersJson(), new TypeReference<Map<String, Object>>() { });
        } catch (Exception e) {
            throw conflict("Parametres non verifiables.");
        }
        if (!approvalService.fingerprint(stored).equals(approval.getParametersHash())) {
            // Copie masquee ou alteree : on ne reprend JAMAIS une action dont on ne peut pas prouver les parametres.
            throw conflict("Parametres non verifiables.");
        }
        return stored;
    }

    /** La simulation suspendue (AWAITING_APPROVAL) se termine une fois la decision prise, approuvee ou refusee. */
    private void completeSimulation(UUID simulationId, Instant now) {
        if (simulationId == null) {
            return;
        }
        simulations.findById(simulationId).filter(s -> s.getStatus() == SimulationStatus.AWAITING_APPROVAL).ifPresent(s -> {
            s.setStatus(SimulationStatus.COMPLETED);
            s.setCompletedAt(now);
            simulations.save(s);
        });
    }

    private static ResponseStatusException conflict(String message) {
        return new ResponseStatusException(HttpStatus.CONFLICT, message);
    }
}
