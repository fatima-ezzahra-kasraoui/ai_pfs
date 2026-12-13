package ma.agentshield.approvals;

import java.time.Clock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Planificateur : une erreur ne doit jamais arreter les passages suivants. Frequence : {@code agentshield.approvals.expiry-check}. */
@Component
class ApprovalExpiryJob {

    private static final Logger log = LoggerFactory.getLogger(ApprovalExpiryJob.class);

    private final ApprovalExpiryService service;
    private final Clock clock;

    ApprovalExpiryJob(ApprovalExpiryService service, Clock clock) {
        this.service = service;
        this.clock = clock;
    }

    @Scheduled(fixedDelayString = "${agentshield.approvals.expiry-check:PT30S}", initialDelayString = "${agentshield.approvals.expiry-check:PT30S}")
    void run() {
        try {
            service.expireDue(clock.instant());
        } catch (RuntimeException e) {
            log.warn("Expiration des approbations en echec : {}", e.getClass().getSimpleName());
        }
    }
}
