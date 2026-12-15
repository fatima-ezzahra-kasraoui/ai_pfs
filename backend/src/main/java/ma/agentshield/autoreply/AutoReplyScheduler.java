package ma.agentshield.autoreply;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Verification periodique des nouveaux e-mails. Le battement est court ; l'intervalle reel est celui des Parametres
 * ({@code interval_minutes}), applique par une prise en charge atomique en base (une seule instance, un seul balayage a la fois).
 */
@Component
@ConditionalOnProperty(prefix = "agentshield.auto-replies", name = "scheduler-enabled", havingValue = "true", matchIfMissing = true)
public class AutoReplyScheduler {

    private static final Logger log = LoggerFactory.getLogger(AutoReplyScheduler.class);

    private final AutoReplyService service;

    public AutoReplyScheduler(AutoReplyService service) {
        this.service = service;
    }

    @Scheduled(fixedDelayString = "${agentshield.auto-replies.tick:PT1M}", initialDelayString = "${agentshield.auto-replies.tick:PT1M}")
    public void tick() {
        try {
            var summary = service.scheduledScan();
            if (summary != null) {
                log.info("Reponses automatiques : balayage {} ({})", summary.status(), summary.detail());
            }
        } catch (RuntimeException e) {
            log.warn("Reponses automatiques : balayage impossible erreur={}", e.getClass().getSimpleName());
        }
    }
}
