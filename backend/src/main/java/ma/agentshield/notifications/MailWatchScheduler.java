package ma.agentshield.notifications;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Battement de la surveillance Gmail + Agenda (MAIL_WATCH_TICK, 2 min par defaut), active meme sans reponses automatiques. */
@Component
@ConditionalOnProperty(prefix = "agentshield.mail-watch", name = "enabled", havingValue = "true", matchIfMissing = true)
public class MailWatchScheduler {

    private static final Logger log = LoggerFactory.getLogger(MailWatchScheduler.class);

    private final MailWatchService service;

    public MailWatchScheduler(MailWatchService service) {
        this.service = service;
    }

    @Scheduled(fixedDelayString = "${agentshield.mail-watch.tick:PT2M}", initialDelayString = "${agentshield.mail-watch.tick:PT2M}")
    public void tick() {
        try {
            var summary = service.scheduledScan();
            if (summary != null) {
                log.info("Surveillance Gmail/Agenda : {} ({})", summary.status(), summary.detail());
            }
        } catch (RuntimeException e) {
            log.warn("Surveillance Gmail/Agenda impossible erreur={}", e.getClass().getSimpleName());
        }
    }
}
