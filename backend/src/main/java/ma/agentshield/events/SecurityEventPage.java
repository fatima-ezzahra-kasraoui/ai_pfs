package ma.agentshield.events;

import java.util.List;

/** Schema SecurityEventPage du contrat public. */
public record SecurityEventPage(List<SecurityEventView> items, int page, int size, long total) {
}
