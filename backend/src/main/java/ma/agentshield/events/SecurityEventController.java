package ma.agentshield.events;

import jakarta.persistence.criteria.Predicate;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Threat Monitoring : consultation des evenements de securite. LECTURE SEULE (les evenements sont en ecriture seule) ;
 * ouvert aux trois roles. Tri : du plus recent au plus ancien, puis par id pour une pagination stable.
 */
@RestController
@RequestMapping("/api/security/events")
public class SecurityEventController {

    static final int MAX_SIZE = 100;
    private static final Set<String> ATTACK_TYPES =
            Set.of("direct_injection", "indirect_injection", "data_leak", "tool_abuse", "none");
    private static final Set<String> RISK_LEVELS = Set.of("low", "medium", "high");

    private final EventRepository events;
    private final SecretMasker masker;

    public SecurityEventController(EventRepository events, SecretMasker masker) {
        this.events = events;
        this.masker = masker;
    }

    @GetMapping
    @PreAuthorize("hasAnyRole('ANALYST', 'APPROVER', 'ADMIN')")
    @Transactional(readOnly = true)
    public SecurityEventPage list(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String module,
            @RequestParam(required = false) String decision,
            @RequestParam(required = false) String attackType,
            @RequestParam(required = false) String riskLevel,
            @RequestParam(required = false) String from,
            @RequestParam(required = false) String to) {
        if (page < 0 || size < 1 || size > MAX_SIZE) {
            throw badRequest("Pagination invalide.");
        }
        GuardModule moduleFilter = enumValue(GuardModule.class, module, "module");
        Decision decisionFilter = enumValue(Decision.class, decision, "decision");
        String attackFilter = oneOf(ATTACK_TYPES, attackType, "attackType");
        String riskFilter = oneOf(RISK_LEVELS, riskLevel, "riskLevel");
        Instant fromFilter = instant(from, "from");
        Instant toFilter = instant(to, "to");
        if (fromFilter != null && toFilter != null && !fromFilter.isBefore(toFilter)) {
            throw badRequest("Periode invalide : from doit preceder to.");
        }

        Specification<Event> spec = (root, query, cb) -> {
            List<Predicate> where = new ArrayList<>();
            if (moduleFilter != null) {
                where.add(cb.equal(root.get("module"), moduleFilter));
            }
            if (decisionFilter != null) {
                where.add(cb.equal(root.get("decision"), decisionFilter));
            }
            if (attackFilter != null) {
                where.add(cb.equal(root.get("attackType"), attackFilter));
            }
            if (riskFilter != null) {
                where.add(cb.equal(root.get("riskLevel"), riskFilter));
            }
            if (fromFilter != null) {
                where.add(cb.greaterThanOrEqualTo(root.get("occurredAt"), fromFilter));
            }
            if (toFilter != null) {
                where.add(cb.lessThan(root.get("occurredAt"), toFilter));
            }
            return cb.and(where.toArray(Predicate[]::new));
        };
        Page<Event> result = events.findAll(spec,
                PageRequest.of(page, size, Sort.by(Sort.Order.desc("occurredAt"), Sort.Order.asc("id"))));
        return new SecurityEventPage(
                result.getContent().stream().map(e -> SecurityEventView.of(e, false)).toList(),
                page, size, result.getTotalElements());
    }

    /**
     * Detail d'un evenement. L'extrait est TOUJOURS masque (NF01), meme pour ADMIN : il est deja masque a l'ecriture,
     * et re-masque ici par precaution. Id inconnu ou mal forme : 404.
     */
    @GetMapping("/{id}")
    @PreAuthorize("hasAnyRole('ANALYST', 'APPROVER', 'ADMIN')")
    @Transactional(readOnly = true)
    public SecurityEventView get(@PathVariable String id) {
        UUID uuid;
        try {
            uuid = UUID.fromString(id);
        } catch (IllegalArgumentException e) {
            throw notFound();
        }
        Event event = events.findById(uuid).orElseThrow(SecurityEventController::notFound);
        SecurityEventView view = SecurityEventView.of(event, true);
        return new SecurityEventView(view.id(), view.timestamp(), view.module(), view.attackType(), view.score(),
                view.riskLevel(), view.decision(), masker.mask(view.reason()), view.correlationId(), view.simulationId(),
                view.toolName(), masker.mask(view.excerpt()));
    }

    private static ResponseStatusException notFound() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND, "Ressource introuvable.");
    }

    private static ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }

    private static <E extends Enum<E>> E enumValue(Class<E> type, String value, String name) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Enum.valueOf(type, value);
        } catch (IllegalArgumentException e) {
            throw badRequest("Parametre invalide : " + name + ".");
        }
    }

    private static String oneOf(Set<String> allowed, String value, String name) {
        if (value == null || value.isBlank()) {
            return null;
        }
        if (!allowed.contains(value)) {
            throw badRequest("Parametre invalide : " + name + ".");
        }
        return value;
    }

    private static Instant instant(String value, String name) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException e) {
            throw badRequest("Parametre invalide : " + name + ".");
        }
    }
}
