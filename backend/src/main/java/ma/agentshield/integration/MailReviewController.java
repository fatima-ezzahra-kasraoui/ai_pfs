package ma.agentshield.integration;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import ma.agentshield.auditlog.AuditLogService;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class MailReviewController {
    private final AiServiceClient ai;
    private final AuditLogService audit;

    public MailReviewController(AiServiceClient ai, AuditLogService audit) {
        this.ai = ai;
        this.audit = audit;
    }

    public record Command(String op, String ticket, boolean approved) {}

    @PostMapping("/api/system/integrations/google/mail-review")
    @PreAuthorize("hasRole('ADMIN')")
    public JsonNode review(@RequestBody Command cmd, Authentication auth) {
        if (auth == null || auth.getAuthorities().stream().noneMatch(a -> "ROLE_ADMIN".equals(a.getAuthority())))
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        String op = cmd.op();
        if (op == null || !Set.of("list","scan","hold","spam","restore").contains(op))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        boolean write = !Set.of("list","scan").contains(op);
        if (write && (!cmd.approved() || cmd.ticket() == null || !cmd.ticket().matches("[0-9a-f]{48}")))
            throw new ResponseStatusException(HttpStatus.CONFLICT);
        String correlation = UUID.randomUUID().toString();
        String action = "GMAIL_" + op.toUpperCase(java.util.Locale.ROOT);
        if (write) audit.record(AuditLogService.Entry.of(auth.getName(), action + "_APPROVED", "SUCCESS").correlation(correlation));
        String outcome = "FAILURE";
        String ref = null;
        try {
            JsonNode result = ai.mailReview(Map.of("actor",auth.getName(),"op",op,
                    "ticket",write ? cmd.ticket() : "","correlationId",correlation), correlation);
            if (!result.has("error") && (write ? op.equals(result.path("done").asText()) : result.path("items").isArray())) {
                outcome = "SUCCESS";
                ref = result.path("ref").asText(null);
            }
            return result;
        } finally {
            audit.record(AuditLogService.Entry.of(auth.getName(), action, outcome)
                    .resource("GMAIL_MESSAGE", ref).correlation(correlation));
        }
    }
}
