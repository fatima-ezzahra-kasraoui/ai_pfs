package ma.agentshield.approvals;

import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** AS-S3-012 : liste filtrable par statut et detail. Roles : APPROVER, ADMIN (contrat). Parametres toujours masques. */
@RestController
@RequestMapping("/api/approvals")
public class ApprovalController {

    private final ApprovalReadService reads;

    public ApprovalController(ApprovalReadService reads) {
        this.reads = reads;
    }

    @GetMapping
    @PreAuthorize("hasAnyRole('APPROVER', 'ADMIN')")
    public ApprovalPageView list(@RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String status) {
        if (page < 0 || size < 1 || size > 100) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Pagination invalide.");
        }
        ApprovalStatus wanted = null;
        if (status != null && !status.isEmpty()) {
            try {
                wanted = ApprovalStatus.valueOf(status);
            } catch (IllegalArgumentException e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Statut invalide.");
            }
        }
        return reads.list(wanted, page, size);
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAnyRole('APPROVER', 'ADMIN')")
    public ApprovalView get(@PathVariable String id) {
        UUID uuid;
        try {
            uuid = UUID.fromString(id);
        } catch (IllegalArgumentException e) {
            throw notFound();
        }
        return reads.find(uuid).orElseThrow(ApprovalController::notFound);
    }

    static ResponseStatusException notFound() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND, "Ressource introuvable.");
    }
}
