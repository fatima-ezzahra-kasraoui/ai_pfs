package ma.agentshield.approvals;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ApprovalRepository extends JpaRepository<Approval, UUID>, org.springframework.data.jpa.repository.JpaSpecificationExecutor<Approval> {

    List<Approval> findByStatusOrderByCreatedAtDesc(ApprovalStatus status);

    boolean existsByEventId(UUID eventId);

    java.util.Optional<Approval> findByEventId(UUID eventId);
}
