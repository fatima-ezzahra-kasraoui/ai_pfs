package ma.agentshield.events;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

public interface EventRepository extends JpaRepository<Event, UUID>, JpaSpecificationExecutor<Event> {

    List<Event> findBySimulationIdOrderByOccurredAtAsc(UUID simulationId);

    long countByDecision(Decision decision);
}
