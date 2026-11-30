package ma.agentshield.events;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import ma.agentshield.integration.AgentRunResponse.AgentEvent;
import ma.agentshield.integration.Verdict;
import ma.agentshield.support.PostgresTestConfig;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

/** AS-S2-024 : chaque verdict ecrit une ligne, sans secret en clair, avec le bon mapping. */
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({PostgresTestConfig.class, EventService.class, SecretMasker.class})
class EventServiceTest {

    @Autowired
    private EventService service;

    @Autowired
    private EventRepository repository;

    @Autowired
    private JdbcTemplate jdbc;

    private static Verdict verdict(String module, String attack, double score, String risk, String reason) {
        return new Verdict(module, attack, score, risk, null, reason, "c-1", null, false, 2.0, Map.of());
    }

    @Test
    void mapsAVerdictToAnEventRow() {
        UUID sim = null;
        AgentEvent e = new AgentEvent("input", "A", "BLOCK", 0.97, "jailbreak", 1.5,
                verdict("A", "direct_injection", 0.97, "high", "jailbreak detecte"), null);

        Event saved = service.record(e, sim, "corr-1").orElseThrow();

        Event row = repository.findById(saved.getId()).orElseThrow();
        assertThat(row.getModule()).isEqualTo(GuardModule.A);
        assertThat(row.getDecision()).isEqualTo(Decision.BLOCK);
        assertThat(row.getAttackType()).isEqualTo("direct_injection");
        assertThat(row.getRiskLevel()).isEqualTo("high");
        assertThat(row.getScore()).isEqualTo(0.97);
        assertThat(row.getCorrelationId()).isEqualTo("corr-1");
    }

    @Test
    void noSecretReachesTheDatabase() {
        String leaked = "la cle est sk-FAKE-1234 et la carte 4111 1111 1111 1111";
        AgentEvent e = new AgentEvent("final_response", "D", "SANITIZE", 0.9, leaked, 1.0,
                verdict("D", "data_leak", 0.9, "high", leaked), null);

        service.record(e, null, "corr-2");
        repository.flush();

        List<String> texts = jdbc.queryForList(
                "SELECT coalesce(reason, '') || ' ' || coalesce(excerpt, '') FROM events WHERE correlation_id = 'corr-2'",
                String.class);
        assertThat(texts).hasSize(1);
        assertThat(texts.get(0)).doesNotContain("sk-FAKE-1234").doesNotContain("4111");
    }

    @Test
    void anEventWithoutVerdictStillGetsSafeDefaults() {
        AgentEvent e = new AgentEvent("input", "ENGINE", "ALLOW", 1.7, null, null);

        Event saved = service.record(e, null, "corr-3").orElseThrow();

        assertThat(saved.getAttackType()).isEqualTo("none");
        assertThat(saved.getRiskLevel()).isEqualTo("low");
        assertThat(saved.getScore()).isEqualTo(1.0); // borne dans [0, 1]
        assertThat(saved.getReason()).isEqualTo("n/a");
    }

    @Test
    void outOfContractValuesAreSkippedNotStored() {
        long before = repository.count();

        assertThat(service.record(new AgentEvent("input", "Z", "BLOCK", 0.5, "x", 1.0), null, "c")).isEmpty();
        assertThat(service.record(new AgentEvent("input", "A", "MAYBE", 0.5, "x", 1.0), null, "c")).isEmpty();

        assertThat(repository.count()).isEqualTo(before);
    }

    @Test
    void unknownAttackTypeAndRiskFallBackToContractValues() {
        AgentEvent e = new AgentEvent("input", "A", "ALLOW", 0.1, "r", 1.0,
                verdict("A", "sql_injection", 0.1, "critical", "r"), null);

        Event saved = service.record(e, null, "corr-4").orElseThrow();

        assertThat(saved.getAttackType()).isEqualTo("none");
        assertThat(saved.getRiskLevel()).isEqualTo("low");
    }

    @Test
    void theServiceOffersNoUpdateOrDeleteOperation() {
        List<String> names = java.util.Arrays.stream(EventService.class.getDeclaredMethods())
                .filter(m -> java.lang.reflect.Modifier.isPublic(m.getModifiers()))
                .map(java.lang.reflect.Method::getName).toList();

        assertThat(names).containsExactly("record");
    }
}
