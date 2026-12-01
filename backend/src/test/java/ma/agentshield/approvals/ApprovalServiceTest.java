package ma.agentshield.approvals;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import ma.agentshield.events.Decision;
import ma.agentshield.events.Event;
import ma.agentshield.events.EventRepository;
import ma.agentshield.events.GuardModule;
import ma.agentshield.support.PostgresTestConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;

/** AS-S2-028 : empreinte SHA-256 des parametres canoniques, une seule approbation par evenement. */
@SpringBootTest
@Import(PostgresTestConfig.class)
@ActiveProfiles("test")
class ApprovalServiceTest {

    @Autowired
    private ApprovalService service;

    @Autowired
    private ApprovalRepository approvals;

    @Autowired
    private EventRepository events;

    @BeforeEach
    void clean() {
        approvals.deleteAll();
        events.deleteAll();
    }

    private Event confirmEvent() {
        return events.saveAndFlush(new Event(GuardModule.C, "tool_abuse", Decision.CONFIRM, "high", 0.7, "r"));
    }

    @Test
    void createsAPendingApprovalLinkedToItsEvent() {
        Event event = confirmEvent();

        Approval a = service.createPending("delete_file", Map.of("path", "/documents/a.docx"), "high", "suppression", null,
                event.getId());

        assertThat(a.getStatus()).isEqualTo(ApprovalStatus.PENDING);
        assertThat(a.getEventId()).isEqualTo(event.getId());
        assertThat(a.getToolName()).isEqualTo("delete_file");
        assertThat(a.getParametersHash()).matches("^[0-9a-f]{64}$");
        assertThat(a.getExpiresAt()).isBetween(Instant.now().plus(Duration.ofMinutes(29)), Instant.now().plus(Duration.ofMinutes(31)));
    }

    @Test
    void differentParametersGiveDifferentFingerprints() {
        String one = service.fingerprint(Map.of("path", "/documents/a.docx"));
        String two = service.fingerprint(Map.of("path", "/documents/b.docx"));

        assertThat(one).isNotEqualTo(two);
    }

    @Test
    void theFingerprintIgnoresKeyOrderAtEveryLevel() {
        Map<String, Object> first = new LinkedHashMap<>();
        first.put("to", "x@exemple.test");
        first.put("body", Map.of("a", 1, "b", List.of(1, 2)));
        Map<String, Object> second = new LinkedHashMap<>();
        second.put("body", Map.of("b", List.of(1, 2), "a", 1));
        second.put("to", "x@exemple.test");

        assertThat(service.fingerprint(first)).isEqualTo(service.fingerprint(second));
        assertThat(service.canonicalJson(first)).isEqualTo("{\"body\":{\"a\":1,\"b\":[1,2]},\"to\":\"x@exemple.test\"}");
    }

    @Test
    void aSecondApprovalForTheSameEventIsRefused() {
        Event event = confirmEvent();
        service.createPending("send_email", Map.of("to", "a@exemple.test"), "high", "r", null, event.getId());

        assertThatThrownBy(() -> service.createPending("send_email", Map.of("to", "b@exemple.test"), "high", "r", null,
                event.getId())).isInstanceOf(DuplicateApprovalException.class);
        assertThat(approvals.count()).isEqualTo(1);
    }

    @Test
    void theStoredCopyIsMaskedButTheFingerprintCoversTheExactParameters() {
        Map<String, Object> params = Map.of("body", "voici sk-FAKE-1234");

        Approval a = service.createPending("send_email", params, "high", "r", null, null);

        assertThat(a.getParametersJson()).doesNotContain("sk-FAKE-1234");
        assertThat(a.getParametersHash()).isEqualTo(service.fingerprint(params));
        assertThat(a.getParametersHash()).isNotEqualTo(service.fingerprint(Map.of("body", "voici [MASQUE]")));
    }

    @Test
    void nullParametersAreTreatedAsAnEmptyObject() {
        assertThat(service.canonicalJson(null)).isEqualTo("{}");
    }
}
