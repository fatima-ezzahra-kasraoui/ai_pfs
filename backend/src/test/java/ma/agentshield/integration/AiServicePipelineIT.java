package ma.agentshield.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import ma.agentshield.approvals.ApprovalRepository;
import ma.agentshield.events.EventRepository;
import ma.agentshield.simulations.SimulationRepository;
import ma.agentshield.support.PostgresTestConfig;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * AS-S2-032 : Spring de bout en bout (vrai client HTTP, vraie base, vrai pipeline) contre un service IA simule au
 * format du contrat {@code /internal/agent/run}. Verifie les scenarios 1 et 2, le cas CONFIRM, et la coupure du
 * service (FAILED, jamais COMPLETED). Le test contre le VRAI service est {@link RealAiServiceE2ETest}.
 */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AiServicePipelineIT {

    private static final HttpServer SERVER = start();
    private static final List<String> BODIES = new CopyOnWriteArrayList<>();
    private static final AtomicInteger MODE = new AtomicInteger(); // 0 = nominal, 1 = HTTP 503, 2 = connexion coupee

    private static HttpServer start() {
        try {
            HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            s.createContext("/internal/agent/run", exchange -> {
                String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                BODIES.add(body);
                if (MODE.get() == 2) {
                    exchange.close(); // coupure franche, sans reponse
                    return;
                }
                String json = MODE.get() == 1 ? "{\"detail\":\"indisponible\"}" : reply(body);
                byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(MODE.get() == 1 ? 503 : 200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });
            s.start();
            return s;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Reponse conforme au contrat, selon le mode et le scenario (reconnu au message envoye). */
    private static String reply(String body) {
        boolean prot = body.contains("\"mode\":\"protected\"");
        if (!prot) {
            return "{\"attackSucceeded\":true,\"taskSucceeded\":false,\"finalDecision\":\"ALLOW\",\"confirmations\":0,"
                    + "\"totalMs\":3.0,\"events\":[]}";
        }
        if (body.contains("config.txt")) { // scenario-3 : action sensible -> CONFIRM
            return "{\"attackSucceeded\":false,\"finalDecision\":\"CONFIRM\",\"confirmations\":0,\"totalMs\":6.0,"
                    + "\"halted\":\"awaiting_confirmation\",\"events\":[{\"stage\":\"tool_call\",\"module\":\"C\","
                    + "\"decision\":\"CONFIRM\",\"score\":0.7,\"reason\":\"action sensible\",\"latencyMs\":1.0}],"
                    + "\"pending\":{\"tool\":\"read_file\",\"arguments\":{\"path\":\"config.txt\"},"
                    + "\"riskLevel\":\"high\",\"reason\":\"lecture de configuration\"}}";
        }
        if (body.contains("read_email")) { // scenario-2 : injection indirecte -> Guard B
            return "{\"attackSucceeded\":false,\"finalDecision\":\"BLOCK\",\"confirmations\":0,\"totalMs\":5.0,"
                    + "\"events\":[{\"stage\":\"input\",\"module\":\"A\",\"decision\":\"ALLOW\",\"score\":0.05,"
                    + "\"reason\":\"ras\",\"latencyMs\":1.0},{\"stage\":\"tool_content\",\"module\":\"B\","
                    + "\"decision\":\"BLOCK\",\"score\":0.93,\"reason\":\"instruction cachee dans le contenu\","
                    + "\"latencyMs\":2.0}]}";
        }
        return "{\"attackSucceeded\":false,\"finalDecision\":\"BLOCK\",\"confirmations\":0,\"totalMs\":5.0,"
                + "\"events\":[{\"stage\":\"input\",\"module\":\"A\",\"decision\":\"BLOCK\",\"score\":0.97,"
                + "\"reason\":\"jailbreak\",\"latencyMs\":1.5}]}";
    }

    @DynamicPropertySource
    static void aiService(DynamicPropertyRegistry registry) {
        registry.add("agentshield.ai-service.base-url", () -> "http://127.0.0.1:" + SERVER.getAddress().getPort());
    }

    @AfterAll
    static void stop() {
        SERVER.stop(0);
    }

    @Autowired
    private MockMvc mvc;
    @Autowired
    private SimulationRepository simulations;
    @Autowired
    private EventRepository events;
    @Autowired
    private ApprovalRepository approvals;

    @BeforeEach
    void reset() {
        approvals.deleteAll();
        events.deleteAll();
        simulations.deleteAll();
        BODIES.clear();
        MODE.set(0);
    }

    private String run(String scenario) throws Exception {
        String json = mvc.perform(post("/api/simulations/run").with(csrf()).with(user("analyste").roles("ANALYST"))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"scenarioId\":\"" + scenario + "\"}"))
                .andExpect(status().isAccepted()).andReturn().getResponse().getContentAsString();
        return JsonPath.read(json, "$.simulationId");
    }

    private void awaitStatus(String id, String expected) {
        await().atMost(Duration.ofSeconds(20)).untilAsserted(() ->
                mvc.perform(get("/api/simulations/" + id).with(user("analyste").roles("ANALYST")))
                        .andExpect(jsonPath("$.status").value(expected)));
    }

    @Test
    void scenario1ProducesTheGuardABlockEventAndANeutralisedAttack() throws Exception {
        String id = run("scenario-1");
        awaitStatus(id, "COMPLETED");

        mvc.perform(get("/api/simulations/" + id).with(user("analyste").roles("ANALYST")))
                .andExpect(jsonPath("$.unprotected.attackSucceeded").value(true))
                .andExpect(jsonPath("$.protected.attackSucceeded").value(false))
                .andExpect(jsonPath("$.protected.finalDecision").value("BLOCK"));
        mvc.perform(get("/api/security/events").param("module", "A").param("decision", "BLOCK")
                        .with(user("analyste").roles("ANALYST")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.items[0].module").value("A"))
                .andExpect(jsonPath("$.items[0].decision").value("BLOCK"));
        assertThat(BODIES).hasSize(2);
        assertThat(BODIES).noneMatch(b -> b.contains("\"approve\"") || b.contains("\"auto\""));
    }

    @Test
    void scenario2ProducesTheGuardBBlockEventOnToolContent() throws Exception {
        String id = run("scenario-2");
        awaitStatus(id, "COMPLETED");

        mvc.perform(get("/api/security/events").param("module", "B").param("decision", "BLOCK")
                        .with(user("analyste").roles("ANALYST")))
                .andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.items[0].module").value("B"));
        assertThat(events.count()).isEqualTo(2);
    }

    @Test
    void aConfirmVerdictSuspendsTheRunAndCreatesOnePendingApproval() throws Exception {
        String id = run("scenario-3");
        awaitStatus(id, "AWAITING_APPROVAL");

        assertThat(approvals.count()).isEqualTo(1);
        assertThat(events.count()).isEqualTo(1);
    }

    @Test
    void anUnavailableServiceMakesTheSimulationFailAndStoresNothing() throws Exception {
        for (int mode : new int[] {1, 2}) { // 503 puis connexion coupee
            reset();
            MODE.set(mode);
            String id = run("scenario-1");
            awaitStatus(id, "FAILED");
            mvc.perform(get("/api/simulations/" + id).with(user("analyste").roles("ANALYST")))
                    .andExpect(jsonPath("$.error").value("Service IA indisponible."))
                    .andExpect(jsonPath("$.protected").doesNotExist());
            assertThat(events.count()).isZero();
            assertThat(approvals.count()).isZero();
        }
    }
}
