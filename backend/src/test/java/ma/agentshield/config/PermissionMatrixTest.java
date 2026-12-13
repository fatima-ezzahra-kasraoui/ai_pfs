package ma.agentshield.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import ma.agentshield.integration.AiServiceClient;
import ma.agentshield.support.PostgresTestConfig;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import org.yaml.snakeyaml.Yaml;

/**
 * AS-S3-015 : matrice trois roles x endpoints GENEREE a partir de l'extension {@code x-roles} du contrat
 * (docs/contract/openapi-public.yaml). Sans session : 401 ; role absent de la liste : 403 ; role present : ni 401 ni 403.
 * Un endpoint ajoute au code sans @PreAuthorize fait echouer {@link #everySensitiveHandlerDeclaresItsRoles()}.
 */
@SpringBootTest
@Import(PostgresTestConfig.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PermissionMatrixTest {

    private static final List<String> ROLES = List.of("ANALYST", "APPROVER", "ADMIN");
    private static final String SAMPLE_ID = UUID.randomUUID().toString();

    @Autowired
    private MockMvc mvc;
    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping handlerMapping;
    @MockitoBean
    private AiServiceClient aiClient;

    record Operation(String method, String path, List<String> roles) {
        String concretePath() {
            return path.replaceAll("\\{[^}]+}", SAMPLE_ID);
        }
    }

    @SuppressWarnings("unchecked")
    private static List<Operation> contractOperations() throws IOException {
        Path file = Path.of("..", "docs", "contract", "openapi-public.yaml");
        try (InputStream in = Files.newInputStream(file)) {
            Map<String, Object> doc = new Yaml().load(in);
            List<Operation> out = new ArrayList<>();
            ((Map<String, Map<String, Object>>) doc.get("paths")).forEach((path, ops) -> ops.forEach((method, op) -> {
                if (List.of("get", "post", "put", "delete", "patch").contains(method)) {
                    List<String> roles = (List<String>) ((Map<String, Object>) op).get("x-roles");
                    out.add(new Operation(method.toUpperCase(), path, roles));
                }
            }));
            return out;
        }
    }

    private MockHttpServletRequestBuilder request(Operation op) {
        MockHttpServletRequestBuilder builder = MockMvcRequestBuilders.request(HttpMethod.valueOf(op.method()), op.concretePath());
        if (!op.method().equals("GET")) {
            builder.with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{}");
        }
        return builder;
    }

    @Test
    void theMatrixIsReadFromTheContractAndCoversEveryProtectedOperation() throws IOException {
        List<Operation> protectedOps = contractOperations().stream().filter(o -> !o.roles().isEmpty()).toList();
        assertThat(protectedOps).hasSizeGreaterThanOrEqualTo(15);
        assertThat(protectedOps).extracting(Operation::path).contains("/api/approvals", "/api/approvals/{id}/approve",
                "/api/audit/events", "/api/simulations/run");
    }

    @Test
    void anonymousRequestsAreRefusedWith401OnEveryProtectedOperation() throws Exception {
        for (Operation op : contractOperations()) {
            if (op.roles().isEmpty()) {
                continue;
            }
            int status = mvc.perform(request(op)).andReturn().getResponse().getStatus();
            assertThat(status).as("sans session : %s %s", op.method(), op.path()).isEqualTo(401);
        }
    }

    @Test
    void eachRoleGets403WhenItIsNotListedAndNeverA401Or403WhenItIs() throws Exception {
        for (Operation op : contractOperations()) {
            if (op.roles().isEmpty()) {
                continue;
            }
            if ("/api/auth/me".equals(op.path())) {
                continue; // repond 401 si le compte n'existe pas en base : couvert par AuthControllerTest
            }
            for (String role : ROLES) {
                int status = mvc.perform(request(op).with(user("u-" + role).roles(role))).andReturn().getResponse().getStatus();
                if (op.roles().contains(role)) {
                    assertThat(status).as("%s autorise sur %s %s", role, op.method(), op.path()).isNotIn(401, 403);
                } else {
                    assertThat(status).as("%s interdit sur %s %s", role, op.method(), op.path()).isEqualTo(403);
                }
            }
        }
    }

    @Test
    void anAnalystTryingToApproveOrRejectGets403AndNothingIsExecuted() throws Exception {
        for (String action : List.of("approve", "reject")) {
            int status = mvc.perform(MockMvcRequestBuilders.post("/api/approvals/" + SAMPLE_ID + "/" + action)
                            .with(csrf()).with(user("analyste").roles("ANALYST")).contentType(MediaType.APPLICATION_JSON)
                            .content("{\"parametersHash\":\"" + "a".repeat(64) + "\"}"))
                    .andReturn().getResponse().getStatus();
            assertThat(status).isEqualTo(403);
        }
        verify(aiClient, never()).resumeApproval(anyString(), anyString(), any(), any());
    }

    @Test
    void everySensitiveHandlerDeclaresItsRoles() {
        // Hors perimetre du contrat public : login (public), logout/me (toute session), espace de travail (AS-S3 a decider).
        List<String> exempt = List.of("/api/auth/login", "/api/auth/logout", "/api/auth/me", "/api/workspace");
        List<String> missing = new ArrayList<>();
        for (Map.Entry<RequestMappingInfo, HandlerMethod> entry : handlerMapping.getHandlerMethods().entrySet()) {
            HandlerMethod handler = entry.getValue();
            if (!handler.getBeanType().getPackageName().startsWith("ma.agentshield")) {
                continue;
            }
            for (String pattern : entry.getKey().getPathPatternsCondition().getPatternValues()) {
                if (!pattern.startsWith("/api/") || exempt.stream().anyMatch(pattern::startsWith)) {
                    continue;
                }
                boolean annotated = handler.hasMethodAnnotation(PreAuthorize.class)
                        || handler.getBeanType().isAnnotationPresent(PreAuthorize.class);
                if (!annotated) {
                    missing.add(pattern + " -> " + handler.getBeanType().getSimpleName() + "." + handler.getMethod().getName());
                }
            }
        }
        assertThat(missing).as("endpoints /api sans @PreAuthorize").isEmpty();
    }
}
