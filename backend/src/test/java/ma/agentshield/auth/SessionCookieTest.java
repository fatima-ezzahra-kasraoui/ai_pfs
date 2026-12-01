package ma.agentshield.auth;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import ma.agentshield.support.PostgresTestConfig;
import ma.agentshield.support.TestCredentials;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;

/** Avec un vrai Tomcat : le cookie de session est HttpOnly et SameSite=Strict (MockMvc ne l'emet pas). */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(PostgresTestConfig.class)
@ActiveProfiles("test")
class SessionCookieTest {

    @Autowired
    private TestRestTemplate rest;

    @Autowired
    private UserAccountRepository users;

    @Autowired
    private PasswordEncoder encoder;

    @Test
    void sessionCookieIsHttpOnlyAndSameSiteStrict() {
        String pwd = TestCredentials.random();
        users.save(new UserAccount("cookie-user", encoder.encode(pwd), Role.ADMIN, null));

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        String json = "{\"username\":\"cookie-user\",\"password\":\"" + pwd + "\"}";
        ResponseEntity<String> response = rest.postForEntity("/api/auth/login", new HttpEntity<>(json, headers), String.class);

        assertThat(response.getStatusCode().is2xxSuccessful()).isTrue();
        List<String> cookies = response.getHeaders().get(HttpHeaders.SET_COOKIE);
        assertThat(cookies).isNotNull();
        // Deux cookies : la session (inaccessible a JavaScript) et le jeton CSRF (lisible par le frontend, AS-S3-010).
        String session = cookies.stream().filter(c -> c.startsWith("AGENTSHIELD_SESSION=")).findFirst().orElseThrow();
        assertThat(session).contains("HttpOnly").contains("SameSite=Strict");
        String xsrf = cookies.stream().filter(c -> c.startsWith("XSRF-TOKEN=")).findFirst().orElseThrow();
        assertThat(xsrf).contains("SameSite=Strict").doesNotContain("HttpOnly");
    }
}
