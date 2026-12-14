package ma.agentshield.integration;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import ma.agentshield.auditlog.AuditLogService;
import ma.agentshield.events.SecretMasker;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.server.ResponseStatusException;

/**
 * Connexion du compte Google de l'agent depuis Parametres > Integrations (OAuth 2.0, code d'autorisation + PKCE + state).
 *
 * <p>ADMIN uniquement : l'agent utilise UN compte Google pour toute l'instance (expediteur, liste d'envoi, dossier Drive
 * restreint sont des reglages serveur). Le connecter ou le changer modifie ce que l'agent peut lire et envoyer pour tous les
 * utilisateurs : c'est une action d'administration, tracee dans le journal d'audit.
 *
 * <p>Le backend ne voit jamais le refresh token : le service IA garde le {@code code_verifier} et le {@code state}, echange
 * le code et chiffre le jeton. Seuls l'URL d'autorisation Google et l'etat du compte (adresse, date) transitent ici.
 */
@RestController
public class GoogleAccountController {

    static final String GOOGLE_AUTH_PREFIX = "https://accounts.google.com/o/oauth2/v2/auth?";
    private static final String SAFE_EMAIL = "[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}";
    private static final String SAFE_ACTOR = "[A-Za-z0-9._@+-]{1,100}";

    private final RestClient ai;
    private final SecretMasker masker;
    private AuditLogService audit;

    public GoogleAccountController(AiServiceProperties properties, SecretMasker masker) {
        var factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(3000);
        factory.setReadTimeout(20000); // echange du code + lecture du profil : deux appels Google
        this.ai = RestClient.builder().baseUrl(properties.baseUrl()).requestFactory(factory)
                .defaultHeader("X-AI-Service-Key", properties.serviceKey()).build();
        this.masker = masker;
    }

    @Autowired(required = false)
    void setAudit(AuditLogService audit) {
        this.audit = audit;
    }

    public record CallbackRequest(@NotBlank @Size(min = 16, max = 200) String state, @Size(max = 2048) String code,
            @Size(max = 200) String error) {
    }

    /** Demarre la connexion : renvoie l'URL de consentement Google (le navigateur y est redirige). */
    @PostMapping("/api/system/integrations/google/authorize")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> authorize(Authentication authentication, HttpServletRequest request) {
        // Origine fixee par le navigateur (non modifiable par un script) ; le service IA la compare a sa liste blanche.
        String origin = request.getHeader("Origin");
        if (origin == null || !origin.matches("https?://[A-Za-z0-9.-]{1,100}(:\\d{1,5})?")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Origine de la requete absente ou invalide.");
        }
        JsonNode data = post("/internal/integrations/google/authorize",
                Map.of("actor", actor(authentication), "origin", origin));
        String url = data.path("authorizationUrl").asText("");
        if (!url.startsWith(GOOGLE_AUTH_PREFIX) || url.length() > 4000) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "URL d'autorisation inattendue.");
        }
        record("GOOGLE_ACCOUNT_CONNECT_STARTED", "SUCCESS", authentication, Map.of());
        return Map.of("authorizationUrl", url);
    }

    /** Termine la connexion : la page de retour transmet code et state (session + CSRF, meme administrateur). */
    @PostMapping("/api/system/integrations/google/callback")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> callback(Authentication authentication, @Valid @RequestBody CallbackRequest body) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("actor", actor(authentication));
        payload.put("state", body.state());
        payload.put("code", body.code());
        payload.put("error", body.error() == null ? null : body.error().replaceAll("[^a-z_]", ""));
        try {
            Map<String, Object> account = accountView(post("/internal/integrations/google/callback", payload).path("account"), masker);
            record("GOOGLE_ACCOUNT_CONNECTED", "SUCCESS", authentication,
                    Map.of("email", String.valueOf(account.get("email")), "scopes", account.get("scopes")));
            return Map.of("account", account);
        } catch (ResponseStatusException ex) {
            record("GOOGLE_ACCOUNT_CONNECTED", "FAILURE", authentication,
                    Map.of("reason", ex.getReason() == null ? "" : ex.getReason()));
            throw ex;
        }
    }

    public record DriveFolderRequest(@NotBlank @Pattern(regexp = FOLDER_ID) String folderId) {
    }

    /**
     * Choisit le dossier Drive autorise de l'agent. Le service IA verifie qu'il s'agit d'un dossier accessible avec le compte
     * connecte avant de l'enregistrer ; la restriction n'est jamais levee par cette operation.
     */
    @PostMapping("/api/system/integrations/google/drive-folder")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> driveFolder(Authentication authentication, @Valid @RequestBody DriveFolderRequest body) {
        try {
            Map<String, Object> folder = driveFolderView(post("/internal/integrations/google/drive-folder",
                    Map.of("actor", actor(authentication), "folderId", body.folderId())).path("driveFolder"), masker);
            record("GOOGLE_DRIVE_FOLDER_CHANGED", "SUCCESS", authentication, Map.of("folderId", String.valueOf(folder.get("folderId"))));
            return Map.of("driveFolder", folder);
        } catch (ResponseStatusException ex) {
            record("GOOGLE_DRIVE_FOLDER_CHANGED", "FAILURE", authentication,
                    Map.of("reason", ex.getReason() == null ? "" : ex.getReason()));
            throw ex;
        }
    }

    /** Deconnecte le compte Google de l'agent ; aucun repli silencieux vers token.json (nouvelle connexion explicite requise). */
    @PostMapping("/api/system/integrations/google/disconnect")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> disconnect(Authentication authentication) {
        Map<String, Object> account = accountView(post("/internal/integrations/google/disconnect",
                Map.of("actor", actor(authentication))).path("account"), masker);
        record("GOOGLE_ACCOUNT_DISCONNECTED", "SUCCESS", authentication, Map.of("fallback", String.valueOf(account.get("source"))));
        return Map.of("account", account);
    }

    private static String actor(Authentication authentication) {
        String name = authentication.getName();
        if (name == null || !name.matches(SAFE_ACTOR)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Identifiant de session non pris en charge.");
        }
        return name;
    }

    private void record(String action, String outcome, Authentication authentication, Map<String, ?> details) {
        if (audit != null) {
            audit.record(AuditLogService.Entry.of(authentication.getName(), action, outcome)
                    .resource("integration", "google").details(details));
        }
    }

    private JsonNode post(String path, Object body) {
        try {
            JsonNode result = ai.post().uri(path).contentType(MediaType.APPLICATION_JSON).body(body).retrieve().body(JsonNode.class);
            if (result == null || !result.isObject()) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Service IA indisponible.");
            }
            return result;
        } catch (RestClientResponseException ex) {
            int code = ex.getStatusCode().value();
            HttpStatus status = code == 409 ? HttpStatus.CONFLICT : code == 422 ? HttpStatus.BAD_REQUEST
                    : code == 503 ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_GATEWAY;
            throw new ResponseStatusException(status, upstreamMessage(ex));
        } catch (RestClientException ex) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Service IA indisponible.");
        }
    }

    /** Message sur (deja sans secret cote service IA), masque et borne ; jamais la liste de validation brute. */
    private String upstreamMessage(RestClientResponseException ex) {
        try {
            JsonNode body = new com.fasterxml.jackson.databind.ObjectMapper().readTree(ex.getResponseBodyAsString());
            JsonNode detail = body.path("detail");
            String message = detail.isTextual() ? detail.asText() : "Requete refusee par le service IA.";
            message = masker.mask(message);
            return message.length() > 240 ? message.substring(0, 240) : message;
        } catch (Exception parse) {
            return "Requete refusee par le service IA.";
        }
    }

    private static final Set<String> SOURCES = Set.of("ui", "file", "legacy", "disconnected", "none");

    /** Liste blanche des champs du compte : aucune valeur de jeton, adresse validee. */
    static Map<String, Object> accountView(JsonNode a, SecretMasker masker) {
        Map<String, Object> account = new LinkedHashMap<>();
        String source = a.path("source").asText("none");
        account.put("source", SOURCES.contains(source) ? source : "none");
        String email = a.path("email").asText("");
        account.put("email", email.matches(SAFE_EMAIL) ? email : null);
        String at = a.path("connectedAt").asText("");
        account.put("connectedAt", at.matches("[0-9T:+.Z-]{10,40}") ? at : null);
        String by = a.path("connectedBy").asText("");
        account.put("connectedBy", by.matches(SAFE_ACTOR) ? by : null);
        List<String> scopes = new java.util.ArrayList<>();
        a.path("scopes").forEach(s -> { if (s.asText("").matches("[a-z.]{1,60}")) scopes.add(s.asText()); });
        account.put("scopes", scopes);
        account.put("connectable", a.path("connectable").asBoolean(false));
        account.put("reason", a.hasNonNull("reason") ? masker.mask(a.path("reason").asText()) : null);
        account.put("error", a.hasNonNull("error") ? masker.mask(a.path("error").asText()) : null);
        String gone = a.path("disconnectedAt").asText("");
        account.put("disconnectedAt", gone.matches("[0-9T:+.Z-]{10,40}") ? gone : null);
        String goneBy = a.path("disconnectedBy").asText("");
        account.put("disconnectedBy", goneBy.matches(SAFE_ACTOR) ? goneBy : null);
        account.put("labFallback", a.path("labFallback").asBoolean(false));
        return account;
    }

    private static final Set<String> FOLDER_SOURCES = Set.of("admin", "env", "none");
    static final String FOLDER_ID = "[A-Za-z0-9_-]{10,128}";

    /** Dossier Drive autorise : liste blanche des champs ; le nom (donnee Google externe) est masque et borne. */
    static Map<String, Object> driveFolderView(JsonNode f, SecretMasker masker) {
        Map<String, Object> folder = new LinkedHashMap<>();
        folder.put("configured", f.path("configured").asBoolean(false));
        String source = f.path("source").asText("none");
        folder.put("source", FOLDER_SOURCES.contains(source) ? source : "none");
        String id = f.path("folderId").asText("");
        folder.put("folderId", id.matches(FOLDER_ID) ? id : null);
        String name = f.path("name").asText("");
        folder.put("name", name.isBlank() ? null : masker.mask(name.length() > 120 ? name.substring(0, 120) : name));
        folder.put("accessible", f.path("accessible").isBoolean() ? f.path("accessible").asBoolean() : null);
        String reason = f.path("reason").asText("");
        folder.put("reason", reason.isBlank() ? null : masker.mask(reason.length() > 200 ? reason.substring(0, 200) : reason));
        return folder;
    }
}
