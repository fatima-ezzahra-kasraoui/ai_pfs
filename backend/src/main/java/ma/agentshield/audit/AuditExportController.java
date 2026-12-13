package ma.agentshield.audit;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import ma.agentshield.events.SecretMasker;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * AS-S4-028 : export CSV des evenements filtres, reserve a ADMIN. Memes filtres que GET /api/audit/events. Chaque cellule
 * est masquee (NF01) puis neutralisee contre l'injection de formules ; 10 000 lignes au plus.
 */
@RestController
public class AuditExportController {

    static final int MAX_ROWS = 10_000;
    private static final String[] HEADER = {"id", "timestamp", "actor", "action", "module", "decision", "result", "reference"};

    private final JdbcTemplate db;
    private final SecretMasker masker;

    public AuditExportController(JdbcTemplate db, SecretMasker masker) {
        this.db = db;
        this.masker = masker;
    }

    @GetMapping("/api/audit/events/export")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<byte[]> export(@RequestParam(defaultValue = "") String search,
            @RequestParam(defaultValue = "") String module, @RequestParam(defaultValue = "") String decision) {
        if (search.length() > 200) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Filtres invalides.");
        }
        String sql = "SELECT id::text AS id, to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS timestamp,"
                + " 'Non renseigne' AS actor, attack_type AS action, module, decision, risk_level AS result,"
                + " coalesce(correlation_id, simulation_id::text, id::text) AS reference"
                + " FROM events WHERE (? = '' OR module = ?) AND (? = '' OR decision = ?)"
                + " AND (? = '' OR strpos(lower(concat_ws(' ', id::text, attack_type, correlation_id, simulation_id::text)), lower(?)) > 0)"
                + " ORDER BY occurred_at DESC, id LIMIT ?";
        List<Map<String, Object>> rows = db.queryForList(sql, module, module, decision, decision, search, search, MAX_ROWS);

        StringBuilder csv = new StringBuilder(CsvSanitizer.row(HEADER));
        for (Map<String, Object> r : rows) {
            String[] cells = new String[HEADER.length];
            for (int i = 0; i < HEADER.length; i++) {
                Object v = r.get(HEADER[i]);
                cells[i] = masker.mask(v == null ? "" : v.toString());
            }
            csv.append(CsvSanitizer.row(cells));
        }
        return ResponseEntity.ok()
                .contentType(new MediaType("text", "csv", StandardCharsets.UTF_8))
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"audit-events.csv\"")
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(csv.toString().getBytes(StandardCharsets.UTF_8));
    }
}
