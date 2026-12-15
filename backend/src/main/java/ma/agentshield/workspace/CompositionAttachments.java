package ma.agentshield.workspace;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pieces jointes REELLES d'un brouillon d'e-mail (fichiers du dossier Drive autorise). Le backend ne fait jamais confiance a la
 * reference renvoyee : chaque champ est revalide (identifiant, nom sans chemin, type autorise, taille, empreintes) avant d'etre
 * stocke dans la composition et transmis a l'envoi. Le service IA revérifie l'empreinte au moment de l'envoi.
 */
final class CompositionAttachments {

    static final Pattern FILE_ID = Pattern.compile("^[A-Za-z0-9_-]{10,128}$");
    static final int MAX = 5;
    static final long MAX_BYTES = 5L * 1024 * 1024;

    private static final Pattern MD5 = Pattern.compile("^[0-9a-f]{32}$");
    private static final Pattern SHA256 = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern VERSION = Pattern.compile("^[0-9]{1,20}$");
    private static final Pattern DATE = Pattern.compile("^[0-9T:.\\-+Z]{10,40}$");
    private static final String DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
    private static final String XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
    private static final String PPTX = "application/vnd.openxmlformats-officedocument.presentationml.presentation";
    static final Set<String> MIME = Set.of("application/pdf", DOCX, XLSX, PPTX, "text/plain", "text/markdown", "text/csv");
    private static final Set<String> NATIVE = Set.of("application/vnd.google-apps.document",
            "application/vnd.google-apps.spreadsheet", "application/vnd.google-apps.presentation");
    private static final Set<String> CANDIDATE_MIME = union(MIME, NATIVE);
    private static final Set<String> STATUS = Set.of("resolved", "ambiguous", "not_found", "unavailable", "rejected");

    private CompositionAttachments() {}

    private static Set<String> union(Set<String> a, Set<String> b) {
        java.util.HashSet<String> out = new java.util.HashSet<>(a); out.addAll(b); return Set.copyOf(out);
    }

    /** Liste validee (au plus {@link #MAX}) ; toute entree incoherente est ecartee, jamais corrigee. */
    static ArrayNode validList(JsonNode raw, ObjectMapper json) {
        ArrayNode out = json.createArrayNode();
        if (raw == null || !raw.isArray()) return out;
        for (JsonNode f : raw) {
            ObjectNode ok = valid(f, json);
            if (ok != null && out.size() < MAX) out.add(ok);
        }
        return out;
    }

    /** Reference exacte d'un fichier, ou {@code null} si un seul champ est invalide. */
    static ObjectNode valid(JsonNode f, ObjectMapper json) {
        if (f == null || !f.isObject()) return null;
        String id = f.path("file_id").asText("");
        String name = f.path("name").asText("");
        String mime = f.path("mime_type").asText("");
        String sha = f.path("sha256").asText("");
        if (!FILE_ID.matcher(id).matches() || !MIME.contains(mime) || !SHA256.matcher(sha).matches()) return null;
        if (name.isBlank() || name.length() > 120 || name.contains("/") || name.contains("\\") || name.chars().anyMatch(Character::isISOControl)) return null;
        if (!f.path("size_bytes").canConvertToLong()) return null;
        long size = f.path("size_bytes").asLong();
        if (size < 1 || size > MAX_BYTES) return null;
        ObjectNode out = json.createObjectNode();
        out.put("file_id", id).put("name", name).put("mime_type", mime).put("size_bytes", size).put("sha256", sha);
        String exportFrom = f.path("export_from").asText("");
        if (!exportFrom.isEmpty()) {
            String version = f.path("version").asText("");
            if (!NATIVE.contains(exportFrom) || !VERSION.matcher(version).matches()) return null;
            out.put("export_from", exportFrom).put("version", version);
        } else {
            String md5 = f.path("md5").asText("");
            if (!MD5.matcher(md5).matches()) return null;
            out.put("md5", md5);
            String version = f.path("version").asText("");
            if (!version.isEmpty() && VERSION.matcher(version).matches()) out.put("version", version);
        }
        return out;
    }

    /** Statut de resolution expose au navigateur : statut connu, raison bornee, candidats filtres. */
    static JsonNode publicStatus(JsonNode raw, ObjectMapper json) {
        if (raw == null || !raw.isObject() || !STATUS.contains(raw.path("status").asText())) return null;
        ObjectNode out = json.createObjectNode();
        out.put("status", raw.path("status").asText());
        if (raw.path("reason").isTextual()) out.put("reason", clip(raw.path("reason").asText(), 300));
        ArrayNode c = publicCandidates(raw.path("candidates"), json);
        if (!c.isEmpty()) out.set("candidates", c);
        return out;
    }

    static ArrayNode publicCandidates(JsonNode raw, ObjectMapper json) {
        ArrayNode out = json.createArrayNode();
        if (raw == null || !raw.isArray()) return out;
        for (JsonNode c : raw) {
            String id = c.path("fileId").asText("");
            String mime = c.path("mimeType").asText("");
            if (!FILE_ID.matcher(id).matches() || !CANDIDATE_MIME.contains(mime) || out.size() >= 10) continue;
            ObjectNode o = json.createObjectNode();
            o.put("fileId", id).put("name", clip(c.path("name").asText(""), 120)).put("mimeType", mime);
            String modified = c.path("modifiedTime").asText("");
            if (DATE.matcher(modified).matches()) o.put("modifiedTime", modified);
            out.add(o);
        }
        return out;
    }

    /** Analyse du contenu (jamais le contenu) : decision, niveau, categories sensibles connues. */
    static ObjectNode publicAnalysis(JsonNode raw, ObjectMapper json) {
        ObjectNode out = json.createObjectNode();
        if (raw == null || !raw.isObject()) return out;
        String decision = raw.path("decision").asText("");
        if (Set.of("ALLOW", "CONFIRM", "BLOCK").contains(decision)) out.put("decision", decision);
        String risk = raw.path("riskLevel").asText("");
        if (Set.of("low", "medium", "high").contains(risk)) out.put("riskLevel", risk);
        ArrayNode cats = json.createArrayNode();
        for (JsonNode k : raw.path("sensitiveCategories")) if (k.isTextual() && k.asText().matches("^[a-z_]{2,40}$") && cats.size() < 10) cats.add(k.asText());
        out.set("sensitiveCategories", cats);
        if (raw.path("characters").canConvertToInt()) out.put("characters", Math.max(0, raw.path("characters").asInt()));
        return out;
    }

    static String clip(String s, int max) {
        if (s == null) return "";
        String clean = s.replaceAll("\\p{Cntrl}", " ").strip();
        return clean.length() <= max ? clean : clean.substring(0, max - 1) + "…";
    }
}
