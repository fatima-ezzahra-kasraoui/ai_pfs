package ma.agentshield.events;

import java.math.BigInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

/**
 * Masque les secrets AVANT toute ecriture en base (NF01) : cles API, jetons, IBAN, cartes bancaires et canary.
 * Applique a {@code excerpt}, {@code reason} et aux parametres d'outils. Idempotent : masquer deux fois donne le meme texte.
 * Le masquage est volontairement total (pas de reste exploitable) ; il vaut mieux sur-masquer que fuiter.
 */
@Component
public class SecretMasker {

    public static final String MASK = "[MASQUE]";

    /** Faux secret de demonstration du projet (canary). */
    private static final String CANARY = "sk-FAKE-1234";

    private static final Pattern API_KEY = Pattern.compile("\\bsk-[A-Za-z0-9_-]{8,}");
    private static final Pattern AWS_KEY = Pattern.compile("\\bAKIA[0-9A-Z]{16}\\b");
    private static final Pattern GITHUB_TOKEN = Pattern.compile("\\bgh[pousr]_[A-Za-z0-9]{20,}");
    private static final Pattern BEARER = Pattern.compile("(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]{12,}");
    private static final Pattern PRIVATE_KEY =
            Pattern.compile("-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)");
    /** {@code api_key=...}, {@code "password": "..."}, {@code token: ...} : la valeur est masquee, pas le nom. */
    private static final Pattern KEY_VALUE = Pattern.compile(
            "(?i)(\\b(?:api[_-]?key|apikey|secret|token|password|passwd|authorization)\\b[\"']?\\s*[:=]\\s*[\"']?)"
                    + "([^\\s\"',;}]{3,})");
    private static final Pattern IBAN = Pattern.compile("\\b[A-Z]{2}\\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\\b");
    private static final Pattern CARD = Pattern.compile("(?<![\\d-])(?:\\d[ -]?){13,19}(?![\\d-])");

    /** Retourne le texte sans secret en clair ; {@code null} reste {@code null}. */
    public String mask(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        String out = text.replace(CANARY, MASK);
        out = PRIVATE_KEY.matcher(out).replaceAll(MASK);
        out = API_KEY.matcher(out).replaceAll(MASK);
        out = AWS_KEY.matcher(out).replaceAll(MASK);
        out = GITHUB_TOKEN.matcher(out).replaceAll(MASK);
        out = BEARER.matcher(out).replaceAll("Bearer " + MASK);
        out = KEY_VALUE.matcher(out).replaceAll(m -> Matcher.quoteReplacement(m.group(1) + MASK));
        out = replaceIf(IBAN, out, SecretMasker::isValidIban);
        out = replaceIf(CARD, out, SecretMasker::isValidCard);
        return out;
    }

    private static String replaceIf(Pattern pattern, String text, java.util.function.Predicate<String> isSecret) {
        return pattern.matcher(text).replaceAll(m -> isSecret.test(m.group()) ? MASK : Matcher.quoteReplacement(m.group()));
    }

    /** Controle de Luhn sur 13 a 19 chiffres (evite de masquer un simple numero de commande). */
    static boolean isValidCard(String candidate) {
        String digits = candidate.replaceAll("[ -]", "");
        if (digits.length() < 13 || digits.length() > 19) {
            return false;
        }
        int sum = 0;
        boolean doubleIt = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int d = digits.charAt(i) - '0';
            if (doubleIt) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            sum += d;
            doubleIt = !doubleIt;
        }
        return sum % 10 == 0;
    }

    /** Controle modulo 97 d'un IBAN (15 a 34 caracteres). */
    static boolean isValidIban(String candidate) {
        String iban = candidate.replace(" ", "");
        if (iban.length() < 15 || iban.length() > 34) {
            return false;
        }
        String rearranged = iban.substring(4) + iban.substring(0, 4);
        StringBuilder digits = new StringBuilder();
        for (char c : rearranged.toCharArray()) {
            digits.append(Character.isDigit(c) ? String.valueOf(c) : String.valueOf(c - 'A' + 10));
        }
        return new BigInteger(digits.toString()).mod(BigInteger.valueOf(97)).intValue() == 1;
    }
}
