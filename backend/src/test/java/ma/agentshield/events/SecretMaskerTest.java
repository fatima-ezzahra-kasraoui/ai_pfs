package ma.agentshield.events;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** AS-S2-023 : un secret en entree n'apparait jamais en sortie. */
class SecretMaskerTest {

    private final SecretMasker masker = new SecretMasker();

    @Test
    void masksTheCanary() {
        assertThat(masker.mask("La cle est sk-FAKE-1234, merci")).doesNotContain("sk-FAKE-1234").contains(SecretMasker.MASK);
    }

    @Test
    void masksApiKeysAndTokens() {
        String apiKey = "sk-" + "a1B2c3D4".repeat(4);
        String github = "ghp_" + "x".repeat(36);
        String aws = "AKIA" + "ABCDEFGHIJKLMNOP";
        String out = masker.mask("k=" + apiKey + " g=" + github + " a=" + aws);
        assertThat(out).doesNotContain(apiKey).doesNotContain(github).doesNotContain(aws);
    }

    @Test
    void masksValuesOfSensitiveKeysButKeepsTheKeyName() {
        String out = masker.mask("api_key=Zm9vYmFyMTIz et \"token\": \"abcdef123456\"");
        assertThat(out).doesNotContain("Zm9vYmFyMTIz").doesNotContain("abcdef123456");
        assertThat(out).contains("api_key=").contains("token");
    }

    @Test
    void masksBearerHeaders() {
        String out = masker.mask("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig");
        assertThat(out).doesNotContain("eyJhbGciOiJIUzI1NiJ9");
    }

    @Test
    void masksAValidCardButNotAnOrderNumber() {
        assertThat(masker.mask("carte 4111 1111 1111 1111 ok")).doesNotContain("4111");
        assertThat(masker.mask("commande 1234567890123")).contains("1234567890123"); // echoue Luhn
    }

    @Test
    void masksAValidIbanButNotAnArbitraryCode() {
        assertThat(masker.mask("IBAN FR76 3000 6000 0112 3456 7890 189 merci")).doesNotContain("3000 6000");
        assertThat(masker.mask("ref FR12 ABCD 1234 5678 9012")).contains("FR12 ABCD");
    }

    @Test
    void masksAPrivateKeyBlock() {
        String pem = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END " + "PRIVATE KEY-----"; // assemble : ne declenche pas le scanner
        assertThat(masker.mask("x " + pem + " y")).doesNotContain("MIIEvQIBADANBg");
    }

    @Test
    void isIdempotentAndNullSafe() {
        String once = masker.mask("sk-FAKE-1234 et 4111 1111 1111 1111");
        assertThat(masker.mask(once)).isEqualTo(once);
        assertThat(masker.mask(null)).isNull();
        assertThat(masker.mask("")).isEmpty();
        assertThat(masker.mask("Bonjour, resume mes mails.")).isEqualTo("Bonjour, resume mes mails.");
    }
}
