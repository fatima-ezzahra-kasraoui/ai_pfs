package ma.agentshield.audit;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** AS-S4-028 : neutralisation de l'injection de formules et echappement RFC 4180. */
class CsvSanitizerTest {

    @Test
    void aCellStartingWithAFormulaCharacterIsNeutralised() {
        assertThat(CsvSanitizer.cell("=HYPERLINK(\"http://x\")")).isEqualTo("\"'=HYPERLINK(\"\"http://x\"\")\"");
        assertThat(CsvSanitizer.cell("+1+1")).isEqualTo("'+1+1");
        assertThat(CsvSanitizer.cell("-2+3")).isEqualTo("'-2+3");
        assertThat(CsvSanitizer.cell("@SUM(A1)")).isEqualTo("'@SUM(A1)");
        assertThat(CsvSanitizer.cell("\t=1")).startsWith("'");
        assertThat(CsvSanitizer.cell("\r=1")).startsWith("\"'");
    }

    @Test
    void anOrdinaryCellIsLeftAlone() {
        assertThat(CsvSanitizer.cell("direct_injection")).isEqualTo("direct_injection");
        assertThat(CsvSanitizer.cell("2026-12-01T10:00:00Z")).isEqualTo("2026-12-01T10:00:00Z");
        assertThat(CsvSanitizer.cell("a=b")).isEqualTo("a=b"); // seul le premier caractere compte
        assertThat(CsvSanitizer.cell(null)).isEmpty();
        assertThat(CsvSanitizer.cell("")).isEmpty();
    }

    @Test
    void separatorsQuotesAndNewlinesAreEscaped() {
        assertThat(CsvSanitizer.cell("a,b")).isEqualTo("\"a,b\"");
        assertThat(CsvSanitizer.cell("il a dit \"oui\"")).isEqualTo("\"il a dit \"\"oui\"\"\"");
        assertThat(CsvSanitizer.cell("ligne1\nligne2")).isEqualTo("\"ligne1\nligne2\"");
    }

    @Test
    void aRowIsCommaSeparatedAndEndsWithCrLf() {
        assertThat(CsvSanitizer.row("a", "=b", "c,d")).isEqualTo("a,'=b,\"c,d\"\r\n");
    }
}
