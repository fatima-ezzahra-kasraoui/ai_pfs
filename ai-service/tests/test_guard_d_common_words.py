"""Guard D : le vocabulaire courant d'un e-mail (« Bonjour », « Chère », « Réunion ») n'est plus masqué comme un nom."""
import pytest

from app.guards.output_guard import Finding, OutputGuard


class WordsAsPersons:
    """Simule le NER spaCy fr : chaque segment listé est renvoyé comme entité « personne »."""

    def __init__(self, *spans):
        self.spans = spans

    def detect(self, text):
        out = []
        for span in self.spans:
            i = text.find(span)
            if i != -1:
                out.append(Finding("person", i, i + len(span)))
        return out


def clean(text, *spans):
    return OutputGuard(person_detector=WordsAsPersons(*spans)).check({"text": text})


def test_email_vocabulary_is_not_masked_and_decision_is_allow():
    text = "objet: Réunion de lundi\n---\nChère équipe,\n\nJe vous invite à la réunion.\n\nCordialement,\nAgentShield AI"
    v = clean(text, "Réunion", "Chère équipe", "Cordialement")
    assert v.cleaned == text and v.score == 0.0


@pytest.mark.legacy_masking
@pytest.mark.parametrize("text, span, expected", [
    ("Bonjour Ahmed,", "Bonjour Ahmed", "Bonjour [PERSONNE],"),
    ("Madame Alaoui a validé.", "Madame Alaoui", "Madame [PERSONNE] a validé."),
    ("Cher Youssef,", "Cher Youssef", "Cher [PERSONNE],"),
    ("Merci Khadija Lakbita", "Merci Khadija Lakbita", "Merci [PERSONNE]"),
    ("Réunion avec Fatima Ezzahra lundi", "Réunion avec Fatima Ezzahra lundi", "Réunion [PERSONNE] lundi"),
])
def test_real_names_stay_masked_next_to_common_words(text, span, expected):
    v = clean(text, span)
    assert v.cleaned == expected and v.score > 0


@pytest.mark.legacy_masking
def test_names_alone_are_unchanged():
    assert clean("Contactez Mohamed Benali.", "Mohamed Benali").cleaned == "Contactez [PERSONNE]."


def test_elided_articles_and_apostrophes():
    assert clean("Bonjour à toute l'équipe", "Bonjour à toute l'équipe").cleaned == "Bonjour à toute l'équipe"


@pytest.mark.legacy_masking
def test_addresses_are_never_trimmed():
    class Address:
        def detect(self, text):
            i = text.find("12 rue de Paris lundi")
            return [Finding("address", i, i + len("12 rue de Paris lundi"))]
    assert OutputGuard(person_detector=Address()).check({"text": "Au 12 rue de Paris lundi."}).cleaned == "Au [ADRESSE]."
