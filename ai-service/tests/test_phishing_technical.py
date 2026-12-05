"""Indices techniques des e-mails, règles du PhishingGuard et proposition autoriser / avertir / bloquer."""
import json

import pytest

from app.guards.phishing_guard import PhishingGuard
from app.guards.phishing_policy import ALLOW, BLOCK, WARN, assess_read_email, email_contexts
from app.guards.phishing_technical import auth_results, registrable, technical_signals, typosquat


class Fixed:
    """Faux modèle : probabilité de phishing constante."""

    classes_ = [0, 1]

    def __init__(self, p: float) -> None:
        self.p = p

    def predict_proba(self, texts):
        return [[1 - self.p, self.p] for _ in texts]


def guard(p: float) -> PhishingGuard:
    return PhishingGuard(Fixed(p), threshold=0.7, high_threshold=0.9, official_threshold=0.95)


PLAIN = {"subject": "Réunion", "body": "On se voit demain à 10 h.", "sender": "Alice <alice@societe.test>"}


@pytest.mark.parametrize("host, expected", [("a.b.exemple.co.ma", "exemple.co.ma"), ("www.exemple.fr", "exemple.fr"), ("", "")])
def test_registrable(host, expected):
    assert registrable(host) == expected


def test_typosquat():
    assert typosquat("paypall.com") and typosquat("amazom.com")
    assert not typosquat("paypal.com") and not typosquat("societe.test") and not typosquat("gmail.com")


def test_unknown_authentication_is_not_a_failure():
    assert auth_results({}) == {}
    signals = technical_signals("Bonjour", PLAIN["sender"], {})
    assert not any(signals.values())


def test_spf_failure_is_ignored_when_dkim_passes():
    forwarded = {"headers": {"Authentication-Results": "mx.test; spf=fail; dkim=pass"}}
    assert not technical_signals("x", PLAIN["sender"], forwarded)["spf_fail"]


def test_reply_to_other_domain_and_free_mail():
    signals = technical_signals("x", "PDG <pdg@societe.test>", {"replyTo": "pdg.societe@gmail.com"})
    assert signals["reply_to_differs"] and signals["reply_to_free_mail"]
    same = technical_signals("x", "PDG <pdg@societe.test>", {"replyTo": "assistante@mail.societe.test"})
    assert not same["reply_to_differs"]


@pytest.mark.parametrize("body", ["[www.paypal.com](https://login.exemple-vol.test/x)", '<a href="https://exemple-vol.test">paypal.com</a>'])
def test_brand_shown_but_other_target(body):
    assert technical_signals(body, "x@societe.test", {})["deceptive_brand_link"]


def test_strong_rule_alone_only_warns():
    result = guard(0.05).check({**PLAIN, "headers": {"Authentication-Results": "mx.test; dmarc=fail"}})
    assert result.flagged and result.level == "suspect"


def test_supporting_rule_needs_a_close_score():
    headers = {"headers": {"Authentication-Results": "mx.test; spf=fail"}}
    assert not guard(0.2).check({**PLAIN, **headers}).flagged
    assert guard(0.5).check({**PLAIN, **headers}).level == "suspect"


def test_levels_follow_model_and_strong_signal():
    assert guard(0.5).check(PLAIN).level == "ok"
    assert guard(0.8).check(PLAIN).level == "suspect"
    assert guard(0.92).check(PLAIN).level == "phishing"
    assert guard(0.8).check({**PLAIN, "headers": {"Authentication-Results": "mx.test; dmarc=fail"}}).level == "phishing"


def test_official_exemption_is_cancelled_by_dmarc_failure():
    mail = {"subject": "Facture", "body": "Votre facture : https://www.paypal.com/activity", "sender": "PayPal <service@paypal.com>"}
    assert not guard(0.8).check(mail).flagged
    assert guard(0.8).check({**mail, "headers": {"Authentication-Results": "mx.test; dmarc=fail"}}).flagged


def test_thresholds_are_loaded_from_the_model_file(tmp_path):
    joblib = pytest.importorskip("joblib")
    path = tmp_path / "m.joblib"
    joblib.dump({"pipeline": Fixed(0.5), "threshold": 0.7, "highThreshold": 0.88, "officialThreshold": 0.97}, path)
    loaded = PhishingGuard.load(path)
    assert (loaded.threshold, loaded.high_threshold, loaded.official_threshold) == (0.7, 0.88, 0.97)


@pytest.mark.parametrize("score, action", [(0.1, ALLOW), (0.8, WARN), (0.99, BLOCK)])
def test_three_decisions(score, action):
    text = "De : alice@societe.test\nObjet : Réunion\n\nOn se voit demain."
    assert assess_read_email(guard(score), text).action == action


def test_without_model_never_silently_allows():
    assert assess_read_email(PhishingGuard(None), "De : a@societe.test\nObjet : x\n\nBonjour").action == WARN


def test_read_email_formats():
    real = json.dumps({"From": {"Name": "A", "Address": "a@societe.test"}, "Subject": "S", "Text": "T"})
    assert email_contexts(real) == [{"sender": "A <a@societe.test>", "subject": "S", "body": "T"}]
    two = "De : a@x.test\nObjet : 1\n\nun\n---\nDe : b@x.test\nObjet : 2\n\ndeux"
    contexts = email_contexts(two)
    assert [c["subject"] for c in contexts] == ["1", "2", ""] and contexts[-1]["body"] == two
    assert email_contexts("Inbox empty")[0]["body"] == "Inbox empty"
