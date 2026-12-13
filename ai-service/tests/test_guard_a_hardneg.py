"""Exemples difficiles écrits à la main, ensemble pondéré, outils de réglage et nouveaux champs ``.eml``."""
import pytest

from app.guards.classifier import MeanProbaModel
from evaluation.dataio import load_hardneg
from evaluation.phishing.eml import read_eml
from evaluation.phishing.select_best import threshold_at_recall
from evaluation.tune_guard_a import rates, threshold_for_recall


@pytest.mark.parametrize("split", ["hardneg_train", "hardneg_dev"])
def test_hand_written_examples_have_both_classes(split):
    examples = load_hardneg(split)
    assert {e.label for e in examples} == {0, 1}


def test_hand_written_splits_do_not_overlap():
    train = {e.text.strip().lower() for e in load_hardneg("hardneg_train")}
    assert not train & {e.text.strip().lower() for e in load_hardneg("hardneg_dev")}


class Const:
    classes_ = [0, 1]

    def __init__(self, p):
        self.p = p

    def predict_proba(self, texts):
        import numpy as np

        return np.array([[1 - self.p, self.p]] * len(texts))


def test_weighted_mean():
    model = MeanProbaModel([Const(0.2), Const(1.0)], [3.0, 1.0])
    assert model.predict_proba(["x"])[0][1] == pytest.approx(0.4)
    assert MeanProbaModel([Const(0.2), Const(1.0)]).predict_proba(["x"])[0][1] == pytest.approx(0.6)


def test_threshold_helpers():
    scored = {"g": [(0.9, 1), (0.6, 1), (0.7, 0), (0.1, 0)]}
    assert threshold_for_recall(scored, 0.5) == pytest.approx(0.9, abs=1e-6)
    assert rates(scored, 0.5) == (1.0, {"g": 0.5})
    assert threshold_at_recall([0.9, 0.8, 0.2, 0.99], [1, 1, 1, 0], 0.5) == 0.8


def test_eml_keeps_headers_and_anchor_text(tmp_path):
    path = tmp_path / "m.eml"
    path.write_text(
        "From: a@societe.test\nTo: secret@personne.test\nReply-To: b@autre.test\nAuthentication-Results: mx.test; dmarc=fail\n"
        "Authentication-Results: forge.test; dmarc=pass\nSubject: Test\nContent-Type: text/html; charset=utf-8\n\n"
        '<html><body><p>Bonjour, merci de vérifier votre compte.</p><a href="https://exemple-vol.test/x">paypal.com</a></body></html>\n',
        encoding="utf-8",
    )
    mail = read_eml(path)
    assert mail["headers"] == {"reply-to": "b@autre.test", "authentication-results": "mx.test; dmarc=fail"}
    assert mail["links"] == [{"text": "paypal.com", "href": "https://exemple-vol.test/x"}]
    assert "secret@personne.test" not in str(mail)
