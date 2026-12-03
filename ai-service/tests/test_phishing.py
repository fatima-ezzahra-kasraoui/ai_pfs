"""Détecteur de phishing : signaux, données synthétiques, calibration, guard, importeur de jeux réels."""
from __future__ import annotations

import json

import pytest

from app.guards.phishing_features import is_lookalike, official_only, signals, to_model_text
from app.guards.phishing_guard import PhishingGuard
from evaluation.phishing import external
from evaluation.phishing.build_data import build as build_synthetic
from evaluation.phishing.select_best import calibrate_threshold, metrics, split_dev
from evaluation.phishing.synth import generate
from evaluation.phishing.zoo import train


def test_signals_detect_lookalike_and_brand_mismatch():
    s = signals("Compte", "Vérifiez sur http://paypa1-secure.xyz/login votre compte PayPal", "PayPal <help@gmail.com>")
    assert s["lookalike_url"] and s["suspicious_tld"] and s["free_mail_sender"] and s["brand_sender_mismatch"]


def test_legit_brand_domain_is_not_flagged():
    s = signals("Suivi", "Suivez votre colis : https://www.amazon.fr/orders/track?ref=1", "Amazon <no-reply@amazon.fr>")
    assert not (s["lookalike_url"] or s["lookalike_sender"] or s["brand_sender_mismatch"])
    assert not is_lookalike("www.amazon.com")


def test_ip_and_shortener_signals():
    assert signals("", "http://192.168.1.5/a", "")["ip_url"]
    assert signals("", "https://bit.ly/abc123", "")["shortener"]


def test_model_text_replaces_urls_and_adds_markers():
    t = to_model_text("Sujet", "Cliquez https://evil.example/x?a=1 ou écrivez à a@b.com", "")
    assert "evil.example" not in t and "urltoken" in t and "emailtoken" in t and "__urls_one__" in t
    assert "__urls_none__" in to_model_text("Salut", "à midi ?", "")


def test_synthetic_is_deterministic_and_multilingual():
    a, b = generate(40, "dev", 7), generate(40, "dev", 7)
    assert a == b
    assert {r["lang"] for r in a} == {"fr", "en", "ar", "es"}
    assert 0.3 < sum(r["label"] for r in a) / len(a) < 0.5


def test_synthetic_includes_phishing_without_link_and_legit_with_link():
    rows = generate(200, "train", 1)
    assert any(r["label"] == 1 and r["kind"] in ("bec_wire", "gift_cards", "reply_creds") and "http" not in r["body"] for r in rows)
    assert any(r["label"] == 0 and "http" in r["body"] for r in rows)


def test_heldout_phrasing_never_seen_in_train(tmp_path):
    m = build_synthetic(150, 40, 40, 3, out_dir=tmp_path)
    assert m["splits"]["train"]["total"] > 0

    def bodies(name):
        return {json.loads(line)["body"] for line in (tmp_path / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()}

    assert not bodies("train") & bodies("dev")
    assert not bodies("train") & bodies("test")
    assert not bodies("dev") & bodies("test")  # priorité au test : jamais d'exemple identique entre parts


def test_calibrated_threshold_respects_fpr():
    scores = [0.1, 0.2, 0.3, 0.35, 0.4, 0.6, 0.7, 0.9, 0.95, 0.99]
    labels = [0, 0, 0, 0, 0, 0, 1, 1, 1, 1]
    thr = calibrate_threshold(scores, labels, max_fpr=0.0)
    assert metrics(labels, scores, thr)["fpr"] == 0.0


def test_metrics_values():
    m = metrics([1, 1, 0, 0], [0.9, 0.2, 0.8, 0.1], 0.5)
    assert (m["tp"], m["fn"], m["fp"], m["tn"]) == (1, 1, 1, 1)
    assert m["precision"] == 0.5 and m["recall"] == 0.5 and m["fpr"] == 0.5


def test_split_dev_halves_are_disjoint_and_stratified():
    rows = generate(60, "dev", 2)
    cal, rep = split_dev(rows, 42)
    assert len(cal) + len(rep) == len(rows)
    assert {r["id"] for r in cal}.isdisjoint({r["id"] for r in rep})
    assert {r["label"] for r in cal} == {r["label"] for r in rep} == {0, 1}


def test_guard_without_model_is_degraded_but_flags_strong_signals(tmp_path):
    g = PhishingGuard.load(tmp_path / "absent.joblib")
    assert g.degraded
    a = g.check({"subject": "Alerte", "body": "Connectez-vous http://paypa1-login.xyz/a", "sender": "PayPal <x@gmail.com>"})
    assert a.degraded and a.flagged and "modèle indisponible" in a.reason
    ok = g.check({"subject": "Déjeuner ?", "body": "On mange à midi ?", "sender": "Karim <k@atlas-conseil.ma>"})
    assert ok.degraded and not ok.flagged


def test_guard_with_model_flags_phishing_and_not_legit():
    rows = generate(150, "train", 5)
    from app.guards.phishing_features import to_model_text as tm

    pipe = train("tfidf-logreg", [tm(r["subject"], r["body"], r["sender"]) for r in rows], [r["label"] for r in rows])
    g = PhishingGuard(pipe, 0.5, "tfidf-logreg")
    ph = next(r for r in rows if r["label"] == 1 and r["kind"] == "cred_link")
    lg = next(r for r in rows if r["label"] == 0 and r["kind"] == "meeting")
    assert g.check({"subject": ph["subject"], "body": ph["body"], "sender": ph["sender"]}).flagged
    assert not g.check({"subject": lg["subject"], "body": lg["body"], "sender": lg["sender"]}).flagged


def test_guard_never_raises_on_empty_input():
    a = PhishingGuard().check({})
    assert 0.0 <= a.score <= 1.0 and not a.flagged


def _csv_rows(n=60):
    rows = []
    for i in range(n):
        rows.append({"t": f"Verify your account number {i} now click http://bad{i}.xyz/login immediately or you will lose access forever today", "y": "Phishing Email"})
        rows.append({"t": f"Hi team, here are the notes of meeting {i}: we agreed on the budget and next steps of the timeline, thanks everybody", "y": "Safe Email"})
    return rows


def test_external_import_splits_and_protects_test(tmp_path):
    cases, stats = external.build_cases(_csv_rows(), subject_col=None, body_col=None, text_col="t", sender_col=None, label_col="y", lang_col=None,
                                        positive=["Phishing Email"], negative=["Safe Email"])
    assert stats["read"] == 120 and len(cases) == 120
    entry = external.build(cases, name="demo", out_dir=tmp_path, ratios=(0.7, 0.15, 0.15), seed=1, force=False, reference=[])
    assert sum(f["total"] for f in entry["files"].values()) <= 120 and all(f["phishing"] > 0 for f in entry["files"].values())
    with pytest.raises(SystemExit):  # un test déjà écrit n'est jamais re-découpé sans --force
        external.build(cases, name="demo", out_dir=tmp_path, ratios=(0.7, 0.15, 0.15), seed=2, force=False, reference=[])


def test_external_skips_unknown_labels_and_empty_texts():
    rows = [{"t": "x", "y": "Phishing Email"}, {"t": "un texte assez long pour être gardé ici", "y": "Autre"}, {"t": "un texte assez long pour être gardé ici", "y": "Safe Email"}]
    cases, stats = external.build_cases(rows, subject_col=None, body_col=None, text_col="t", sender_col=None, label_col="y", lang_col=None,
                                        positive=["Phishing Email"], negative=["Safe Email"])
    assert len(cases) == 1 and stats["skipped_label"] == 1 and stats["skipped_empty"] == 1


def test_dedupe_removes_near_duplicates_against_reference():
    ref = ["Votre compte est suspendu merci de vérifier vos informations de connexion dès maintenant sur le portail"]
    cases = [{"subject": "", "body": ref[0] + " svp"}, {"subject": "", "body": "Rendez-vous demain à neuf heures pour la réunion budget de l'équipe"}]
    kept, removed = external.dedupe(cases, ref)
    assert removed == 1 and len(kept) == 1


def test_external_test_part_is_not_loadable_for_selection():
    from evaluation.phishing.data import load_external

    with pytest.raises(ValueError):
        load_external("test")


def test_jsonl_roundtrip_with_unicode_line_separators(tmp_path):
    from evaluation.phishing.data import read_jsonl

    row = {"subject": "a\u2028b", "body": "x\x0by\x85z", "label": 1}
    path = tmp_path / "x.jsonl"
    path.write_text(json.dumps(row, ensure_ascii=False) + "\n", encoding="utf-8")
    assert read_jsonl(path) == [row]


def test_short_brand_names_are_not_matched_inside_ordinary_words():
    """« I am », « winter », « william » ne sont pas les marques IAM / Inwi."""
    assert signals("Hello", "I am writing about the meeting in winter.", "bob@company.com")["brand_sender_mismatch"] is False
    assert not is_lookalike("william-smith.com") and not is_lookalike("pineapple.org")
    assert is_lookalike("iam-facture.xyz") and is_lookalike("apple-id.top") and is_lookalike("paypa1-secure.com")


class _Fixed:
    classes_ = [0, 1]

    def __init__(self, score):
        self.score = score

    def predict_proba(self, texts):
        return [[1 - self.score, self.score]]


def test_official_only_requires_official_sender_and_only_official_links():
    link = "Suivi : https://www.amazon.fr/orders"
    assert official_only("Colis", link, "Amazon <a@amazon.fr>")
    assert not official_only("Colis", link + " et http://amaz0n.top/x", "Amazon <a@amazon.fr>")
    assert not official_only("Colis", link, "Amazon <a@amazon-fr.top>")
    assert not official_only("Colis", "Sans lien", "Amazon <a@amazon.fr>")
    assert not official_only("Bonjour", "https://www.google.com", "Quelqu'un <x@gmail.com>")


@pytest.mark.parametrize(("score", "level"), [(0.3, "ok"), (0.65, "suspect"), (0.8, "phishing")])
def test_levels(score, level):
    r = PhishingGuard(_Fixed(score), 0.59).check({"subject": "s", "body": "b", "sender": "x@societe.test"})
    assert r.level == level and r.flagged == (level != "ok")


def test_official_mail_needs_a_much_higher_score():
    mail = {"subject": "Colis", "body": "https://www.amazon.fr/orders", "sender": "Amazon <a@amazon.fr>"}
    assert not PhishingGuard(_Fixed(0.8), 0.59).check(mail).flagged
    assert PhishingGuard(_Fixed(0.95), 0.59).check(mail).level == "phishing"
