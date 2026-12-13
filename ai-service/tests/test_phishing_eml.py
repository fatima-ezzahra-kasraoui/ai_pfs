from app.guards.phishing_features import signals, to_model_text
from evaluation.phishing.eml import read_eml


def test_numeric_ip_url_is_flagged():
    assert signals("", "http://1370164356/offre", "")["ip_url"]
    assert signals("", "http://0x51ab0c04/x", "")["ip_url"]
    assert not signals("", "https://example.com/12345678", "")["ip_url"]


def test_invisible_characters_do_not_change_model_text():
    assert to_model_text("Verify", "your pass​word now") == to_model_text("Verify", "your password now")


def test_read_eml_keeps_links_and_removes_honeypot_address(tmp_path):
    path = tmp_path / "a.eml"
    path.write_text(
        "From: Bank <x@evil.example>\nSubject: Hello phishing@pot\nContent-Type: text/html\n\n"
        '<html><head><style>.a{}</style></head><body><p>Dear phishing@pot, <a href="http://evil.example/login">click here</a></p></body></html>\n',
        encoding="utf-8",
    )
    mail = read_eml(path)
    assert mail is not None
    assert "http://evil.example/login" in mail["body"]
    assert "phishing@pot" not in mail["subject"] + mail["body"]
    assert ".a{}" not in mail["body"]
