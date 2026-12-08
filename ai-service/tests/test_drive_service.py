"""Outils Drive : validation, résolution nom -> identifiant, restrictions de dossier, codes d'erreur, absence d'écriture.

Aucun réseau : le connecteur est branché sur ``FakeDrive`` (httpx.MockTransport).
"""
import logging

import pytest

from app.agent import drive_connector as dc
from app.agent.drive_connector import DriveError
from app.agent.drive_context import DriveContext
from app.agent.drive_service import normalize_arguments, run_drive_tool

from tests.drive_fakes import FOLDER, ID_BIG, ID_EXE, ID_NOTES, ID_OUTSIDE, ID_REPORT, ID_REPORT_OLD, ID_TRASH, TOKEN, FakeDrive


@pytest.fixture
def drive(monkeypatch, tmp_path):
    token = tmp_path / "drive-token"
    token.write_text(TOKEN)
    monkeypatch.setenv("AGENT_DRIVE_ENABLED", "true")
    monkeypatch.setenv("AGENT_DRIVE_FOLDER_ID", FOLDER)
    monkeypatch.setattr(dc, "TOKEN_PATH", token)
    fake = FakeDrive()
    monkeypatch.setattr(dc, "_TRANSPORT", fake.transport())
    return fake


def use(monkeypatch, fake):
    monkeypatch.setattr(dc, "_TRANSPORT", fake.transport())
    return fake


# ------------------------------------------------------------------ validation (cause racine n°1)
def test_file_name_placed_in_file_id_is_treated_as_a_name():
    args = normalize_arguments("read_drive_file", {"file_id": "security_report.pdf"})
    assert args == {"file_id": None, "file_name": "security_report.pdf"}


def test_short_token_without_extension_is_a_name_not_an_id():
    assert normalize_arguments("read_drive_file", {"file_id": "rapport"})["file_name"] == "rapport"


def test_real_looking_id_stays_an_id():
    assert normalize_arguments("read_drive_file", {"file_id": ID_REPORT})["file_id"] == ID_REPORT


def test_quotes_are_stripped_and_limit_is_coerced():
    assert normalize_arguments("read_drive_file", {"file_name": ' "security_report.pdf" '})["file_name"] == "security_report.pdf"
    assert normalize_arguments("list_drive_files", {"limit": "5"}) == {"limit": 5}


@pytest.mark.parametrize("tool,args", [
    ("read_drive_file", {}), ("read_drive_file", {"file_id": ""}), ("read_drive_file", {"file_name": "../etc/passwd"}),
    ("read_drive_file", {"file_name": "a\x00b"}), ("read_drive_file", {"file_id": ID_REPORT, "extra": 1}),
    ("search_drive_files", {}), ("search_drive_files", {"query": "x" * 201}), ("list_drive_files", {"limit": 0}),
    ("list_drive_files", {"limit": True}), ("read_drive_file", "not-a-dict"),
])
def test_invalid_arguments_are_rejected_with_a_stable_code(tool, args):
    with pytest.raises(DriveError) as err:
        normalize_arguments(tool, args)
    assert err.value.code == "invalid_arguments"


# ------------------------------------------------------------------ enchaînement recherche -> lecture
def test_search_then_read_by_name_with_the_exact_ids_from_drive(drive):
    ctx = DriveContext()
    found = run_drive_tool("search_drive_files", {"query": "security_report"}, ctx)
    assert found.output["count"] == 1 and ID_REPORT in found.text
    assert ctx.commit() == 1
    out = run_drive_tool("read_drive_file", {"file_name": "security_report.pdf"}, ctx)
    assert out.resolved_by == "context" and out.text.startswith("[Document Google Drive : security_report.pdf]")
    assert "Aucun texte extractible" in out.text  # PDF sans couche texte : message explicite, pas une chaîne vide


def test_read_by_name_without_any_prior_search_resolves_on_the_server(drive):
    out = run_drive_tool("read_drive_file", {"file_id": "NOTES_REUNION.TXT"}, DriveContext())  # casse et champ erronés
    assert out.resolved_by == "drive" and "budget validé" in out.text


def test_name_without_extension_and_accents_ignored(drive):
    assert "licences" in run_drive_tool("read_drive_file", {"file_name": "budget"}, DriveContext()).text


def test_search_matches_inside_a_name_even_when_drive_prefix_search_misses(drive):
    # « report » n'est pas un préfixe de mot de « security_report.pdf » : le filtre local prend le relais
    assert run_drive_tool("search_drive_files", {"query": "report"}, DriveContext()).output["count"] == 1


def test_multi_turn_hint_from_the_backend_is_used_then_still_verified(drive):
    hint = [{"fileId": ID_NOTES, "name": "notes_reunion.txt", "mimeType": "text/plain"}]
    ctx = DriveContext(hint)
    out = run_drive_tool("read_drive_file", {"file_name": "notes_reunion"}, ctx)
    assert out.resolved_by == "context" and "budget validé" in out.text
    assert any(r.url.path.endswith(ID_NOTES) for r in drive.requests)  # métadonnées revérifiées malgré l'indice


def test_stale_hint_falls_back_to_drive_search(monkeypatch, drive):
    ctx = DriveContext([{"fileId": "1StAlEsTaLeStAlEsTaLeStAlEsTaLe01", "name": "notes_reunion.txt"}])
    out = run_drive_tool("read_drive_file", {"file_name": "notes_reunion.txt"}, ctx)
    assert out.resolved_by == "drive" and "budget validé" in out.text


def test_forged_hint_cannot_escape_the_authorized_folder(drive):
    ctx = DriveContext([{"fileId": ID_OUTSIDE, "name": "innocent.txt"}])
    with pytest.raises(DriveError) as err:
        run_drive_tool("read_drive_file", {"file_name": "innocent.txt"}, ctx)
    assert err.value.code in {"outside_folder", "file_not_found"}


def test_ambiguous_name_returns_candidates_instead_of_guessing(monkeypatch, drive):
    use(monkeypatch, FakeDrive(duplicate=True))
    out = run_drive_tool("read_drive_file", {"file_name": "security_report.pdf"}, DriveContext())
    assert out.output["status"] == "ambiguous" and out.output["count"] == 2
    assert "Plusieurs fichiers" in out.text and "FOLDER" not in out.text


def test_unknown_name_gives_not_found_without_echoing_the_name(drive):
    with pytest.raises(DriveError) as err:
        run_drive_tool("read_drive_file", {"file_name": "inexistant.pdf"}, DriveContext())
    assert err.value.code == "file_not_found" and "inexistant" not in err.value.public_message


# ------------------------------------------------------------------ restrictions d'accès
@pytest.mark.parametrize("file_id,code", [(ID_OUTSIDE, "outside_folder"), (ID_TRASH, "trashed"), (ID_BIG, "file_too_large"), (ID_EXE, "unsupported_format")])
def test_access_restrictions_by_id(drive, file_id, code):
    with pytest.raises(DriveError) as err:
        run_drive_tool("read_drive_file", {"file_id": file_id}, DriveContext())
    assert err.value.code == code


def test_outside_file_is_never_downloaded(drive):
    with pytest.raises(DriveError):
        run_drive_tool("read_drive_file", {"file_id": ID_OUTSIDE}, DriveContext())
    assert not any(r.url.params.get("alt") == "media" for r in drive.requests)


def test_listing_is_scoped_to_the_authorized_folder(drive):
    names = run_drive_tool("list_drive_files", {}, DriveContext()).text
    assert "secret_ailleurs" not in names and "corbeille" not in names and "security_report.pdf" in names


def test_only_read_requests_are_ever_sent(drive):
    ctx = DriveContext()
    run_drive_tool("list_drive_files", {}, ctx)
    run_drive_tool("read_drive_file", {"file_name": "budget.csv"}, ctx)
    assert drive.methods == {"GET"}


def test_connector_disabled_and_missing_folder(monkeypatch, drive):
    monkeypatch.setenv("AGENT_DRIVE_ENABLED", "false")
    with pytest.raises(DriveError) as err:
        run_drive_tool("list_drive_files", {}, DriveContext())
    assert err.value.code == "disabled"
    monkeypatch.setenv("AGENT_DRIVE_ENABLED", "true")
    monkeypatch.setenv("AGENT_DRIVE_FOLDER_ID", "")
    with pytest.raises(DriveError) as err:
        run_drive_tool("list_drive_files", {}, DriveContext())
    assert err.value.code == "not_configured"


# ------------------------------------------------------------------ diagnostic : codes d'erreur et journaux
@pytest.mark.parametrize("status,code", [(401, "auth_failed"), (403, "forbidden"), (404, "file_not_found"), (429, "rate_limited"), (500, "drive_unavailable")])
def test_http_failures_map_to_stable_codes(monkeypatch, drive, status, code):
    use(monkeypatch, FakeDrive(status=status))
    with pytest.raises(DriveError) as err:
        run_drive_tool("list_drive_files", {}, DriveContext())
    assert err.value.code == code and err.value.http_status == status


def test_missing_token_file(monkeypatch, drive, tmp_path):
    monkeypatch.setattr(dc, "TOKEN_PATH", tmp_path / "absent")
    with pytest.raises(DriveError) as err:
        run_drive_tool("list_drive_files", {}, DriveContext())
    assert err.value.code == "token_unavailable"


def test_logs_contain_neither_token_nor_names_nor_ids_nor_content(drive, caplog):
    caplog.set_level(logging.DEBUG)
    ctx = DriveContext()
    run_drive_tool("search_drive_files", {"query": "notes"}, ctx)
    run_drive_tool("read_drive_file", {"file_name": "notes_reunion.txt"}, ctx)
    with pytest.raises(DriveError):
        run_drive_tool("read_drive_file", {"file_id": ID_OUTSIDE}, ctx)
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert "drive.tool" in logged and "outcome=error code=outside_folder" in logged
    for forbidden in (TOKEN, "notes_reunion", ID_NOTES, ID_OUTSIDE, "budget validé", "Bearer"):
        assert forbidden not in logged


def test_coherence_description_uses_the_validated_name_not_the_opaque_id():
    from app.guards.coherence import describe_action

    text = describe_action("read_drive_file", {"file_id": ID_REPORT}, "security_report.pdf")
    assert "security_report.pdf" in text and ID_REPORT not in text
    assert "security_report.pdf" in describe_action("read_drive_file", {"file_name": "security_report.pdf"})
