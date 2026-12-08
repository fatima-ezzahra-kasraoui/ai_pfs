import json

from app.agent.drive_context import DriveContext, clean_name, fold_name, screened_drive_prompt, stem

ID1, ID2 = "1AbCdEfGhIjKlMnOpQrStUvWxYz012345", "1NoTeSnOtEsNoTeSnOtEsNoTeS0123456"


def test_names_are_sanitized_and_compared_without_case_or_accents():
    assert clean_name("a\x00b\u202e\n c") == "a b c"
    assert fold_name("Rapport Été.PDF") == "rapport ete.pdf" and stem("security_report.pdf") == "security_report"


def test_pending_refs_are_invisible_to_the_backend_until_committed():
    ctx = DriveContext()
    from app.agent.drive_context import ref_from_api

    ctx.remember([ref_from_api({"id": ID1, "name": "security_report.pdf", "mimeType": "application/pdf"})])
    assert ctx.public_refs() == []
    ctx.discard()
    assert ctx.commit() == 0 and ctx.public_refs() == []  # contenu retiré par le Guard B : rien n'est retenu
    ctx.remember([ref_from_api({"id": ID1, "name": "security_report.pdf"})])
    assert ctx.commit() == 1 and ctx.public_refs() == [{"fileId": ID1, "name": "security_report.pdf"}]


def test_invalid_hints_are_dropped():
    ctx = DriveContext([{"fileId": "../x", "name": "a"}, {"fileId": ID1}, "str", {"fileId": ID2, "name": "ok.txt", "mimeType": "bad mime!"}])
    assert ctx.labels() == {ID2: "ok.txt"} and ctx.public_refs() == []


def test_prompt_contains_names_never_identifiers():
    ctx = DriveContext([{"fileId": ID1, "name": "security_report.pdf"}])
    data = json.loads(ctx.prompt_data())
    assert data["drive_files_already_identified"][0]["name"] == "security_report.pdf" and ID1 not in ctx.prompt_data()


class Gate:
    def __init__(self, decision="ALLOW", degraded=False):
        from app.agent.state import Event

        self.decision, self.events = decision, [Event("tool_content", "B", "ALLOW", verdict={"degraded": degraded})]


class Hooks:
    protected = True

    def __init__(self, **kw):
        self.kw = kw

    def check_tool_content(self, tool, text, ctx):
        return Gate(**self.kw)


def test_context_is_dropped_unless_guard_b_allows_and_is_not_degraded():
    import pytest

    pytest.importorskip("pydantic")  # app.agent.hooks charge le moteur de décision (Pydantic)
    ctx = DriveContext([{"fileId": ID1, "name": "security_report.pdf"}])
    assert screened_drive_prompt(ctx, Hooks(), "c")
    assert screened_drive_prompt(ctx, Hooks(decision="SANITIZE"), "c") == ""
    assert screened_drive_prompt(ctx, Hooks(degraded=True), "c") == ""
    assert screened_drive_prompt(DriveContext(), Hooks(), "c") == ""
