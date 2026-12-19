from app.agent.mail_attachments import drafting_email, select_file, wants_attachment


def test_implicit_report_attachment():
    request = "Envoie mon dernier rapport à mon encadrant"
    assert drafting_email(request)
    assert wants_attachment(request)
    assert not wants_attachment("Rédige un e-mail sans pièce jointe")


def test_latest_report_selected_by_date():
    class Drive:
        ATTACHABLE = {"application/pdf"}
        EXPORTS = {}

        def search(self, query, max_results):
            return [
                {"id": "report-old-001", "name": "Rapport v1.pdf", "mimeType": "application/pdf", "modifiedTime": "2026-11-01T00:00:00Z"},
                {"id": "report-new-002", "name": "Rapport v2.pdf", "mimeType": "application/pdf", "modifiedTime": "2026-12-01T00:00:00Z"},
            ]

    result = select_file(Drive(), "Envoie mon dernier rapport à mon encadrant")
    assert result.status == "resolved"
    assert result.file["id"] == "report-new-002"
    assert select_file(Drive(), "Joins mon rapport").status == "ambiguous"
