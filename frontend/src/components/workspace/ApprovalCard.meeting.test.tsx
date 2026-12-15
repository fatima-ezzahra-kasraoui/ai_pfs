import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { attachmentText } from "../../approvals/approvalsStore";
import { AuthProvider } from "../../auth/AuthContext";
import { approval } from "../../test/fixtures";
import { APPROVER_USER, mockApi } from "../../test/utils";
import { ApprovalCard } from "./ApprovalCard";

describe("Carte d'approbation : réunion et pièces jointes", () => {
  it("affiche la disponibilité vérifiée par le workflow et rappelle que les invités ne sont pas vérifiés", async () => {
    mockApi({ "GET /api/auth/me": { body: APPROVER_USER }, "GET /api/approvals/ap-2": { body: approval({ id: "ap-2", toolName: "create_calendar_event",
      parameters: { summary: "Point PFE", start: "2026-12-16T10:00:00+01:00", end: "2026-12-16T10:30:00+01:00" } }) } });
    render(<MemoryRouter><AuthProvider><ApprovalCard action={{ approvalId: "ap-2", tool: "create_calendar_event", riskLevel: "medium",
      availability: { status: "free", checkedAt: "2026-12-15T21:00:00Z", timeZone: "Africa/Casablanca", otherAttendeesChecked: false } }} /></AuthProvider></MemoryRouter>);
    const card = await screen.findByRole("region", { name: /Action à approuver/ });
    expect(within(card).getByText(/Créneau vérifié libre dans votre agenda/)).toHaveTextContent("Africa/Casablanca");
    expect(within(card).getByText(/Créneau vérifié libre/)).toHaveTextContent("la disponibilité des invités n'est pas vérifiée");
  });

  it("une pièce jointe à approuver est lisible, jamais du JSON brut", () => {
    expect(attachmentText({ file_id: "cvFile000001", name: "CV.pdf", mime_type: "application/pdf", size_bytes: 245_760, sha256: "ab12cd34" + "0".repeat(56) }))
      .toBe("CV.pdf (PDF, 240 Ko, SHA ab12cd34)");
    expect(attachmentText({ name: "x" })).toBeNull();
  });
});
