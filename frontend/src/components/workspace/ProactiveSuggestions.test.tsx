import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { mockApi } from "../../test/utils";
import { ProactiveSuggestions } from "./ProactiveSuggestions";

const SUGGESTIONS = {
  available: true,
  suggestions: [
    { id: "mail:m5:caution", kind: "security", priority: 1, title: "E-mail suspect : ne pas répondre ni cliquer", detail: "Signalé par les Guards.", prompt: null, emailId: "m5" },
    { id: "mail:m2:document", kind: "document", priority: 2, title: "Document demandé : Rapport", detail: "rh@societe.test demande un document.",
      prompt: "Lis l'e-mail m2, cherche dans mon Drive le document demandé et rédige une réponse avec ce document en pièce jointe.", emailId: "m2" },
  ],
};

describe("Assistant proactif", () => {
  it("propose des demandes à relire, jamais une exécution ; e-mail suspect sans action", async () => {
    const user = userEvent.setup();
    const api = mockApi({ "GET /api/assistant/suggestions": { body: SUGGESTIONS } });
    const onUse = vi.fn();
    render(<ProactiveSuggestions onUse={onUse} />);
    expect(await screen.findByText("Document demandé : Rapport")).toBeInTheDocument();
    expect(screen.getAllByRole("button")).toHaveLength(1); // aucun bouton pour l'e-mail suspect
    await user.click(screen.getByRole("button", { name: /Préparer : Document demandé/ }));
    expect(onUse).toHaveBeenCalledWith(SUGGESTIONS.suggestions[1].prompt);
    expect(api.calls.filter((c) => c.method !== "GET")).toHaveLength(0); // rien n'est envoyé
  });

  it("n'affiche rien si l'assistant est indisponible ou réservé", async () => {
    mockApi({ "GET /api/assistant/suggestions": { body: { available: false, suggestions: [] } } });
    const { container } = render(<ProactiveSuggestions onUse={vi.fn()} />);
    await new Promise((r) => setTimeout(r, 20));
    expect(container).toBeEmptyDOMElement();
  });
});
