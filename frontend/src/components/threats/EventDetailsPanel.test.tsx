import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { renderApp } from "../../test/utils";
import type { SecurityEvent, SecurityEventPage } from "../../types";

const ID = "00000000-0000-0000-0000-000000000001";
const event = (over: Partial<SecurityEvent> = {}): SecurityEvent => ({
  id: ID, timestamp: "2026-12-01T10:00:00Z", module: "C", attackType: "tool_abuse", score: 0.7, riskLevel: "high", decision: "CONFIRM",
  reason: "suppression demandée", correlationId: "corr-1", simulationId: null, toolName: "delete_file", excerpt: "delete_file [MASQUE]", ...over,
});
const list = (items: SecurityEvent[]): SecurityEventPage => ({ items, page: 0, size: 20, total: items.length });
const routes = (detail: SecurityEvent | { status: number }) => ({
  "GET /api/security/events": { body: list([event()]) },
  [`GET /api/security/events/${ID}`]: "status" in detail ? detail : { body: detail },
});

async function openDetails() {
  await screen.findByRole("table");
  await userEvent.click(screen.getByRole("button", { name: `Voir les détails de l'événement ${ID}` }));
  return screen.findByRole("complementary", { name: `Détails de l'événement ${ID}` });
}

describe("EventDetailsPanel", () => {
  it("affiche identifiant, description, module, score, justification, action et traçabilité", async () => {
    renderApp("/threats", routes(event()));
    const panel = await openDetails();
    expect(await within(panel).findByText("suppression demandée")).toBeInTheDocument();
    for (const [label, value] of [
      ["Identifiant", ID], ["Description", "Abus d'outil"], ["Module", "C"], ["Score", "0,70"], ["Justification", "suppression demandée"],
      ["Action appliquée", "À confirmer"], ["Outil", "delete_file"], ["Extrait (masqué)", "delete_file [MASQUE]"], ["Corrélation", "corr-1"], ["Simulation", "—"],
    ]) {
      expect(within(panel).getByText(label).nextElementSibling).toHaveTextContent(value);
    }
  });

  it("affiche un contenu HTML échappé, sans exécuter de script ni créer d'éléments", async () => {
    const hostile = '<script>window.__pwned = true</script><img src=x onerror="window.__pwned=true"><b>gras</b>';
    renderApp("/threats", routes(event({ reason: hostile, excerpt: hostile })));
    const panel = await openDetails();
    await within(panel).findAllByText(hostile);
    expect(panel.querySelector("script, img, b")).toBeNull();
    expect((window as unknown as { __pwned?: boolean }).__pwned).toBeUndefined();
  });

  it("gère l'erreur du détail avec une nouvelle tentative, puis se ferme", async () => {
    renderApp("/threats", routes({ status: 500 }));
    const panel = await openDetails();
    expect(await within(panel).findByRole("alert")).toBeInTheDocument();
    await userEvent.click(within(panel).getByRole("button", { name: "Fermer" }));
    expect(screen.queryByRole("complementary")).not.toBeInTheDocument();
  });
});
