import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { renderApp } from "../../test/utils";
import { NAV_ITEMS } from "./navigation";

describe("MainLayout", () => {
  it("expose 17 routes protégées", () => {
    expect(NAV_ITEMS).toHaveLength(17);
  });

  // Les routes /lab, /threats et /approvals sont de vraies pages (AS-S1-024, AS-S2-029, AS-S3-018) : voir leurs tests.
  it("une route placeholder du design est accessible", async () => {
    renderApp("/policies", {});
    expect(await screen.findByRole("heading", { name: "Security Policies" })).toBeInTheDocument();
    expect(screen.getByText(/Illustrative interface/)).toBeInTheDocument();
  });

  it("la Sidebar liste chaque section et le lien actif est marqué", async () => {
    renderApp("/lab", {});
    const nav = await screen.findByRole("navigation", { name: "Navigation principale" });
    for (const item of NAV_ITEMS) expect(within(nav).getByRole("link", { name: item.label })).toBeInTheDocument();
    expect(within(nav).getByRole("link", { name: "Attack Simulation Lab" })).toHaveAttribute("aria-current", "page");
  });

  it("la Sidebar est réductible sans perdre les libellés (accessibles)", async () => {
    const user = userEvent.setup();
    renderApp("/lab", {});
    const toggle = await screen.findByRole("button", { name: "Réduire le menu" });
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    await user.click(toggle);
    const reopen = screen.getByRole("button", { name: "Développer le menu" });
    expect(reopen).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByRole("link", { name: "Live Security Monitor" })).toBeInTheDocument();
  });

  it("le Header montre l'identité de la session", async () => {
    renderApp("/lab", {});
    expect(await screen.findByText("analyste")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Déconnexion/ })).toBeInTheDocument();
  });
});
