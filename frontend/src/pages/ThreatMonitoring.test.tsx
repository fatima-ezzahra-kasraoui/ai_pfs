import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { renderApp } from "../test/utils";
import type { SecurityEvent, SecurityEventPage } from "../types";

const ev = (i: number, over: Partial<SecurityEvent> = {}): SecurityEvent => ({
  id: `00000000-0000-0000-0000-00000000000${i}`, timestamp: "2026-12-01T10:00:00Z", module: "A", attackType: "direct_injection",
  score: 0.97, riskLevel: "high", decision: "BLOCK", reason: `règle override_fr ${i}`, ...over,
});
const page = (items: SecurityEvent[], over: Partial<SecurityEventPage> = {}): SecurityEventPage => ({ items, page: 0, size: 20, total: items.length, ...over });
const route = (body: SecurityEventPage | (() => { status?: number; body?: SecurityEventPage })) => ({ "GET /api/security/events": typeof body === "function" ? body : { body } });
const eventCalls = (api: { calls: { url: string }[] }) => api.calls.filter((c) => c.url.startsWith("/api/security/events"));
const queryOf = (url: string) => Object.fromEntries(new URLSearchParams(url.split("?")[1]));

describe("ThreatMonitoring (événements réels)", () => {
  it("affiche l'état de chargement puis le tableau des événements", async () => {
    renderApp("/threats", route(page([ev(1), ev(2, { module: "B", decision: "SANITIZE", attackType: "indirect_injection", riskLevel: "medium", score: 0.6 })])));
    expect(await screen.findByRole("heading", { name: "Threat Monitoring" })).toBeInTheDocument();
    const table = await screen.findByRole("table");
    for (const col of ["Date", "Module", "Type d'attaque", "Risque", "Score", "Décision", "Justification"]) {
      expect(within(table).getByRole("columnheader", { name: col })).toBeInTheDocument();
    }
    expect(within(table).getByText("Bloqué")).toBeInTheDocument();
    expect(within(table).getByText("Nettoyé")).toBeInTheDocument();
    expect(within(table).getByText("Injection indirecte")).toBeInTheDocument();
    expect(within(table).getByText("0,97")).toBeInTheDocument();
  });

  it("n'affiche aucun bandeau de données de démonstration", async () => {
    renderApp("/threats", route(page([ev(1)])));
    await screen.findByRole("table");
    expect(screen.queryByText(/démonstration|example data|preview/i)).not.toBeInTheDocument();
  });

  it("gère l'état vide", async () => {
    renderApp("/threats", route(page([])));
    expect(await screen.findByText(/Aucun événement ne correspond/)).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("gère l'erreur avec une nouvelle tentative", async () => {
    let n = 0;
    renderApp("/threats", route(() => (++n === 1 ? { status: 500 } : { body: page([ev(1)]) })));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Réessayer" }));
    expect(await screen.findByRole("table")).toBeInTheDocument();
  });

  it("interroge l'API avec les filtres choisis, page 0", async () => {
    const { api } = renderApp("/threats", route(page([ev(1)])));
    await screen.findByRole("table");
    await userEvent.selectOptions(screen.getByLabelText("Module"), "D");
    await userEvent.selectOptions(screen.getByLabelText("Décision"), "SANITIZE");
    await userEvent.selectOptions(screen.getByLabelText("Type d'attaque"), "data_leak");
    await userEvent.selectOptions(screen.getByLabelText("Niveau de risque"), "high");
    await userEvent.click(screen.getByRole("button", { name: "Filtrer" }));
    await screen.findByRole("table");
    expect(queryOf(eventCalls(api).at(-1)!.url)).toMatchObject({ module: "D", decision: "SANITIZE", attackType: "data_leak", riskLevel: "high", page: "0" });
  });

  it("réinitialise les filtres", async () => {
    const { api } = renderApp("/threats", route(page([ev(1)])));
    await screen.findByRole("table");
    await userEvent.selectOptions(screen.getByLabelText("Module"), "A");
    await userEvent.click(screen.getByRole("button", { name: "Filtrer" }));
    await userEvent.click(screen.getByRole("button", { name: "Réinitialiser" }));
    await screen.findByRole("table");
    const last = queryOf(eventCalls(api).at(-1)!.url);
    expect(last.module).toBeUndefined();
    expect(screen.getByLabelText("Module")).toHaveValue("");
  });

  it("pagine : Suivant demande la page suivante", async () => {
    const { api } = renderApp("/threats", route(page([ev(1)], { total: 45 })));
    await screen.findByRole("table");
    expect(screen.getByText(/Page 1 sur 3 — 45 événement\(s\)/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Précédent" })).toBeDisabled();
    await userEvent.click(screen.getByRole("button", { name: "Suivant" }));
    await screen.findByRole("table");
    expect(queryOf(eventCalls(api).at(-1)!.url).page).toBe("1");
  });

  it("est en lecture seule : aucun contrôle de création, modification ou suppression", async () => {
    renderApp("/threats", route(page([ev(1)])));
    await screen.findByRole("table");
    const names = screen.getAllByRole("button").map((b) => b.getAttribute("aria-label") ?? b.textContent ?? "");
    expect(names.join("|")).not.toMatch(/supprim|modifi|édit|delete|ajout|créer/i);
  });

  it("affiche une justification contenant du HTML en texte, sans l'interpréter", async () => {
    renderApp("/threats", route(page([ev(1, { reason: '<img src=x onerror="alert(1)"><b>gras</b>' })])));
    const table = await screen.findByRole("table");
    expect(within(table).getByText('<img src=x onerror="alert(1)"><b>gras</b>')).toBeInTheDocument();
    expect(table.querySelector("img, b")).toBeNull();
  });
});
