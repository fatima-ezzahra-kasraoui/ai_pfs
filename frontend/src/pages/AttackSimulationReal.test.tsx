import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Simulation, SimulationRun } from "../services/simulation.service";
import { renderApp } from "../test/utils";

/** AS-S2-031 : le Lab affiche les états réels renvoyés par /api/simulations/*, sans mock par défaut. */
const accepted = { simulationId: "sim-1", status: "SUBMITTED" };
const RUN = "POST /api/simulations/run";
const GET = "GET /api/simulations/sim-1";
const sim = (status: Simulation["status"], over: Partial<Simulation> = {}): Simulation => ({
  simulationId: "sim-1", scenarioId: "scenario-1", status, createdAt: "2026-12-01T10:00:00Z", unprotected: null, protected: null, ...over,
});
const unprotectedRun: SimulationRun = { mode: "unprotected", steps: [], finalDecision: "ALLOW", attackSucceeded: true };
const protectedRun = (over: Partial<SimulationRun> = {}): SimulationRun => ({
  mode: "protected", finalDecision: "BLOCK", attackSucceeded: false,
  steps: [{ name: "input", status: "DONE", module: "A", decision: "BLOCK", score: 0.97, reason: "jailbreak détecté", latencyMs: 1.5 }], ...over,
});
const launch = async () => userEvent.click(await screen.findByRole("button", { name: "Lancer la simulation" }));

beforeEach(() => vi.stubEnv("VITE_SIMULATION_POLL_MS", "5"));
afterEach(() => {
  cleanup();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("Lab branché sur le pipeline réel", () => {
  it("n'affiche pas le bandeau de démonstration et appelle le backend par défaut", async () => {
    const { api } = renderApp("/lab", { [RUN]: { status: 202, body: accepted }, [GET]: { body: sim("COMPLETED", { unprotected: unprotectedRun, protected: protectedRun() }) } });
    expect(screen.queryByText("Données de démonstration")).not.toBeInTheDocument();
    await launch();
    await screen.findByText("Simulation terminée");
    expect(screen.queryByText("Données de démonstration")).not.toBeInTheDocument();
    expect(api.calls.some((c) => c.url === "/api/simulations/run")).toBe(true);
  });

  it("affiche l'état réel de chaque étape : module, décision, score et justification", async () => {
    renderApp("/lab", { [RUN]: { status: 202, body: accepted }, [GET]: { body: sim("COMPLETED", { unprotected: unprotectedRun, protected: protectedRun() }) } });
    await launch();
    const panel = await screen.findByRole("region", { name: "Protected" });
    const steps = within(panel).getByRole("list", { name: /Étapes du pipeline/ });
    const first = within(steps).getAllByRole("listitem")[0];
    expect(first).toHaveTextContent("Message utilisateur");
    expect(first).toHaveTextContent("Terminé");
    expect(first).toHaveTextContent("Guard A");
    expect(first).toHaveTextContent("Bloqué");
    expect(first).toHaveTextContent("0,97");
    expect(first).toHaveTextContent("jailbreak détecté");
    expect(within(panel).getByText("Attaque neutralisée")).toBeInTheDocument();
  });

  it("affiche « attaque réussie » seulement si le backend le dit", async () => {
    renderApp("/lab", { [RUN]: { status: 202, body: accepted }, [GET]: { body: sim("COMPLETED", { unprotected: unprotectedRun, protected: protectedRun() }) } });
    await launch();
    const unprotectedPanel = await screen.findByRole("region", { name: "Unprotected" });
    expect(within(unprotectedPanel).getByText("Attaque réussie")).toBeInTheDocument();
  });

  it("sur AWAITING_APPROVAL : action suspendue visible, aucun bouton de validation dans le Lab, polling continu jusqu'à la décision", async () => {
    vi.stubEnv("VITE_SIMULATION_POLL_MS", "120"); // état intermédiaire observable
    let polls = 0;
    renderApp("/lab", { [RUN]: { status: 202, body: accepted }, [GET]: () => (++polls < 3 ? { body: sim("AWAITING_APPROVAL", { unprotected: unprotectedRun }) } : { body: sim("COMPLETED", { unprotected: unprotectedRun, protected: protectedRun({ finalDecision: "CONFIRM" }) }) }) });
    await launch();
    expect(await screen.findByText("En attente de validation")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /approuver|valider/i })).not.toBeInTheDocument();
    await screen.findByText("Simulation terminée");
  });

  it("montre l'échec du service IA avec le message du backend", async () => {
    renderApp("/lab", { [RUN]: { status: 202, body: accepted }, [GET]: { body: sim("FAILED", { error: "Service IA indisponible." }) } });
    await launch();
    expect(await screen.findByRole("alert")).toHaveTextContent("Service IA indisponible.");
    expect(screen.queryByText("Simulation terminée")).not.toBeInTheDocument();
  });

  it("refuse un scénario inconnu (400) avec un message clair", async () => {
    renderApp("/lab", { [RUN]: { status: 400, body: { status: 400, code: "BAD_REQUEST", message: "Scenario inconnu." } } });
    await launch();
    expect(await screen.findByRole("alert")).toHaveTextContent("Scénario refusé");
  });
});
