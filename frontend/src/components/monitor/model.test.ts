import { describe, expect, it } from "vitest";
import { EMPTY_FILTERS, type MonitorEvent } from "./types";
import { activeFilterCount, applyFilters, countInWindow, normalizeEvent, parseTime, perMinuteBuckets, shortId, sortDesc } from "./model";

const NOW = Date.parse("2026-12-01T12:00:00Z");
const raw = (over = {}) => ({ id: "e1", timestamp: "2026-12-01T11:59:30.123Z", actor: "Non renseigne", action: "tool_abuse", module: "C", decision: "BLOCK", result: "high", reference: "corr-1", details: undefined, ...over });
const ev = (id: string, ageSec: number, over: Partial<MonitorEvent> = {}): MonitorEvent => ({ id, timestamp: new Date(NOW - ageSec * 1000).toISOString(), ts: NOW - ageSec * 1000, module: "A", category: "none", risk: "low", decision: "ALLOW", reference: `ref-${id}`, agent: null, ...over });

describe("normalisation des événements d'audit", () => {
  it("projette uniquement les champs réellement fournis", () => {
    const e = normalizeEvent(raw() as never)!;
    expect(e).toMatchObject({ id: "e1", module: "C", category: "tool_abuse", risk: "high", decision: "BLOCK", reference: "corr-1", agent: null });
    expect(e.ts).toBe(Date.parse("2026-12-01T11:59:30.123Z"));
    expect(Object.keys(e).sort()).toEqual(["agent", "category", "decision", "id", "module", "reference", "risk", "timestamp", "ts"]); // ni score, ni règle, ni latence inventés
  });
  it("traite l'acteur « Non renseigne » comme absent, et garde un vrai acteur", () => {
    expect(normalizeEvent(raw({ actor: "Non renseigne" }) as never)!.agent).toBeNull();
    expect(normalizeEvent(raw({ actor: "Mail Assistant" }) as never)!.agent).toBe("Mail Assistant");
  });
  it("n'invente pas de niveau « critique » : un risque hors contrat devient absent", () => {
    expect(normalizeEvent(raw({ result: "critical" }) as never)!.risk).toBeNull();
    expect(normalizeEvent(raw({ result: "medium" }) as never)!.risk).toBe("medium");
  });
  it("utilise l'id comme référence si elle manque et écarte les lignes inexploitables", () => {
    expect(normalizeEvent(raw({ reference: "" }) as never)!.reference).toBe("e1");
    expect(normalizeEvent(raw({ timestamp: "pas une date" }) as never)).toBeNull();
    expect(normalizeEvent(raw({ id: 5 }) as never)).toBeNull();
    expect(normalizeEvent(null as never)).toBeNull();
  });
  it("lit une date ISO, des secondes ou des millisecondes depuis l'epoch", () => {
    expect(parseTime("2026-12-01T12:00:00Z")).toBe(NOW);
    expect(parseTime(NOW / 1000)).toBe(NOW);
    expect(parseTime(NOW)).toBe(NOW);
    expect(parseTime(undefined)).toBeNaN();
  });
  it("trie du plus récent au plus ancien, de façon stable", () => {
    expect(sortDesc([ev("a", 30), ev("b", 5), ev("c", 5)]).map((e) => e.id)).toEqual(["b", "c", "a"]);
  });
});

describe("filtres", () => {
  const data = [
    ev("1", 10, { decision: "BLOCK", module: "C", category: "tool_abuse", risk: "high" }),
    ev("2", 20, { decision: "ALLOW", module: "A" }),
    ev("3", 400, { decision: "SANITIZE", module: "B", category: "indirect_injection", risk: "medium" }),
    ev("4", 7200, { decision: "CONFIRM", module: "A", category: "direct_injection", risk: "medium", reference: "needle-42" }),
  ];
  const ids = (f: Partial<typeof EMPTY_FILTERS>) => applyFilters(data, { ...EMPTY_FILTERS, ...f }, NOW).map((e) => e.id);
  it("sans filtre, tout passe", () => expect(ids({})).toEqual(["1", "2", "3", "4"]));
  it("filtre par décision, guard, catégorie et risque", () => {
    expect(ids({ decision: "BLOCK" })).toEqual(["1"]);
    expect(ids({ guard: "A" })).toEqual(["2", "4"]);
    expect(ids({ category: "indirect_injection" })).toEqual(["3"]);
    expect(ids({ risk: "medium" })).toEqual(["3", "4"]);
  });
  it("filtre par période relative", () => {
    expect(ids({ window: "5m" })).toEqual(["1", "2"]);
    expect(ids({ window: "1h" })).toEqual(["1", "2", "3"]);
    expect(ids({ window: "24h" })).toEqual(["1", "2", "3", "4"]);
  });
  it("recherche par identifiant de corrélation, sans casse, et combine les critères", () => {
    expect(ids({ search: "NEEDLE" })).toEqual(["4"]);
    expect(ids({ search: "needle", decision: "BLOCK" })).toEqual([]);
  });
  it("compte les filtres actifs", () => {
    expect(activeFilterCount(EMPTY_FILTERS)).toBe(0);
    expect(activeFilterCount({ ...EMPTY_FILTERS, decision: "BLOCK", window: "1h", search: " " })).toBe(2);
  });
});

describe("indicateurs calculés sur les événements chargés", () => {
  const data = [ev("1", 30, { decision: "BLOCK" }), ev("2", 100, { decision: "BLOCK" }), ev("3", 200), ev("4", 1200, { decision: "BLOCK" })];
  it("compte une fenêtre complète quand tout l'historique est chargé", () => {
    expect(countInWindow(data, NOW, 900_000, 4, (e) => e.decision === "BLOCK")).toEqual({ count: 2, complete: true });
  });
  it("marque la fenêtre comme tronquée si l'historique chargé ne la couvre pas", () => {
    const recent = [ev("1", 30), ev("2", 100)];
    expect(countInWindow(recent, NOW, 900_000, 500)).toEqual({ count: 2, complete: false });
    expect(countInWindow([...recent, ev("old", 4000)], NOW, 900_000, 500).complete).toBe(true); // un événement plus ancien que la fenêtre la borne
  });
  it("répartit par minute sur 15 minutes (index 14 = minute en cours)", () => {
    const b = perMinuteBuckets(data, NOW, 15);
    expect(b).toHaveLength(15);
    expect(b[14]).toBe(1); // 30 s
    expect(b[13]).toBe(1); // 100 s
    expect(b[11]).toBe(1); // 200 s
    expect(b.reduce((a, c) => a + c, 0)).toBe(3); // 1200 s = 20 min : hors fenêtre
  });
  it("tronque les identifiants longs sans toucher aux courts", () => {
    expect(shortId("930d6eaf-14f4-733f-3e7d-1bfbc7a2ea20")).toBe("930d6e…ea20");
    expect(shortId("short-id")).toBe("short-id");
  });
});
