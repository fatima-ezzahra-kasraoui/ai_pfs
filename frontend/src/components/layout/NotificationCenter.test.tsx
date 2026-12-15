import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { summary } from "../../test/fixtures";
import { mockApi, renderApp } from "../../test/utils";
import type { AppNotification } from "../../services/api";
import { NotificationCenter, destination, relativeTime } from "./NotificationCenter";

const n = (over: Partial<AppNotification> = {}): AppNotification => ({
  id: "11111111-1111-1111-1111-111111111111", category: "phishing", severity: "critical", title: "Phishing detecte : Compte suspendu",
  body: "De PayPal <alerte@paypa1.test>", linkType: "email", linkId: "m9", googleAccount: "agent@ensa.test",
  createdAt: new Date(Date.now() - 120_000).toISOString(), readAt: null, ...over,
});

const page = (items: AppNotification[], unread = items.filter((i) => !i.readAt).length) => ({
  items, unread, hasMore: false, unreadByGroup: { mail: 0, security: unread, approvals: 0, calendar: 0, system: 0 },
});

describe("Centre de notifications", () => {
  it("la cloche affiche le VRAI compteur du serveur, sans notification fictive", async () => {
    renderApp("/", { "GET /api/dashboard/summary": { body: summary() }, "GET /api/notifications/unread-count": { body: { unread: 3, unreadByGroup: {} } } });
    expect(await screen.findByRole("button", { name: "Notifications : 3 non lues" })).toBeInTheDocument();
  });

  it("compteur indisponible : aucun badge inventé", async () => {
    renderApp("/", { "GET /api/dashboard/summary": { body: summary() } });
    expect(await screen.findByRole("button", { name: "Notifications" })).toBeInTheDocument();
  });

  it("ouvre le panneau, filtre, marque comme lue et tout comme lu", async () => {
    let unread = 2;
    const items = [n(), n({ id: "22222222-2222-2222-2222-222222222222", category: "new_email", severity: "info", title: "Nouvel e-mail : Rapport" })];
    const api = mockApi({
      "GET /api/notifications/unread-count": () => ({ body: { unread, unreadByGroup: {} } }),
      "GET /api/notifications": () => ({ body: page(items.map((i, k) => (k < 2 - unread ? { ...i, readAt: "2026-12-15T09:00:00Z" } : i)), unread) }),
      "POST /api/notifications/11111111-1111-1111-1111-111111111111/read": () => { unread = 1; return { body: { unread } }; },
      "POST /api/notifications/read-all": () => { unread = 0; return { body: { updated: 1, unread } }; },
    });
    render(<MemoryRouter><NotificationCenter /></MemoryRouter>);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Notifications : 2 non lues" }));
    const panel = await screen.findByRole("dialog", { name: "Centre de notifications" });
    expect(await within(panel).findByText("Phishing detecte : Compte suspendu")).toBeInTheDocument();
    expect(within(panel).getAllByText("De PayPal <alerte@paypa1.test>")[0].tagName).toBe("SPAN"); // texte, jamais du HTML
    await user.click(within(panel).getByRole("button", { name: "Marquer « Phishing detecte : Compte suspendu » comme lue" }));
    expect(api.calls.some((c) => c.method === "POST" && c.url.endsWith("/11111111-1111-1111-1111-111111111111/read"))).toBe(true);
    await user.click(within(panel).getByRole("button", { name: /^Sécurité/ }));
    expect(api.calls.some((c) => c.url.includes("group=security"))).toBe(true);
    await user.click(within(panel).getByRole("button", { name: /Tout marquer comme lu/ }));
    expect(api.calls.some((c) => c.method === "POST" && c.url.includes("/read-all?group=security"))).toBe(true);
  });

  it("navigation vers l'élément concerné", () => {
    expect(destination(n({ linkType: "approval", linkId: "abc" }))).toEqual({ internal: "/approvals?id=abc" });
    expect(destination(n({ linkType: "conversation", linkId: "c1" }))).toEqual({ internal: "/workspace?conversation=c1" });
    expect(destination(n())).toEqual({ external: "https://mail.google.com/mail/u/0/#all/m9" });
    expect(destination(n({ linkId: "javascript:alert(1)" }))).toBeNull(); // identifiant Gmail invalide : aucun lien
    expect(destination(n({ linkType: null }))).toBeNull();
  });

  it("dates relatives", () => {
    const now = Date.parse("2026-12-15T10:00:00Z");
    expect(relativeTime("2026-12-15T09:59:30Z", now)).toBe("à l'instant");
    expect(relativeTime("2026-12-15T09:45:00Z", now)).toBe("il y a 15 min");
    expect(relativeTime("2026-12-15T07:00:00Z", now)).toBe("il y a 3 h");
  });
});
