import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Markdown } from "./Markdown";

describe("Markdown sûr", () => {
  it("rend listes, gras, code en ligne et tableaux", () => {
    const { container } = render(<Markdown text={"1. **Réunion** — jeudi\n2. Facture `T3`\n\n| a | b |\n|---|---|\n| 1 | 2 |"} />);
    expect(container.querySelectorAll("ol li")).toHaveLength(2);
    expect(container.querySelector("strong")?.textContent).toBe("Réunion");
    expect(container.querySelector("code")?.textContent).toBe("T3");
    expect(container.querySelectorAll("table tbody td")).toHaveLength(2);
  });

  it("n'interprète jamais le HTML brut", () => {
    const { container } = render(<Markdown text={'<img src=x onerror="alert(1)"> <script>alert(1)</script>'} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(container.textContent).toContain("<script>alert(1)</script>");
  });

  it("ne rend cliquables que les liens http(s)", () => {
    const { container } = render(<Markdown text={"[ok](https://example.com) [mal](javascript:alert(1)) [data](data:text/html,x)"} />);
    const links = container.querySelectorAll("a");
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute("href", "https://example.com");
    expect(links[0]).toHaveAttribute("rel", expect.stringContaining("noopener"));
    expect(container.textContent).toContain("[mal](javascript:alert(1))");
  });

  it("garde le contenu d'un bloc de code littéral et gère un bloc non fermé", () => {
    render(<Markdown text={"```js\nconst a = **x**;\n<b>no</b>"} />);
    expect(screen.getByText(/const a = \*\*x\*\*;/)).toBeInTheDocument();
  });
});
