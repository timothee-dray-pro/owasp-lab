import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { makeAlert } from "../test/fixtures";
import { AlertFeed } from "./AlertFeed";

describe("AlertFeed", () => {
  it("affiche un message quand il n'y a aucune alerte", () => {
    render(<AlertFeed alerts={[]} selectedId={null} onSelect={vi.fn()} />);
    expect(screen.getByText(/Aucune alerte/)).toBeInTheDocument();
  });

  it("liste les alertes avec sévérité, règle et module", () => {
    const alerts = [
      makeAlert(),
      makeAlert({ _id: "2", rule: "ssrf", severity: "critical", title: "SSRF : requête sortante vers 127.0.0.1", module: "a10" }),
    ];
    render(<AlertFeed alerts={alerts} selectedId="2" onSelect={vi.fn()} />);
    const items = within(screen.getByRole("list", { name: "Flux d'alertes" })).getAllByRole("button");
    expect(items).toHaveLength(2);
    expect(items[0]).toHaveTextContent("Élevée");
    expect(items[0]).toHaveTextContent("Brute force · A09 · 8 événement(s)");
    expect(items[1]).toHaveTextContent("Critique");
    expect(items[1]).toHaveAttribute("aria-current", "true");
  });

  it("signale l'alerte choisie", async () => {
    const onSelect = vi.fn();
    const alert = makeAlert();
    render(<AlertFeed alerts={[alert]} selectedId={null} onSelect={onSelect} />);
    await userEvent.click(screen.getByRole("button", { name: /Brute force depuis/ }));
    expect(onSelect).toHaveBeenCalledWith(alert);
  });
});
