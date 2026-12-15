import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { makeAlert } from "../test/fixtures";
import { AlertDetail } from "./AlertDetail";

describe("AlertDetail", () => {
  it("invite à choisir une alerte", () => {
    render(<AlertDetail alert={null} />);
    expect(screen.getByText(/Sélectionne une alerte/)).toBeInTheDocument();
  });

  it("affiche la preuve brute en JSON", () => {
    render(<AlertDetail alert={makeAlert()} />);
    expect(screen.getByRole("heading", { name: "Brute force depuis 127.0.0.1" })).toBeInTheDocument();
    expect(screen.getByText("127.0.0.1")).toBeInTheDocument();
    const evidence = screen.getByTestId("evidence");
    expect(JSON.parse(evidence.textContent ?? "")).toEqual(makeAlert().evidence);
  });
});
