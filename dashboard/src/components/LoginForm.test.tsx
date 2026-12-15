import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { LoginForm } from "./LoginForm";

describe("LoginForm", () => {
  it("envoie l'utilisateur et le mot de passe", async () => {
    const onLogin = vi.fn().mockResolvedValue(undefined);
    render(<LoginForm onLogin={onLogin} />);
    await userEvent.type(screen.getByLabelText("Utilisateur"), "analyste");
    await userEvent.type(screen.getByLabelText("Mot de passe"), "secret");
    await userEvent.click(screen.getByRole("button", { name: "Se connecter" }));
    expect(onLogin).toHaveBeenCalledWith("analyste", "secret");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("affiche une erreur générique si la connexion échoue", async () => {
    render(<LoginForm onLogin={vi.fn().mockRejectedValue(new Error("401"))} />);
    await userEvent.type(screen.getByLabelText("Utilisateur"), "x");
    await userEvent.type(screen.getByLabelText("Mot de passe"), "y");
    await userEvent.click(screen.getByRole("button", { name: "Se connecter" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Identifiants invalides");
  });

  it("masque le mot de passe", () => {
    render(<LoginForm onLogin={vi.fn()} />);
    expect(screen.getByLabelText("Mot de passe")).toHaveAttribute("type", "password");
  });
});
