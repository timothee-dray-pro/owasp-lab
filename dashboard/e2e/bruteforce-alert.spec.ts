import { mkdirSync } from "node:fs";
import { expect, type Page, test } from "@playwright/test";

const USER = process.env.E2E_USER ?? "analyste";
const PASSWORD = process.env.E2E_PASSWORD ?? "change-me-lab-only";
const FRAMES = process.env.E2E_FRAMES_DIR;

let frame = 0;
async function snap(page: Page): Promise<void> {
  if (!FRAMES) return;
  mkdirSync(FRAMES, { recursive: true });
  await page.screenshot({ path: `${FRAMES}/${String(frame++).padStart(3, "0")}.png` });
}

test("brute force → alerte affichée en direct", async ({ page }) => {
  const started = Date.now();

  await page.goto("/");
  await expect(page.getByRole("button", { name: "Se connecter" })).toBeVisible();
  await snap(page);

  await page.getByLabel("Utilisateur").fill(USER);
  await page.getByLabel("Mot de passe").fill(PASSWORD);
  await snap(page);
  await page.getByRole("button", { name: "Se connecter" }).click();

  await expect(page.getByText("Flux temps réel connecté")).toBeVisible({ timeout: 15_000 });
  await snap(page);

  const feed = page.getByRole("list", { name: "Flux d'alertes" });
  const bruteforceAlerts = feed.getByRole("button", { name: /Brute force depuis/ });
  // Wait for the initial page of alerts, then count the brute force alerts already present.
  await expect(page.getByText(/Aucune alerte|Brute force|Injection|SSRF|Scan/).first()).toBeVisible();
  const before = await bruteforceAlerts.count();

  await page.getByRole("button", { name: "Lancer la démo brute force" }).click();
  await expect(page.getByRole("status")).toContainText("Scénario lancé");
  await snap(page);

  // A *new* alert must be pushed over WebSocket (the rule has a 60 s cooldown per IP).
  await expect(bruteforceAlerts).toHaveCount(before + 1, { timeout: 20_000 });
  const alert = bruteforceAlerts.first();
  await snap(page);

  await alert.click();
  const detail = page.getByRole("complementary", { name: "Détail de l'alerte" });
  await expect(detail.getByTestId("evidence")).toContainText('"auth_failure"');
  await expect(detail.getByTestId("evidence")).toContainText('"admin"');
  await snap(page);

  // Cahier des charges §9 : scénario complet en moins de 30 secondes.
  expect(Date.now() - started).toBeLessThan(30_000);
});

test("le tableau de bord n'est pas accessible sans connexion", async ({ page, request }) => {
  await page.goto("/");
  await expect(page.getByRole("button", { name: "Se connecter" })).toBeVisible();
  await expect(page.getByText("Alertes en direct")).toHaveCount(0);
  expect((await request.get("/api/alerts")).status()).toBe(401);
});
