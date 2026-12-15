import { describe, expect, it } from "vitest";
import { runBruteforceDemo } from "../src/demo.js";
import { loadConfig } from "../src/config.js";

describe("scénario de démonstration", () => {
  it("récupère le jeton CSRF et le cookie puis envoie 8 tentatives", async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const fakeFetch = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), init });
      if (!init?.method) {
        return new Response('<input type="hidden" name="csrf_token" value="tok123">', {
          headers: { "Set-Cookie": "a09_fixed_session=abc; HttpOnly; Path=/" },
        });
      }
      return new Response("Accès refusé", { status: 403 });
    }) as typeof fetch;

    const result = await runBruteforceDemo("http://lab:5000/", fakeFetch);
    expect(result.target).toBe("http://lab:5000/a09/fixed/login");
    expect(result.statuses).toEqual(Array(8).fill(403));
    const post = calls[1];
    expect(post?.init?.method).toBe("POST");
    expect(String(post?.init?.body)).toContain("csrf_token=tok123");
    expect((post?.init?.headers as Record<string, string>).Cookie).toBe("a09_fixed_session=abc");
  });

  it("lit la configuration depuis l'environnement", () => {
    const config = loadConfig({ PORT: "4100", COLLECTOR_API_KEY: "k", SESSION_SECRET: "s", SECURE_COOKIES: "true" });
    expect(config).toMatchObject({ port: 4100, apiKey: "k", secureCookies: true, dashboardUser: "analyste" });
  });
});
