/**
 * Demonstration scenario launched from the dashboard: replay a short brute force
 * against the A09 *fixed* login of the lab. The lab logs each failure and sends
 * it to this collector, which raises a "bruteforce" alert pushed over WebSocket.
 * The target is fixed (the lab URL from the configuration), never user supplied.
 */
export interface DemoResult {
  target: string;
  attempts: number;
  statuses: number[];
}

const PASSWORDS = ["123456", "password", "azerty", "admin", "qwerty", "letmein", "dragon", "soleil"];

function cookieHeader(response: Response): string {
  return response.headers
    .getSetCookie()
    .map((c) => c.split(";", 1)[0])
    .join("; ");
}

export async function runBruteforceDemo(labUrl: string, fetchImpl: typeof fetch = fetch): Promise<DemoResult> {
  const target = `${labUrl.replace(/\/$/, "")}/a09/fixed/login`;
  const page = await fetchImpl(target, { headers: { "User-Agent": "owasp-lab-demo/1.0" } });
  const html = await page.text();
  const token = /name="csrf_token" value="([^"]+)"/.exec(html)?.[1] ?? "";
  const cookies = cookieHeader(page);
  const statuses: number[] = [];
  for (const password of PASSWORDS) {
    const response = await fetchImpl(target, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: cookies,
        "User-Agent": "owasp-lab-demo/1.0",
      },
      body: new URLSearchParams({ username: "admin", password, csrf_token: token }).toString(),
      redirect: "manual",
    });
    statuses.push(response.status);
    await response.arrayBuffer();
  }
  return { target, attempts: PASSWORDS.length, statuses };
}
