import { describe, expect, it } from "vitest";
import { createObsLogger } from "../../log.js";
import { stubToken, stubVerifier } from "../__fixtures__/signing.js";
import { IntentSigner } from "../intent.js";
import { HOST, loadedConfig, NOW, OPERATORS, ROSTER, VIEWER } from "../pages/__fixtures__/console.js";
import { INSTALL_ROUTES } from "../pages/install.js";
import { handleConsoleRequest, type RawRequest } from "../server.js";
import type { ConsoleDeps } from "../types.js";
import { SESSION_ROUTES } from "./session.js";

// The console's own session routes, driven through the server the way a browser reaches them.

const identity = stubVerifier("alb-cognito");
const intents = new IntentSigner(Buffer.alloc(32, 7));

// The chrome's setup banner comes from the board, and a board is only rewritten by a run: after Finish it still says
// "Setup is still open. Continue at /install" for up to one whole schedule interval.
const SETUP_OPEN = {
  dashboard: () => Promise.resolve({ setup_open_since: "2026-09-09T06:04:10Z" }),
} as unknown as ConsoleDeps["store"];

function deps(store: ConsoleDeps["store"] = {} as ConsoleDeps["store"]): ConsoleDeps {
  return {
    config: loadedConfig(),
    // The setup page counts the passkeys that can sign, which is the file's plus the credential ledger's. These
    // routes read no ledger, so the resolved set is the file itself.
    store: Object.assign({ operators: () => Promise.resolve(OPERATORS) }, store) as ConsoleDeps["store"],
    operators: OPERATORS,
    people: ROSTER,
    identity,
    intents,
    log: createObsLogger({ level: "silent" }),
    clock: () => NOW,
    newDecisionId: () => "D-0",
    newEnrolmentId: () => "E-0",
  };
}

async function get(path: string, store?: ConsoleDeps["store"]) {
  const raw: RawRequest = {
    method: "GET",
    url: path,
    body: "",
    headers: { host: HOST, [identity.header]: stubToken(VIEWER) },
  };
  return await handleConsoleRequest(raw, deps(store), SESSION_ROUTES);
}

describe("a form sent after the sign-in ended", () => {
  it("tells the person at the first signature what to do next, and leads back to the form", async () => {
    const res = await handleConsoleRequest(
      { method: "POST", url: "/genesis/draft", body: "words=abandon+ability", headers: { host: HOST } },
      deps(),
      SESSION_ROUTES,
    );
    expect(res.status).toBe(401);
    expect(res.body).toContain("You were signed out. Sign in again and paste the words once more.");
    expect(res.body).toContain('href="/genesis">Sign in again</a>');
    expect(res.body).not.toContain("abandon");
    expect(res.body).not.toContain("runbooks/");
  });
});

// /install is the Install page, not a tombstone. While setup is open the load balancer
// still answers /install from the setup responder; once Finish removes that rule, every bookmark, launch output and old
// banner lands on the console's Install page, which reads like the install, not like a broken one, and does not carry
// the board's "Continue at /install" banner above itself.
describe("/install after setup closes", () => {
  async function getAll(path: string, store?: ConsoleDeps["store"]) {
    const raw: RawRequest = {
      method: "GET",
      url: path,
      body: "",
      headers: { host: HOST, [identity.header]: stubToken(VIEWER) },
    };
    return await handleConsoleRequest(raw, deps(store), [...SESSION_ROUTES, ...INSTALL_ROUTES]);
  }

  it("answers GET /install with the Install page, and /setup with a redirect to it", async () => {
    for (const path of ["/install", "/install/"]) {
      const res = await getAll(path);
      expect(res.status, path).toBe(200);
      expect(res.body, path).toContain("<h1>Install</h1>");
      expect(res.body, path).not.toContain("Page not found.");
    }
    const setup = await getAll("/setup");
    expect([setup.status, setup.headers.location]).toEqual([301, "/install#placement"]);
  });

  // Install counts the newest full scan's reads from the board: a store with no board reader, or a board with no
  // coverage, leaves that count not read, never a 500.
  it("renders Install with no board reader, and with a board that carries no coverage", async () => {
    expect((await getAll("/install")).status).toBe(200);
    expect((await getAll("/install", SETUP_OPEN)).status).toBe(200);
  });

  it("does not carry the board's 'continue at /install' banner above the Install page", async () => {
    const res = await getAll("/install", SETUP_OPEN);
    expect(res.status).toBe(200);
    expect(res.body).not.toContain("Setup is still open");
    expect(res.body).not.toContain('class="setup-banner"');
  });

  it("still answers an unknown path with not found, and reads nothing to say either", async () => {
    const missing = await get("/installer");
    expect(missing.status).toBe(404);
    expect(missing.body).toContain("<h1>Page not found.</h1>");
    expect(missing.body).toContain('<p class="error-back"><a href="/">Home</a><a href="/findings">Findings</a></p>');
  });
});

describe("unauthenticated sign-in help", () => {
  it("answers GET /sign-in-help with 200 before authentication with generic guidance and zero install facts", async () => {
    const res = await handleConsoleRequest(
      { method: "GET", url: "/sign-in-help", body: "", headers: { host: HOST } },
      deps(),
      SESSION_ROUTES,
    );
    expect(res.status).toBe(200);
    expect(res.body).toContain("Sign in to Warden");
    expect(res.body).toContain("Warden");
    expect(res.body).toContain(
      "The invitation mail and setup&#39;s last screen give your console address and the sign-in address: check the address bar against them.",
    );
    expect(res.body).toContain("7 days");
    expect(res.body).toContain("temporary password");
    expect(res.body).toContain("16");
    expect(res.body).toContain("authenticator app");
    expect(res.body).toContain(
      "Only the person who installed Warden needs the setup words. Never send them to anyone.",
    );
    expect(res.body).not.toMatch(/2[0-9] setup words|13 setup words/);
    // A command stands alone: no sentence punctuation is left under it.
    expect(res.body).not.toMatch(/<\/button><\/span>\s*\./);
    expect(res.body).toContain("passkey");
    expect(res.body).toContain("warden door reissue");
    expect(res.body).toContain("--reset-used");
    const doors = (res.body.match(/<span class="terminal-command">[\s\S]*?<\/button><\/span>/g) ?? []).filter((block) =>
      block.includes("warden door reissue"),
    );
    expect(doors).toHaveLength(2);
    for (const block of doors) {
      expect(block).toContain(`warden door reissue &quot;\${WARDEN_YOUR_EMAIL:?Set WARDEN_YOUR_EMAIL}&quot;`);
      expect(block.includes("Danger. Resets sign-in credentials.")).toBe(block.includes("--reset-used"));
      expect(block.includes("Danger.")).toBe(block.includes("--reset-used"));
    }
    expect(res.body).not.toContain("<nav");

    // Unauthenticated help page must expose zero install-specific facts.
    expect(res.body).not.toContain("abcdefgh");
    expect(res.body).not.toContain("9012");
    expect(res.body).not.toContain("123456789012");
    expect(res.body).not.toContain("eu-central-1");
    expect(res.body).not.toContain("wardensec-edge-abcdefgh");
    expect(res.body).not.toContain(HOST);
  });

  it("rejects unauthenticated POST /sign-in-help with 401", async () => {
    const res = await handleConsoleRequest(
      { method: "POST", url: "/sign-in-help", body: "", headers: { host: HOST } },
      deps(),
      SESSION_ROUTES,
    );
    expect(res.status).toBe(401);
  });
});
