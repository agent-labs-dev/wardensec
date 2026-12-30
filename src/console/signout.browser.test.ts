// biome-ignore lint/style/noRestrictedImports: test only. Drives a real headless Chrome over its DevTools pipe
import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, rmSync } from "node:fs";
import type { Readable, Writable } from "node:stream";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { handleSignerRequest } from "../signer/server.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { browserHeaders, consoleHarness, type Harness, HOST, SIGN_HOST, VIEWER } from "./__fixtures__/signing.js";
import { CLIENT_ID, COGNITO_DOMAIN } from "./pages/__fixtures__/console.js";
import { handleConsoleRequest } from "./server.js";

// Browsers apply form-action to every redirect after a form post, so only a browser can show that the console's policy
// lets its own sign-out finish. Chrome asks for the real https addresses; the console's and the signer's own handlers
// answer, and the two fixed pages that belong to AWS (Cognito's /logout, the load balancer's /signed-out) are stood in.
const REQUIRED = process.env.WD_BROWSER_REQUIRED === "1";
const CHROME = [process.env.WD_CHROME, "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"].find(
  (p): p is string => p !== undefined && p !== "" && existsSync(p),
);
const HOME = `https://${HOST}/`;
const SIGNED_OUT = `https://${HOST}/signed-out`;
const WAIT = { timeout: 15_000, interval: 100 };

interface Answer {
  status: number;
  headers: Record<string, string>;
  body: string | Uint8Array;
  setCookie?: readonly string[];
}
interface Paused {
  requestId: string;
  request: { url: string; method: string; headers: Record<string, string>; postData?: string };
}
interface Message {
  id?: number;
  method?: string;
  params?: unknown;
  result?: unknown;
  error?: unknown;
}

const page = (body: string): Answer => ({
  status: 200,
  headers: { "content-type": "text/html" },
  body: `<!doctype html><title>Warden</title>${body}`,
});

async function answer(h: Harness, { request }: Paused): Promise<Answer> {
  const url = new URL(request.url);
  const path = `${url.pathname}${url.search}`;
  if (url.origin === `https://${HOST}`) {
    if (path === "/signed-out") return page("<h1>You are signed out of Warden</h1>");
    if (request.method !== "GET" && request.method !== "POST") throw new Error(`unexpected ${request.method} ${path}`);
    const out = await handleConsoleRequest(
      {
        method: request.method,
        url: path,
        headers: browserHeaders(h.deps.identity, VIEWER, request.method, path),
        body: request.postData ?? "",
      },
      h.deps,
    );
    return { ...out, body: out.bytes ?? out.body };
  }
  if (url.origin === `https://${SIGN_HOST}`) {
    return handleSignerRequest(
      { method: request.method, url: path, headers: { host: SIGN_HOST, "sec-fetch-site": "same-site" } },
      {
        consoleHostname: HOST,
        signingHostname: SIGN_HOST,
        instanceId: h.deps.config.config.instance_id,
        loginOrigin: `https://${COGNITO_DOMAIN}`,
      },
    );
  }
  if (url.origin === `https://${COGNITO_DOMAIN}` && url.pathname === "/logout") {
    expect(url.searchParams.get("client_id")).toBe(CLIENT_ID);
    return { status: 302, headers: { location: url.searchParams.get("logout_uri") ?? "" }, body: "" };
  }
  throw new Error(`unexpected request to ${url.origin}`);
}

describe.skipIf(CHROME === undefined && !REQUIRED)("signing out in Chrome", () => {
  let h: Harness;
  let chrome: ChildProcess;
  let profile = "";
  let next = 0;
  const waiting = new Map<number, { ok: (v: unknown) => void; ko: (e: Error) => void }>();
  const documents: string[] = [];
  const failures: string[] = [];

  const send = <T>(method: string, params: object = {}, sessionId?: string): Promise<T> =>
    new Promise<T>((ok, ko) => {
      const id = ++next;
      waiting.set(id, { ok: ok as (v: unknown) => void, ko });
      (chrome.stdio[3] as Writable).write(`${JSON.stringify({ id, method, params, sessionId })}\0`);
    });

  const fulfil = async (paused: Paused, sessionId?: string) => {
    const { method, url } = paused.request;
    if (/^https:\/\/[^/]+\/(?:$|signout|signed-out|logout)/.test(url)) documents.push(`${method} ${url.split("?")[0]}`);
    const out = await answer(h, paused);
    const headers = Object.entries(out.headers).map(([name, value]) => ({ name, value }));
    for (const value of out.setCookie ?? []) headers.push({ name: "set-cookie", value });
    await send(
      "Fetch.fulfillRequest",
      {
        requestId: paused.requestId,
        responseCode: out.status,
        responseHeaders: headers,
        body: Buffer.from(out.body).toString("base64"),
      },
      sessionId,
    );
  };

  const receive = (m: Message & { sessionId?: string }) => {
    const w = m.id === undefined ? undefined : waiting.get(m.id);
    if (m.id !== undefined && w !== undefined) {
      waiting.delete(m.id);
      if (m.error === undefined) w.ok(m.result);
      else w.ko(new Error(JSON.stringify(m.error)));
    } else if (m.method === "Fetch.requestPaused") {
      // A page that navigates away takes its own open requests with it: Chrome then refuses the answer to them.
      fulfil(m.params as Paused, m.sessionId).catch((e: unknown) => {
        if (!String(e).includes("Invalid InterceptionId")) failures.push(String(e));
      });
    }
  };

  beforeAll(async () => {
    if (CHROME === undefined) throw new Error("WD_BROWSER_REQUIRED=1 and no Chrome found; set WD_CHROME");
    h = await consoleHarness();
    profile = makeTempDir("wd-signout-");
    const args = ["--headless=new", "--remote-debugging-pipe", "--no-sandbox", "--disable-gpu", "--no-first-run"];
    chrome = spawn(CHROME, [...args, `--user-data-dir=${profile}`, "about:blank"], {
      stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"],
      detached: true,
    });
    let buf = Buffer.alloc(0);
    (chrome.stdio[4] as Readable).on("data", (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      for (let at = buf.indexOf(0); at >= 0; at = buf.indexOf(0)) {
        const line = buf.subarray(0, at).toString("utf8");
        buf = buf.subarray(at + 1);
        receive(JSON.parse(line));
      }
    });
  }, 60_000);

  afterAll(async () => {
    if (chrome === undefined) return;
    const done = chrome.exitCode !== null || chrome.signalCode !== null;
    const gone = done ? Promise.resolve() : new Promise((ok) => chrome.once("exit", ok));
    // Chrome's helpers can outlive the browser and keep writing the profile: end the whole group before removing it.
    try {
      if (chrome.pid !== undefined) process.kill(-chrome.pid, "SIGKILL");
    } catch {
      // the group is already gone
    }
    await gone;
    rmSync(profile, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  });

  it("goes from the button through the signing host and Cognito to the signed-out page", async () => {
    const { targetId } = await send<{ targetId: string }>("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await send<{ sessionId: string }>("Target.attachToTarget", { targetId, flatten: true });
    const evaluate = async (expression: string) =>
      (
        await send<{ result: { value?: unknown } }>(
          "Runtime.evaluate",
          { expression, returnByValue: true, userGesture: true },
          sessionId,
        )
      ).result.value;
    await send("Fetch.enable", { patterns: [{ urlPattern: "*" }] }, sessionId);
    await send("Page.navigate", { url: HOME }, sessionId);
    const button = `document.querySelector('form.signout button')`;
    await expect.poll(() => evaluate(`document.readyState === 'complete' && ${button} !== null`), WAIT).toBe(true);

    await evaluate(`${button}.click()`);
    await expect.poll(() => evaluate("location.href"), WAIT).toBe(SIGNED_OUT);
    expect(documents).toEqual([
      `GET ${HOME}`,
      `POST https://${HOST}/signout`,
      `GET https://${SIGN_HOST}/signout`,
      `GET https://${COGNITO_DOMAIN}/logout`,
      `GET ${SIGNED_OUT}`,
    ]);
    expect(failures).toEqual([]);
  }, 60_000);
});
