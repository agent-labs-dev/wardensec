import { randomBytes, timingSafeEqual } from "node:crypto";
import { once } from "node:events";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { Manifest, ReleaseBinding } from "./contract.js";
import { holdTrialViewer, readTrialSnapshot, removeTrialSnapshot, snapshotUnchanged } from "./files.js";
import type { TrialKeys } from "./seal.js";
import { coveragePage, launchPage, viewerRefusalPage } from "./viewer-page.js";

const loopback = "127.0.0.1";
const minute = 60 * 1000;
const exchangeMs = 2 * minute;
const idleMs = 15 * minute;
const maximumMs = 60 * minute;

const refusals = {
  active: "A local session is still active. Open the snapshot after it ends.",
  invalid: "The local snapshot could not be checked. No results are available.",
  missing: "There is no saved local snapshot.",
  expired: "The local snapshot expired and was removed.",
  cleanup: "The local snapshot expired and could not be removed.",
  listen: "The local viewer could not open a loopback listener.",
} as const;

function refused(reason: keyof typeof refusals) {
  return { kind: "refused" as const, reason, message: refusals[reason] };
}

/** Report the timer that closed the viewer separately from an explicit finish. */
export type ViewerClose = "closed" | "unopened" | "idle" | "expired" | "cleanup-failed";

export interface TrialViewer {
  readonly kind: "open";
  readonly url: string;
  readonly done: Promise<ViewerClose>;
  close(): Promise<void>;
  clear(): Promise<void>;
}

export interface TrialViewerOptions {
  readonly directory: string;
  readonly release: ReleaseBinding;
  readonly manifest: Manifest;
  readonly keys?: TrialKeys | undefined;
  readonly now?: () => number;
}

function randomToken(): string {
  return randomBytes(32).toString("base64url");
}

function single(request: IncomingMessage, name: string): string | undefined {
  const values = request.headersDistinct[name];
  if (values === undefined) return undefined;
  return values.length === 1 ? values[0] : "";
}

function cookieValue(request: IncomingMessage, name: string): string | undefined {
  const values = single(request, "cookie")
    ?.split(";")
    .map((part) => part.trim())
    .filter((part) => part.startsWith(`${name}=`));
  return values?.length === 1 ? values[0]?.slice(name.length + 1) : undefined;
}

function secretMatches(actual: string | undefined, secret: string): boolean {
  if (actual === undefined) return false;
  const bytes = Buffer.from(actual);
  const expected = Buffer.from(secret);
  return bytes.length === expected.length && timingSafeEqual(bytes, expected);
}

async function exchangeBody(request: IncomingMessage, length: number): Promise<string> {
  const type = single(request, "content-type") ?? "";
  if (!/^text\/plain(?:;\s*charset=utf-8)?$/i.test(type) || single(request, "content-length") !== String(length)) {
    return "";
  }
  let value = "";
  request.setEncoding("utf8");
  for await (const chunk of request) {
    value += String(chunk);
    if (value.length > length) return "";
  }
  return value;
}

function reply(response: ServerResponse, nonce: string, status: number, body = ""): void {
  if (status === 403 && response.req.method === "POST" && !response.req.readableEnded) {
    response.shouldKeepAlive = false;
    response.req.resume();
  }
  response.writeHead(status, {
    "Cache-Control": "no-store",
    "Content-Security-Policy":
      "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; connect-src 'self'; " +
      "script-src 'nonce-" +
      nonce +
      "'; style-src 'nonce-" +
      nonce +
      "'",
    "Content-Type": "text/html; charset=utf-8",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
  });
  response.end(body);
}

export async function openTrialViewer(options: TrialViewerOptions): Promise<TrialViewer | ReturnType<typeof refused>> {
  const now = options.now ?? Date.now;
  let release: () => Promise<void>;
  try {
    release = await holdTrialViewer(options.directory);
  } catch (error) {
    const active =
      error instanceof Error && (error.message === "TRIAL_IN_USE" || ("code" in error && error.code === "EEXIST"));
    return refused(active ? "active" : "invalid");
  }
  let loaded: Awaited<ReturnType<typeof readTrialSnapshot>>;
  try {
    loaded = await readTrialSnapshot(options.directory, options.release, options.manifest, options.keys);
  } catch {
    await release();
    return refused("invalid");
  }
  if (loaded === null) {
    await release();
    return refused("missing");
  }
  const snapshot = loaded;
  if (snapshot.expiresAt <= now()) {
    try {
      const removed = await removeTrialSnapshot(options.directory, snapshot);
      return refused(removed ? "expired" : "cleanup");
    } catch {
      return refused("cleanup");
    } finally {
      await release();
    }
  }

  const token = randomToken();
  const session = randomToken();
  const run = randomToken();
  const path = `/${run}/`;
  const name = `wd_trial_${run}`;
  const opened = now();
  const expires = Math.min(opened + maximumMs, snapshot.expiresAt);
  const exchangeExpires = Math.min(opened + exchangeMs, expires);
  let host = "";
  let origin = "";
  let used = false;
  let idleUntil = 0;
  let closing: Promise<void> | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let end: ViewerClose = "closed";
  let finish: ((result: ViewerClose) => void) | undefined;
  const done = new Promise<ViewerClose>((resolve) => {
    finish = resolve;
  });

  function close(clear = false): Promise<void> {
    if (closing !== undefined) return closing;
    if (timer !== undefined) clearTimeout(timer);
    closing = (async () => {
      try {
        await new Promise<void>((resolve) => {
          server.close(() => resolve());
          server.closeAllConnections();
        });
        if (clear || !snapshot.retained || snapshot.expiresAt <= now()) {
          await removeTrialSnapshot(options.directory, snapshot);
        }
      } finally {
        await release();
      }
    })();
    void closing.then(
      () => finish?.(end),
      () => finish?.("cleanup-failed"),
    );
    return closing;
  }

  function deadline(): number {
    return used ? Math.min(expires, idleUntil) : exchangeExpires;
  }

  function scheduleClose(): void {
    if (timer !== undefined) clearTimeout(timer);
    timer = setTimeout(
      () => {
        if (closing === undefined) end = !used ? "unopened" : idleUntil < expires ? "idle" : "expired";
        void close().catch(() => undefined);
      },
      Math.max(0, deadline() - now()),
    );
  }

  async function handle(request: IncomingMessage, response: ServerResponse, nonce: string): Promise<void> {
    const from = single(request, "origin");
    const site = single(request, "sec-fetch-site");
    const method = request.method;
    const target = request.url;
    const shell = method === "GET" && target === path;
    const exchange = method === "POST" && target === `${path}exchange`;
    const coverage = method === "GET" && target === `${path}coverage`;
    const finishing = method === "POST" && target === `${path}finish` && from === origin && site === "same-origin";
    const reject = () => reply(response, nonce, 403, viewerRefusalPage(nonce, snapshot.retained));
    if (single(request, "host") !== host || (from !== undefined && from !== origin)) {
      reply(response, nonce, 403, viewerRefusalPage(nonce, snapshot.retained, true));
      return;
    }
    if (
      (site !== undefined && site !== "same-origin" && !(shell && site === "none")) ||
      (!shell && !exchange && !coverage && !finishing) ||
      closing !== undefined ||
      now() >= deadline()
    ) {
      reject();
      return;
    }
    if (shell) {
      reply(response, nonce, 200, launchPage(nonce, snapshot.retained));
      return;
    }
    if (exchange) {
      if (from !== origin) return reject();
      const body = await exchangeBody(request, token.length);
      if (used || !body || !(await snapshotUnchanged(snapshot))) return reject();
      if (closing !== undefined || used || now() >= exchangeExpires || !secretMatches(body, token)) return reject();
      used = true;
      idleUntil = now() + idleMs;
      scheduleClose();
      response.setHeader("Set-Cookie", `${name}=${session}; Path=${path}; HttpOnly; SameSite=Strict`);
      reply(response, nonce, 204);
      return;
    }
    if (!used || !secretMatches(cookieValue(request, name), session) || !(await snapshotUnchanged(snapshot)))
      return reject();
    if (closing !== undefined || now() >= deadline()) return reject();
    if (finishing) {
      // Flush the response before closing the viewer's loopback connections.
      response.once("finish", () => void close().catch(() => undefined));
      reply(response, nonce, 204);
      return;
    }
    idleUntil = now() + idleMs;
    scheduleClose();
    // The time this page ends if it is never loaded again. Each load moves it, up to the session's own limit.
    reply(response, nonce, 200, coveragePage(nonce, snapshot, deadline()));
  }

  const server = createServer(
    { requestTimeout: 5000, headersTimeout: 5000, connectionsCheckingInterval: 1000 },
    (request, response) => {
      const nonce = randomToken();
      void handle(request, response, nonce).catch(() => {
        if (response.headersSent) response.destroy();
        else reply(response, nonce, 403, viewerRefusalPage(nonce, snapshot.retained));
      });
    },
  );
  try {
    server.listen({ port: 0, host: loopback, exclusive: true });
    await once(server, "listening");
    const address = server.address();
    if (address === null || typeof address === "string" || address.address !== loopback)
      throw new Error("TRIAL_LISTEN_ADDRESS");
    host = `${loopback}:${address.port}`;
    origin = `http://${host}`;
  } catch {
    server.close();
    await release();
    return refused("listen");
  }
  server.on("error", () => {
    void close().catch(() => undefined);
  });
  scheduleClose();
  return {
    kind: "open",
    url: `${origin + path}#${token}`,
    done,
    close: () => close(),
    clear: () =>
      closing === undefined
        ? close(true)
        : closing.then(async () => {
            const releaseAfterClose = await holdTrialViewer(options.directory);
            try {
              await removeTrialSnapshot(options.directory, snapshot);
            } finally {
              await releaseAfterClose();
            }
          }),
  };
}
