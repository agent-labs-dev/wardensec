import { Agent, request } from "node:https";
import type { FetchError } from "../stale.js";

// The fetch function's one way out: an HTTPS GET of a fixed path, with nothing in the request that could link one fetch
// to another or say who is fetching.

export const USER_AGENT = "wardensec-advisories/1";
export const REQUEST_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "user-agent": USER_AGENT,
  accept: "application/octet-stream",
});
export const REQUEST_TIMEOUT_MS = 20_000;

export type GetResult = { ok: true; bytes: Uint8Array } | { ok: false; error: FetchError; status?: number };

export interface RunGetter {
  get(url: string, maxBytes: number): Promise<GetResult>;
  /** Ends the run: every socket the agent opened is closed. */
  close(): void;
}

/** Refuses any URL with a query, a fragment, credentials or a scheme other than https. */
export function fixedUrl(url: string): URL {
  const u = new URL(url);
  if (u.protocol !== "https:" || u.search !== "" || u.hash !== "" || u.username !== "" || u.password !== "")
    throw new RangeError("a feed URL is https with a fixed path and nothing else");
  return u;
}

function errorOf(e: unknown): FetchError {
  const code = (e as { code?: unknown }).code;
  if (code === "ENOTFOUND" || code === "EAI_AGAIN") return "dns";
  if (code === "ETIMEDOUT" || code === "ESOCKETTIMEDOUT") return "timeout";
  if (typeof code === "string" && (code.startsWith("ERR_TLS") || code.includes("CERT") || code === "EPROTO"))
    return "tls";
  return "connect";
}

export function runGetter(): RunGetter {
  // keepAlive false: one socket per request, closed after it. maxCachedSessions 0: no TLS session is resumed.
  const agent = new Agent({ keepAlive: false, maxCachedSessions: 0, maxSockets: 1 });
  return {
    get(url, maxBytes) {
      const u = fixedUrl(url);
      return new Promise<GetResult>((done) => {
        const req = request(
          u,
          { method: "GET", agent, headers: { ...REQUEST_HEADERS }, timeout: REQUEST_TIMEOUT_MS },
          (res) => {
            const status = res.statusCode ?? 0;
            if (status !== 200) {
              res.resume();
              done({ ok: false, error: "http_status", status });
              return;
            }
            const declared = Number(res.headers["content-length"] ?? Number.NaN);
            if (Number.isFinite(declared) && declared > maxBytes) {
              res.destroy();
              done({ ok: false, error: "too_large" });
              return;
            }
            const chunks: Buffer[] = [];
            let n = 0;
            res.on("data", (c: Buffer) => {
              n += c.length;
              if (n > maxBytes) {
                res.destroy();
                done({ ok: false, error: "too_large" });
                return;
              }
              chunks.push(c);
            });
            res.on("end", () => done({ ok: true, bytes: new Uint8Array(Buffer.concat(chunks)) }));
            res.on("error", (e) => done({ ok: false, error: errorOf(e) }));
          },
        );
        req.on("timeout", () => req.destroy(Object.assign(new Error("timeout"), { code: "ETIMEDOUT" })));
        req.on("error", (e) => done({ ok: false, error: errorOf(e) }));
        req.end();
      });
    },
    close() {
      agent.destroy();
    },
  };
}
