import { readFileSync } from "node:fs";
import type { RunId } from "../model/primitives.js";
import type { FetchLike } from "./protocol.js";
import { ErrorResponse, PreflightResponse, SinkError, type SinkErrorCode } from "./protocol.js";

// The scanner's side of the sink: holds no secret, only its own projected token (audience `wardensec-sink`, 600 s)
// read from the mount at call time.

export const SINK_TOKEN_FILE = "/var/run/secrets/wardensec-sink/token";

export interface SinkClientOptions {
  url: string;
  run_id: RunId;
  fetch?: FetchLike;
  tokenFile?: string;
  readToken?: () => string;
  timeoutMs?: number;
}

function describe(status: number, body: unknown): { code: SinkErrorCode; detail?: string } {
  const parsed = ErrorResponse.safeParse(body);
  if (parsed.success) {
    const out: { code: SinkErrorCode; detail?: string } = { code: parsed.data.error as SinkErrorCode };
    if (parsed.data.detail !== undefined) out.detail = parsed.data.detail;
    return out;
  }
  return { code: "UPSTREAM_FAILURE", detail: `sink HTTP ${status}` };
}

export class SinkClient {
  private readonly fetch: FetchLike;
  private readonly timeoutMs: number;

  constructor(private readonly options: SinkClientOptions) {
    this.fetch = options.fetch ?? (globalThis.fetch as unknown as FetchLike);
    this.timeoutMs = options.timeoutMs ?? 30_000;
  }

  private token(): string {
    if (this.options.readToken !== undefined) return this.options.readToken();
    return readFileSync(this.options.tokenFile ?? SINK_TOKEN_FILE, "utf8").trim();
  }

  private async call(
    method: "GET" | "POST",
    path: string,
    body?: unknown,
    timeoutMs = this.timeoutMs,
  ): Promise<{ status: number; json: unknown }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await this.fetch(`${this.options.url}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${this.token()}`,
          "content-type": "application/json",
          accept: "application/json",
        },
        // A GET carries no body: the WHATWG fetch refuses one with a TypeError.
        body: method === "GET" ? undefined : body === undefined ? "" : JSON.stringify(body),
        signal: controller.signal,
      });
      const text = await res.text();
      let json: unknown = null;
      try {
        json = text.length === 0 ? null : JSON.parse(text);
      } catch {
        json = null;
      }
      return { status: res.status, json };
    } finally {
      clearTimeout(timer);
    }
  }

  async preflight(): Promise<PreflightResponse> {
    const res = await this.call("GET", "/v1/preflight");
    if (res.status !== 200) {
      const e = describe(res.status, res.json);
      throw new SinkError(e.code, e.detail);
    }
    const parsed = PreflightResponse.safeParse(res.json);
    if (!parsed.success) throw new SinkError("UPSTREAM_FAILURE", "preflight response malformed");
    return parsed.data;
  }
}
