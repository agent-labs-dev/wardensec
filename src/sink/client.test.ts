import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { SinkClient } from "./client.js";
import type { FetchLike } from "./protocol.js";

const RUN = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";
function fake(responder: (url: string, body: string) => { status: number; body: unknown }): {
  fetch: FetchLike;
  calls: { url: string; headers: Record<string, string>; body: string | undefined }[];
} {
  const calls: { url: string; headers: Record<string, string>; body: string | undefined }[] = [];
  const fetch: FetchLike = (url, init) => {
    // The platform's own rules apply to every call (a GET with a body is a TypeError in undici).
    new Request(url, { method: init.method, headers: init.headers, body: init.body });
    calls.push({ url, headers: init.headers, body: init.body });
    const r = responder(url, init.body ?? "");
    return Promise.resolve({ status: r.status, text: () => Promise.resolve(JSON.stringify(r.body)) });
  };
  return { fetch, calls };
}

function client(fetch: FetchLike): SinkClient {
  return new SinkClient({
    url: "http://wardensec-sink.wardensec-sink.svc:8080",
    run_id: RUN,
    fetch,
    readToken: () => "projected-token-abcdefghijklmnop",
  });
}

describe("sink client (scanner side)", () => {
  // The digest route is gone: the client asks the sink for its preflight, with its projected token, and nothing else.
  it("has no digest call, and dials with its projected token and never a secret", async () => {
    const c = client(() => {
      throw new Error("no call may leave the client");
    }) as unknown as Record<string, unknown>;
    expect(c.postDigest).toBeUndefined();
    expect(c.postsUsed).toBeUndefined();
    const source = readFileSync(new URL("./client.ts", import.meta.url), "utf8");
    expect(source).not.toContain("/v1/digest");
    const { fetch, calls } = fake(() => ({
      status: 200,
      body: { ok: true, slack_pinned: { team_id: "", bot_id: "" }, llm_enabled: false, tiers: {}, codes: [] },
    }));
    await client(fetch).preflight();
    expect(calls[0]?.headers.authorization).toBe("Bearer projected-token-abcdefghijklmnop");
    expect(JSON.stringify(calls)).not.toMatch(/hooks\.slack\.com|sk-or-/);
  });

  // The scanner's sink client carries no model call. It has no completion method and no provider face, and nothing it
  // can send names the model route.
  it("makes no model call: no completion, no provider, no /v1/complete", () => {
    const c = client(() => {
      throw new Error("no call may leave the client");
    }) as unknown as Record<string, unknown>;
    expect(c.complete).toBeUndefined();
    expect(c.asProvider).toBeUndefined();
    expect(c.callsUsed).toBeUndefined();
    const source = readFileSync(new URL("./client.ts", import.meta.url), "utf8");
    expect(source).not.toContain("/v1/complete");
  });

  it("reads the preflight report", async () => {
    const { fetch, calls } = fake(() => ({
      status: 200,
      body: {
        ok: true,
        slack_pinned: { team_id: "T0ABC123", bot_id: "B0ABC123" },
        llm_enabled: false,
        tiers: {},
        codes: [],
      },
    }));
    const r = await client(fetch).preflight();
    expect(r.ok).toBe(true);
    expect(calls[0]).toMatchObject({
      url: "http://wardensec-sink.wardensec-sink.svc:8080/v1/preflight",
      body: undefined,
    });
    const { fetch: bad } = fake(() => ({ status: 200, body: { nope: 1 } }));
    await expect(client(bad).preflight()).rejects.toMatchObject({ code: "UPSTREAM_FAILURE" });
  });
});
