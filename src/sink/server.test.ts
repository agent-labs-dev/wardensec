import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig } from "../config/load.js";
import { setUntrustedKey } from "../obs/untrusted.js";
import { SinkLimits } from "./limits.js";
import { type ErrorResponse, SinkSecretsResponse } from "./protocol.js";
import { buildSinkDeps, handleSinkRequest, type SinkDeps, type SinkHttpRequest } from "./server.js";

// This suite's subject changed: the Slack bot transport and the digest route are gone, so the sink posts and walls
// nothing. Its preflight pins no workspace or bot; it boots holding no secret.

const RUN = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";
function deps(over: Partial<SinkDeps> = {}): SinkDeps {
  return {
    limits: new SinkLimits(
      { max_calls_per_run: 3, spend_cap_run_usd: 1, spend_cap_day_usd: 2 },
      () => new Date("2026-09-08T06:00:00Z"),
    ),
    ...over,
  };
}

// Every request the sink sees is made in-process by the scanner (local.ts), already authenticated.
function req(method: string, path: string, body: unknown = ""): SinkHttpRequest {
  return {
    method,
    path,
    headers: {},
    body: typeof body === "string" ? body : JSON.stringify(body),
    authenticated: true,
  };
}

function errorCode(r: { body: unknown }): string {
  return (r.body as ErrorResponse).error;
}

// Some cases install a known key for Untrusted fields; each leaves a fresh random one behind, as a process starts with.
afterEach(() => {
  setUntrustedKey(randomBytes(32));
});

describe("sink server", () => {
  // The digest wall is gone with the slack config block that was its only caller: the route is not found.
  it("has no digest route: POST /v1/digest is 404", async () => {
    const r = await handleSinkRequest(
      req("POST", "/v1/digest", { run_id: RUN, chain_hash: "a".repeat(64), message: { text: "x", blocks: [] } }),
      deps(),
    );
    expect(r.status).toBe(404);
    expect(errorCode(r)).toBe("NOT_FOUND");
  });

  // The sink relays no model call.
  it("has no model route: POST /v1/complete is 404", async () => {
    const r = await handleSinkRequest(
      req("POST", "/v1/complete", { run_id: RUN, tier: "t2", attempt: "primary", payload: { claims: [] } }),
      deps(),
    );
    expect(r.status).toBe(404);
    expect(errorCode(r)).toBe("NOT_FOUND");
  });

  it("GET /v1/preflight pins no Slack workspace or bot, and reports no model", async () => {
    const d = deps();
    const r = await handleSinkRequest(req("GET", "/v1/preflight"), d);
    expect(r.status).toBe(200);
    expect(r.body).toEqual({
      ok: true,
      slack_pinned: { team_id: "", bot_id: "" },
      pin_source: "unverified",
      llm_enabled: false,
      tiers: {},
      codes: [],
    });
    expect((await handleSinkRequest(req("POST", "/v1/preflight"), d)).status).toBe(405);
    expect((await handleSinkRequest(req("GET", "/v1/nothing"), d)).status).toBe(404);
  });

  // Nothing fills a Slack token fingerprint, so the answer carries no field for one, and a body that still
  // names one is refused by the strict schema rather than read as a token.
  it("GET /v1/secrets answers the model key's fingerprint field alone", async () => {
    const r = await handleSinkRequest(req("GET", "/v1/secrets"), deps());
    expect(r.status).toBe(200);
    expect(r.body).toEqual({ model_key: null });
    expect(SinkSecretsResponse.safeParse({ model_key: null, slack_token: null }).success).toBe(false);
  });
});

describe("sink wiring", () => {
  const loaded = () => loadConfig({ paths: makeEstate(), env: {}, needs: { secrets: true } });

  it("boots holding no secret and dialling nothing, with its canaries", () => {
    const d = buildSinkDeps({ config: loaded() });
    expect(d.secret_fingerprints).toEqual({ model_key: null });
    expect(d.canaries?.length ?? 0).toBeGreaterThan(0);
    expect(Object.keys(d)).not.toContain("slack");
  });

  // The subject changed: there are no sink secrets to load, so the sink boots from the config alone.
  it("boots from the config alone: no sink secrets are loaded or needed", () => {
    const config = loadConfig({ paths: makeEstate({ sinkSecrets: null }), env: {} });
    expect("sink_secrets" in config).toBe(false);
    expect(buildSinkDeps({ config }).secret_fingerprints).toEqual({ model_key: null });
  });
});
