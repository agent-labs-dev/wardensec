import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { IntentSigner } from "../console/intent.js";
import {
  HEARTBEAT_STALE_S,
  heartbeatAgeS,
  heartbeatBytes,
  heartbeatKey,
  heartbeatWarning,
  isHeartbeat,
} from "../verifier/heartbeat.js";
import { draftedAt, openPage, testAuthenticator } from "./__fixtures__/browser.js";
import { type HeartbeatSource, handler, resetSignerConfigForTest, SIGNER_ENV } from "./lambda.js";
import { signerPage } from "./page.js";

// (item 4): the verifier writes a fixed-shape heartbeat object; the signer reads that one object and, over three
// minutes old, warns "Defend has not checked in for ‹n› minutes; your signature is recorded and runs when it returns, only if
// the plan is still valid". The age is S3's own Date less the object's Last-Modified.

const HOST = "sign.wardensec.example.com";
const CONSOLE = "https://wardensec.example.com";
const ENV: Record<string, string> = {
  WARDEN_CONSOLE_HOSTNAME: "wardensec.example.com",
  WARDEN_SIGNING_HOSTNAME: HOST,
  WARDEN_LOGIN_ORIGIN: "https://wardensec-edge-abcdefgh.auth.eu-west-1.amazoncognito.com",
  WARDEN_STATE_BUCKET: "wardensec-state-111122223333-abcdefgh",
  WARDEN_INSTALL_ID: "abcdefgh",
};
const NOW = Date.parse("2026-10-21T12:00:00Z");
const read = (age_s: number, body: Uint8Array = heartbeatBytes("v1.0.0")) => ({
  body,
  lastModified: new Date(NOW - age_s * 1000),
  date: new Date(NOW),
});

afterEach(() => {
  vi.unstubAllEnvs();
  resetSignerConfigForTest();
});

describe("the heartbeat object", () => {
  it("is one fixed shape at one key", () => {
    expect(heartbeatKey(ENV.WARDEN_INSTALL_ID as string)).toBe("wardensec/abcdefgh/defend/heartbeat.json");
    expect(heartbeatBytes("v1.0.0").toString("utf8")).toBe('{"kind":"defend.heartbeat","release":"v1.0.0","v":1}');
    expect(isHeartbeat(heartbeatBytes("v1.0.0"))).toBe(true);
    for (const off of [
      '{"kind":"defend.heartbeat","release":"v1.0.0","v":1,"at":"x"}',
      '{"kind":"defend.heartbeat","release":"v1.0.0","v":2}',
      '{"v":1,"kind":"defend.heartbeat","release":"v1.0.0"}',
      '{"kind":"defend.heartbeat","release":"<b>","v":1}',
      "not json",
    ])
      expect(isHeartbeat(Buffer.from(off)), off).toBe(false);
    expect(() => heartbeatBytes("a b")).toThrow();
  });

  it("is aged by AWS's instants, never fresh when unread or off its shape", () => {
    expect(heartbeatAgeS(read(30))).toBe(30);
    expect(heartbeatAgeS(null)).toBe(null);
    expect(heartbeatAgeS({ ...read(30), date: null })).toBe(null);
    expect(heartbeatAgeS({ ...read(30), lastModified: null })).toBe(null);
    expect(heartbeatAgeS(read(30, Buffer.from("{}")))).toBe(null);
  });

  it("warns only past three minutes, one sweep interval and one whole sweep, and says when it could not be read", () => {
    expect(heartbeatWarning(0)).toBe(null);
    expect(heartbeatWarning(HEARTBEAT_STALE_S)).toBe(null);
    expect(heartbeatWarning(HEARTBEAT_STALE_S + 1)).toBe(
      "Defend has not checked in for 3 minutes; your signature is recorded and runs when it returns, only if the plan is still valid.",
    );
    expect(heartbeatWarning(60 * 61)).toMatch(/^Defend has not checked in for 61 minutes;/);
    expect(heartbeatWarning(null)).toMatch(/^Warden could not read when Defend last checked in;/);
  });
});

describe("the signer's heartbeat read", () => {
  async function serve(path: string, source: HeartbeatSource): Promise<{ body: string; reads: number }> {
    for (const k of SIGNER_ENV) vi.stubEnv(k, ENV[k] ?? "");
    let reads = 0;
    resetSignerConfigForTest(() => {
      reads++;
      return source();
    });
    const out = await handler({ httpMethod: "GET", path, headers: { host: HOST }, body: "" });
    expect(out.statusCode).toBe(200);
    return { body: out.body, reads };
  }

  it("embeds the warning on /warrant when the heartbeat is stale, and reads only for /warrant", async () => {
    const stale = await serve("/warrant", () => Promise.resolve(read(5 * 60)));
    expect(stale.reads).toBe(1);
    expect(stale.body).toContain('data-defend-heartbeat="Defend has not checked in for 5 minutes;');
    const sign = await serve("/sign", () => Promise.resolve(read(5 * 60)));
    expect(sign.reads).toBe(0);
    expect(sign.body).not.toContain(` data-defend-heartbeat="`);
  });

  it("embeds nothing when Defend checked in within three minutes", async () => {
    const fresh = await serve("/warrant", () => Promise.resolve(read(20)));
    expect(fresh.body).not.toContain(` data-defend-heartbeat="`);
  });

  it("serves the page, saying so, when the read fails", async () => {
    const failed = await serve("/warrant", () => Promise.reject(new Error("denied")));
    expect(failed.body).toContain('data-defend-heartbeat="Warden could not read when Defend last checked in;');
  });
});

describe("the warning above a response plan", () => {
  const DIR = join(import.meta.dirname, "..", "verifier", "plan", "__vectors__", "plans");
  const plan = readdirSync(DIR)
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map(
      (f) =>
        JSON.parse(readFileSync(join(DIR, f), "utf8")) as { record: string; text: string; expect: { ok: boolean } },
    )
    .find((v) => v.record === "plan" && v.expect.ok) as { text: string };

  function open(defendHeartbeat: string | null) {
    const html = signerPage({
      page: "warrant",
      nonce: "bm9uY2U=",
      consoleOrigin: CONSOLE,
      instanceId: (JSON.parse(plan.text) as { instance_id: string }).instance_id,
      signingHostname: HOST,
      defendHeartbeat,
    });
    const id = (JSON.parse(plan.text) as { plan_id: string }).plan_id;
    const link = {
      v: 2,
      body: plan.text,
      facts: { install_sha256: "a".repeat(64), signer_key_class: "device_bound" },
      credentials: [{ id: testAuthenticator("", HOST).credential.id, key_class: "device_bound" }],
      return: `/defend/plans/${id}/sign`,
      intent: new IntentSigner(Buffer.alloc(32, 3)).issue("sub-alice", "defend:plan-sign", draftedAt(plan.text) ?? NOW),
    };
    return openPage(html, {
      hash: Buffer.from(JSON.stringify(link)).toString("base64url"),
      hostname: HOST,
      now: draftedAt(plan.text),
    });
  }

  it("shows the words as text above the plan, and nothing when fresh", async () => {
    const words = heartbeatWarning(7 * 60) as string;
    const tab = open(`${words}<script>`);
    await tab.until("the plan", () => tab.root.all("section").length > 0 || tab.lede.className.includes("error"));
    expect(tab.lede.className).not.toContain("error");
    const shown = tab.root.all("p").filter((p) => p.className.split(" ").includes("heartbeat"));
    expect(shown.map((p) => p.textContent)).toEqual([`${words}<script>`]);
    const fresh = open(null);
    await fresh.until("the plan", () => fresh.root.all("section").length > 0 || fresh.lede.className.includes("error"));
    expect(fresh.root.all("p").filter((p) => p.className.split(" ").includes("heartbeat"))).toEqual([]);
  });
});
