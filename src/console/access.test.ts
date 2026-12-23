import { createHmac, generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { PEOPLE_KEY, rosterSource, rosterState } from "./__fixtures__/roster.js";
import { ALICE, BOB, consoleHarness, VIEWER } from "./__fixtures__/signing.js";
import { HttpJwksSource, type JwksSource, verifyAccess } from "./access.js";
import { emailHmac } from "./roles.js";

const TEAM = "acme.cloudflareaccess.com";
const AUD = "a".repeat(64);
const NOW = Date.parse("2026-09-12T10:00:00Z");
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const stranger = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwks: JwksSource = { key: (kid) => Promise.resolve(kid === "k1" ? publicKey : null) };
const cfg = { teamDomain: TEAM, aud: AUD };

const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");

function token(
  claims: Record<string, unknown> = {},
  head: Record<string, unknown> = {},
  key: KeyObject = privateKey,
): string {
  const h = b64({ alg: "RS256", kid: "k1", typ: "JWT", ...head });
  const p = b64({
    iss: `https://${TEAM}`,
    aud: [AUD],
    type: "app",
    exp: NOW / 1000 + 3600,
    iat: NOW / 1000 - 60,
    sub: "0f5c3a0e-7c1d-4a52-9a0e-3b1d2f8b9c11",
    email: "Operator@Example.com",
    ...claims,
  });
  return `${h}.${p}.${sign("sha256", Buffer.from(`${h}.${p}`), key).toString("base64url")}`;
}

describe("verifyAccess", () => {
  it("accepts a person's token and lower-cases the e-mail; accepts a service token as a service", async () => {
    expect(await verifyAccess(token(), cfg, jwks, NOW)).toEqual({
      ok: true,
      identity: { key: "0f5c3a0e-7c1d-4a52-9a0e-3b1d2f8b9c11", email: "operator@example.com", service: false },
    });
    expect(
      await verifyAccess(token({ sub: "", email: undefined, common_name: "ci-smoke.token" }), cfg, jwks, NOW),
    ).toEqual({
      ok: true,
      identity: { key: "svc:ci-smoke.token", email: null, service: true },
    });
    expect((await verifyAccess(token({ aud: AUD }), cfg, jwks, NOW)).ok).toBe(true);
    expect((await verifyAccess(token({ nbf: NOW / 1000 + 30 }), cfg, jwks, NOW)).ok).toBe(true);
  });

  it("names every refusal", async () => {
    const hs256 = (() => {
      const h = b64({ alg: "HS256", kid: "k1" });
      const p = b64({
        iss: `https://${TEAM}`,
        aud: [AUD],
        type: "app",
        exp: NOW / 1000 + 60,
        sub: "x",
        email: "a@b.co",
      });
      const pem = publicKey.export({ type: "spki", format: "pem" });
      return `${h}.${p}.${createHmac("sha256", pem).update(`${h}.${p}`).digest("base64url")}`;
    })();
    const cases: [string | undefined, string][] = [
      [undefined, "missing"],
      ["", "missing"],
      ["a.b", "malformed"],
      ["a.b.c.d", "malformed"],
      [`${b64({ alg: "RS256" })}.not!b64.sig`, "malformed"],
      [token({}, { alg: "none" }), "alg"],
      [hs256, "alg"],
      [token({}, { kid: undefined }), "kid"],
      [token({}, { kid: "rotated-away" }), "kid"],
      [token({}, {}, stranger.privateKey), "signature"],
      [token({ iss: "https://evil.cloudflareaccess.com" }), "iss"],
      [token({ aud: ["b".repeat(64)] }), "aud"],
      [token({ type: "org" }), "type"],
      [token({ exp: NOW / 1000 - 1 }), "expired"],
      [token({ exp: undefined }), "expired"],
      [token({ nbf: NOW / 1000 + 120 }), "not_yet"],
      [token({ email: "not an email" }), "identity"],
      [token({ sub: "", email: undefined }), "identity"],
      [token({}, { crit: ["exp"] }), "malformed"],
    ];
    for (const [t, reason] of cases) {
      expect(await verifyAccess(t, cfg, jwks, NOW), reason).toEqual({ ok: false, reason });
    }
    const failing: JwksSource = { key: () => Promise.reject(new Error("network")) };
    expect(await verifyAccess(token(), cfg, failing, NOW)).toEqual({ ok: false, reason: "keys_unavailable" });
    expect(await verifyAccess([token(), token()], cfg, jwks, NOW)).toEqual({ ok: false, reason: "missing" });
  });
});

describe("HttpJwksSource", () => {
  const jwk = (kp: { publicKey: KeyObject }, kid: string, extra: Record<string, unknown> = {}) => ({
    ...kp.publicKey.export({ format: "jwk" }),
    kid,
    ...extra,
  });

  it("fetches once, refetches once on an unknown kid no more than once a minute, and refreshes after an hour", async () => {
    let now = NOW;
    const calls: string[] = [];
    let keys: unknown[] = [jwk({ publicKey }, "k1")];
    const fetchFn = (url: string) => {
      calls.push(url);
      return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ keys }) });
    };
    const source = new HttpJwksSource(TEAM, fetchFn, () => now);
    expect(await source.key("k1")).not.toBeNull();
    expect(calls).toEqual([`https://${TEAM}/cdn-cgi/access/certs`]);
    expect(await source.key("k2")).toBeNull();
    expect(calls).toHaveLength(1);
    now += 61_000;
    keys = [jwk({ publicKey }, "k1"), jwk(stranger, "k2")];
    expect(await source.key("k2")).not.toBeNull();
    expect(calls).toHaveLength(2);
    now += 3_600_001;
    keys = [jwk(stranger, "k2")];
    expect(await source.key("k1")).toBeNull();
    expect(calls).toHaveLength(3);
  });

  it("skips weak, non-RS256 and non-signing keys, and throws when nothing usable is published", async () => {
    const weak = generateKeyPairSync("rsa", { modulusLength: 1024 });
    const serve = (keys: unknown[]) => () =>
      Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ keys }) });
    const mixed = new HttpJwksSource(
      TEAM,
      serve([
        jwk(weak, "weak"),
        jwk({ publicKey }, "rs384", { alg: "RS384" }),
        jwk({ publicKey }, "enc", { use: "enc" }),
        jwk({ publicKey }, "good"),
      ]),
      () => NOW,
    );
    expect(await mixed.key("good")).not.toBeNull();
    expect(await mixed.key("weak")).toBeNull();
    const empty = new HttpJwksSource(TEAM, serve([jwk(weak, "weak")]), () => NOW);
    await expect(empty.key("weak")).rejects.toThrow(/no usable RS256 key/);
    const down = new HttpJwksSource(
      TEAM,
      () => Promise.resolve({ ok: false, status: 502, json: () => Promise.resolve({}) }),
      () => NOW,
    );
    await expect(down.key("k1")).rejects.toThrow(/HTTP 502/);
  });
});

// The console's door. Who comes in is the ledger's roster, read through the kernel fold; the operators file, its admins
// and its viewers grant nothing, and no refusal names a file or a pull request.
describe("the door reads the roster, not a file", () => {
  const STRANGER = "stranger@example.com";
  const FILE_WORDS = /operators\.yaml|pull request|admins/;

  it("tells someone the roster does not know to ask an approver, even when the operators file lists them", async () => {
    const h = await consoleHarness(undefined, { people: rosterSource([BOB], []) });
    expect(h.deps.operators.operators.some((o) => o.email === ALICE)).toBe(true);
    for (const who of [ALICE, VIEWER, STRANGER]) {
      const res = await h.get(who, "/");
      expect(res.status, who).toBe(403);
      expect(res.body, who).toContain("Ask an approver to invite you");
      expect(res.body, who).not.toMatch(FILE_WORDS);
      expect(res.body, who).not.toContain("<nav");
    }
    expect((await h.get(BOB, "/")).status).toBe(200);
  });

  it("lets nobody in, with a 503 that blames no one, when the roster cannot be read", async () => {
    const down = { fold: () => Promise.reject(new Error("down")), emailHmac: () => "a".repeat(64) };
    const h = await consoleHarness(undefined, { people: down });
    const res = await h.get(ALICE, "/");
    expect(res.status).toBe(503);
    expect(res.body).toContain("Warden cannot read who may come in");
    expect(res.body).not.toMatch(FILE_WORDS);
    // No people source and no authority to read one from: the same answer, never an open door.
    const bare = await consoleHarness();
    delete bare.deps.people;
    expect((await bare.get(ALICE, "/")).status).toBe(503);
  });

  it("reads the authority's own fold and people key when no source is named, founder included", async () => {
    const h = await consoleHarness();
    delete h.deps.people;
    const empty = rosterState([]);
    h.deps.authority = {
      fold: () => Promise.resolve({ ...empty, status: "awaiting_genesis" }),
      emailHmac: (e) => emailHmac(PEOPLE_KEY, e),
      keeperOf: () => null,
      invoke: () => Promise.reject(new Error("unused")),
      outcomes: { inc: () => undefined } as never,
      genesis: { founderEmail: ALICE } as never,
    };
    expect((await h.get(ALICE, "/genesis")).status).toBe(200);
    expect((await h.get(BOB, "/genesis")).status).toBe(403);
  });

  it("keeps approver routes from a viewer with words that name no file, and has no admin tier", async () => {
    const h = await consoleHarness(undefined, { admins: [] });
    // the admin draft route answers 410 to everyone (the decision ledger is frozen); a run request is the keeper route
    // this test now reads.
    const res = await h.post(VIEWER, "/runs/request", { note: "x" }, "draft:runs");
    expect(res.status).toBe(403);
    expect(res.body).toContain("Approvers only");
    expect(res.body).not.toMatch(FILE_WORDS);
    // A keeper the file does not list under admins reaches a route that is not admin-only.
    const bob = await h.post(BOB, "/runs/request", { note: "x" }, "draft:runs");
    expect(bob.status).not.toBe(403);
  });
});
