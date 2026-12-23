import { describe, expect, it } from "vitest";
import type { OperatorsFile } from "../model/config.js";
import { SCAN_TICK_LATE_MS, SCAN_TICK_PERIOD_MS, SCAN_TICK_WALL_MS } from "../model/grid.js";
import {
  type PreviewRequest,
  PreviewRequest as PreviewRequestSchema,
  RUN_REQUEST_MAX_TTL_MS,
  RunRequestBody,
} from "../model/run-request.js";
import { testAuthenticator } from "../signer/__fixtures__/browser.js";
import {
  FUTURE_SKEW_MS,
  previewQueue,
  previewRequestRefusal,
  REFUSAL_ALERT_THRESHOLD,
  runRequestBodyHash,
  runRequestExpired,
  runRequestRefusal,
  signatureRefusals,
} from "./run-requests.js";

// A signed request that a scan start now is verified exactly as a console decision is: the same canonical JSON, the
// same assertion over its hash, the same operators file, the same signer hostname. Nothing about it is believed
// because the console wrote it.

const SIGNING = "sign.wardensec.example.com";
const NOW = new Date("2026-09-12T12:00:00Z");
const alice = testAuthenticator("alice@example.com", SIGNING);
const mallory = testAuthenticator("mallory@example.com", SIGNING);

const OPERATORS = { operators: [{ email: alice.email, credentials: [alice.credential] }] } as unknown as OperatorsFile;

const BODY = RunRequestBody.parse({
  v: 1,
  kind: "run",
  instance_id: "wardensec",
  created: "2026-09-12T11:58:00.000Z",
  not_after: "2026-09-12T12:08:00.000Z",
  actor: alice.email,
  nonce: "q2Jk0x9vW3lN8sRt5yUe1A",
  note: "checking",
});

function ctx(over: { rpId?: string | undefined; now?: Date } = {}) {
  return {
    instanceId: "wardensec" as never,
    operators: OPERATORS,
    rpId: "rpId" in over ? over.rpId : SIGNING,
    now: over.now ?? NOW,
  };
}

function signed(body = BODY, device = alice) {
  return { ...body, sig: device.sign(runRequestBodyHash(body)) };
}

describe("verifying a request that a scan start now", () => {
  it("accepts one signed by a listed operator on the signer's own origin", () => {
    expect(runRequestRefusal(signed(), runRequestBodyHash(BODY), ctx())).toBeNull();
  });

  it("refuses a signer the operators file does not list, and a passkey it does not list for them", () => {
    expect(runRequestRefusal(signed(BODY, mallory), runRequestBodyHash(BODY), ctx())).toBe("unknown_credential");
    const asMallory = RunRequestBody.parse({ ...BODY, actor: mallory.email });
    expect(runRequestRefusal(signed(asMallory, mallory), runRequestBodyHash(asMallory), ctx())).toBe("not_operator");
  });

  it("refuses a body bound to another instance, and one dated further ahead than the reader's skew", () => {
    const foreign = RunRequestBody.parse({ ...BODY, instance_id: "wardensec-staging" });
    expect(runRequestRefusal(signed(foreign), runRequestBodyHash(foreign), ctx())).toBe("foreign_instance");
    const ahead = new Date(Date.parse(BODY.created) - FUTURE_SKEW_MS - 60_000);
    expect(runRequestRefusal(signed(), runRequestBodyHash(BODY), ctx({ now: ahead }))).toBe("future");
  });

  it("verifies nothing at all when the config names no signing hostname", () => {
    expect(runRequestRefusal(signed(), runRequestBodyHash(BODY), ctx({ rpId: undefined }))).toBe("no_rp_id");
  });

  it("refuses a signature made for another relying party, which is what a console-served page would produce", () => {
    const elsewhere = { ...BODY, sig: alice.sign(runRequestBodyHash(BODY), { rp: "wardensec.example.com" }) };
    expect(runRequestRefusal(elsewhere, runRequestBodyHash(BODY), ctx())).toBe("signature");
  });

  it("reads the body's own deadline rather than a fixed window", () => {
    expect(runRequestExpired(BODY, new Date("2026-09-12T12:07:59Z"))).toBe(false);
    expect(runRequestExpired(BODY, new Date("2026-09-12T12:08:00Z"))).toBe(true);
  });
});

// the console signed created + 10 minutes under a 15-minute tick, so a request signed just after a tick was dead
// before the next one read it. The lifetime is one tick, the time a tick may start late and the tick's own work before
// the gate reads requests, from the one constant; the signed not_after stays the hard bound.
describe("a request's lifetime against the scan tick", () => {
  const PREVIEW = {
    v: 1,
    kind: "preview",
    instance_id: "wardensec",
    actor: "K-1",
    nonce: "bm9uY2Utbm9uY2Utbm9uY2Utbg",
    key: "0".repeat(64),
    match: { over: "asset", kind: "s3.bucket", where: { eq: ["Versioning.Status", "Enabled"] } },
  };
  const bodyAt = (createdMs: number) =>
    RunRequestBody.parse({
      ...BODY,
      created: new Date(createdMs).toISOString(),
      not_after: new Date(createdMs + RUN_REQUEST_MAX_TTL_MS).toISOString(),
    });

  it("covers one tick, its late start and its own work, and stays bounded", () => {
    expect(RUN_REQUEST_MAX_TTL_MS).toBeGreaterThanOrEqual(SCAN_TICK_PERIOD_MS + SCAN_TICK_LATE_MS + SCAN_TICK_WALL_MS);
    // Held at 30 minutes when the tick moved to 5: a faster tick never makes a signed request lapse sooner.
    expect(RUN_REQUEST_MAX_TTL_MS).toBe(30 * 60_000);
  });

  it("is still valid when the next tick's gate reads it, whatever second it was signed in", () => {
    const mark = Date.parse("2026-11-07T10:15:00Z");
    for (let s = 0; s < SCAN_TICK_PERIOD_MS / 1000; s += 7) {
      const body = bodyAt(mark + s * 1000);
      const next = mark + SCAN_TICK_PERIOD_MS;
      // The next tick's pod on time or at the late limit, its gate after the tick's work up to the hard wall.
      for (const at of [next, next + SCAN_TICK_LATE_MS, next + SCAN_TICK_LATE_MS + SCAN_TICK_WALL_MS - 1000]) {
        expect(runRequestExpired(body, new Date(at))).toBe(false);
      }
      // The signed window is the bound: from not_after on, nothing takes it.
      expect(runRequestExpired(body, new Date(Date.parse(body.not_after)))).toBe(true);
    }
  });

  it("holds the recorded manual run request to what its owner signed", () => {
    // Signed 10:15:35 under the old ten-minute body: expired at 10:25:35, before the 10:30 check could read it.
    expect(runRequestExpired({ not_after: "2026-11-07T10:25:35.000Z" }, new Date("2026-11-07T10:30:14.495Z"))).toBe(
      true,
    );
    // The body the console signs now: valid until 10:45:35, so the 10:30 check reads it.
    const body = bodyAt(Date.parse("2026-11-07T10:15:35Z"));
    expect(body.not_after).toBe("2026-11-07T10:45:35.000Z");
    expect(runRequestExpired(body, new Date("2026-11-07T10:30:14.495Z"))).toBe(false);
  });

  it("holds every body to the bound the console signs, request and preview alike", () => {
    const created = Date.parse("2026-11-07T10:15:35Z");
    const over = { ...BODY, created: new Date(created).toISOString() };
    const tooLong = new Date(created + RUN_REQUEST_MAX_TTL_MS + 1000).toISOString();
    expect(RunRequestBody.safeParse({ ...over, not_after: tooLong }).success).toBe(false);
    const preview = { ...PREVIEW, created: new Date(created).toISOString() };
    expect(PreviewRequestSchema.safeParse({ ...preview, not_after: tooLong }).success).toBe(false);
    const fits = new Date(created + RUN_REQUEST_MAX_TTL_MS).toISOString();
    expect(PreviewRequestSchema.safeParse({ ...preview, not_after: fits }).success).toBe(true);
  });
});

// A console that is merely out of date produces none of these; a compromised one produces nothing else. Counting them
// is what turns a console compromise from a nuisance nobody reads into a finding on the board.
describe("counting the refusals worth a finding", () => {
  it("counts only the refusals that mean a signature could not be produced", () => {
    const records = [
      { verdict: "refused", why: "signature" },
      { verdict: "refused", why: "not_operator" },
      { verdict: "refused", why: "unknown_credential" },
      { verdict: "refused", why: "malformed" },
      // An out-of-date console produces these, and they say nothing about who holds the passkeys.
      { verdict: "refused", why: "foreign_instance" },
      { verdict: "refused", why: "future" },
      { verdict: "accepted" },
      { verdict: "expired" },
    ];
    expect(signatureRefusals(records)).toBe(4);
    expect(signatureRefusals(records)).toBeGreaterThan(REFUSAL_ALERT_THRESHOLD);
    expect(signatureRefusals([{ verdict: "accepted" }])).toBe(0);
  });
});

// a preview request is unsigned and bounded; the queue holds three per keeper, one per key, oldest first.
describe("preview requests", () => {
  const at = Date.parse("2026-10-22T06:00:00Z");
  const now = new Date(at);
  const make = (n: number, over: Record<string, unknown> = {}): PreviewRequest =>
    PreviewRequestSchema.parse({
      v: 1,
      kind: "preview",
      instance_id: "wardensec",
      created: new Date(at - 60_000).toISOString(),
      not_after: new Date(at + 4 * 60_000).toISOString(),
      actor: "K-1",
      nonce: "bm9uY2Utbm9uY2Utbm9uY2Utbg",
      key: n.toString(16).padStart(64, "0"),
      match: { over: "asset", kind: "s3.bucket", where: { eq: ["Versioning.Status", "Enabled"] } },
      ...over,
    });
  const queued = (rs: PreviewRequest[]) => rs.map((request, i) => ({ id: `${String(i).padStart(2, "0")}`, request }));
  const ctx = { instanceId: "wardensec", now, written: () => false };

  it("is refused for another instance, a future date or a closed window", () => {
    const c = { instanceId: "wardensec", now };
    expect(previewRequestRefusal(make(1), c)).toBeNull();
    expect(previewRequestRefusal(make(1, { instance_id: "staging" }), c)).toBe("foreign_instance");
    expect(
      previewRequestRefusal(
        make(1, { created: new Date(at + 3_600_000).toISOString(), not_after: new Date(at + 3_660_000).toISOString() }),
        c,
      ),
    ).toBe("future");
    expect(previewRequestRefusal(make(1, { not_after: new Date(at - 1000).toISOString() }), c)).toBe("expired");
  });

  it("cannot be written with a window past the request lifetime, an unknown kind or a stray field", () => {
    expect(() => make(1, { not_after: new Date(at - 60_000 + RUN_REQUEST_MAX_TTL_MS + 1000).toISOString() })).toThrow();
    expect(() => make(1, { kind: "run" })).toThrow();
    expect(() => make(1, { extra: 1 })).toThrow();
    expect(() => make(1, { window_days: 3 })).toThrow();
  });

  it("queues three per keeper, one per key, oldest first, and leaves out what is written", () => {
    const rs = [make(1), make(2), make(3), make(4), make(1), make(5, { actor: "K-2" })];
    expect(previewQueue(queued(rs), ctx).map((q) => q.request.key.slice(-1))).toEqual(["1", "2", "3", "5"]);
    expect(
      previewQueue(queued(rs), { ...ctx, written: (k) => k.endsWith("2") }).map((q) => q.request.key.slice(-1)),
    ).toEqual(["1", "3", "4", "5"]);
    expect(previewQueue(queued([make(1, { instance_id: "staging" })]), ctx)).toEqual([]);
  });
});
