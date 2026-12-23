import { afterEach, describe, expect, it, vi } from "vitest";
import type { HttpRequest, HttpResponse } from "../awslite/http.js";
import { handler, resetSignerConfigForTest } from "../signer/lambda.js";
import { s3Error } from "../testing/__fixtures__/awslite-bucket.js";
import { INSTALL_ID, REGION, VerifierWorld } from "../testing/verifier-world.js";
import { HEARTBEAT_REL, heartbeatBytes, writeHeartbeat } from "./heartbeat.js";
import { verifierWake } from "./main.js";
import { heartbeatWriter } from "./ports.js";

// The check-in from end to end: the verifier's own entry sweeps over the world's state bucket, and the signer function
// reads the object it left with its own read, as a keeper's /warrant page would. Only the clients' transport is the
// world's: the signer's S3 client is the one it builds itself, routed to the same bucket.

const route = vi.hoisted(() => ({ signer: null as null | ((req: HttpRequest) => Promise<HttpResponse>) }));

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);
vi.mock("../awslite/s3.js", async (importOriginal) => {
  const m = await importOriginal<typeof import("../awslite/s3.js")>();
  const none = () => Promise.reject(new Error("no route"));
  return {
    ...m,
    s3Client: (o: Parameters<typeof m.s3Client>[0]) =>
      m.s3Client(o.transport !== undefined ? o : { ...o, transport: route.signer ?? none }),
  };
});

/** The hub's own name for the state bucket: the only form the signer reads. */
const BUCKET = `wardensec-state-111122223333-${INSTALL_ID}`;
const KEY = `wardensec/${INSTALL_ID}/${HEARTBEAT_REL}`;
const SIGNER: Readonly<Record<string, string>> = {
  WARDEN_CONSOLE_HOSTNAME: "wardensec.example.com",
  WARDEN_SIGNING_HOSTNAME: "sign.wardensec.example.com",
  WARDEN_LOGIN_ORIGIN: "https://wardensec-dev-3f9a1c2e.auth.eu-central-1.amazoncognito.com",
  WARDEN_INSTALL_ID: INSTALL_ID,
  WARDEN_STATE_BUCKET: BUCKET,
  AWS_REGION: REGION,
  AWS_ACCESS_KEY_ID: "AKIDEXAMPLE00000",
  AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  AWS_SESSION_TOKEN: "session-token-0000",
};
const TAIL = "your signature is recorded and runs when it returns, only if the plan is still valid.";
const UNREAD = `Warden could not read when Defend last checked in; ${TAIL}`;

afterEach(() => {
  vi.unstubAllEnvs();
  resetSignerConfigForTest();
  route.signer = null;
});

function world(): VerifierWorld {
  const w = new VerifierWorld({ stateBucket: BUCKET });
  // S3 stamps each new version at the instant it is written: the sweep's own.
  w.state.clock = () => w.at;
  return w;
}

/** The signer's reads reach the world's bucket, and S3 answers them dated `at`. */
function signerReadsAt(w: VerifierWorld, at: number): void {
  route.signer = async (req) => {
    const res = await w.transport(req);
    return { ...res, headers: Object.freeze({ ...res.headers, date: new Date(at).toUTCString() }) };
  };
}

/** The /warrant page the signer function serves, and the warning it carries (null for none). */
async function warrantWarning(): Promise<string | null> {
  for (const [k, v] of Object.entries(SIGNER)) vi.stubEnv(k, v);
  resetSignerConfigForTest();
  const out = await handler({
    httpMethod: "GET",
    path: "/warrant",
    queryStringParameters: {},
    headers: { host: SIGNER.WARDEN_SIGNING_HOSTNAME as string, "x-forwarded-proto": "https" },
    body: "",
    isBase64Encoded: false,
  });
  expect(out.statusCode).toBe(200);
  const m = /<main id="signer"[^>]*?\sdata-defend-heartbeat="([^"]*)"/.exec(out.body);
  return m === null ? null : (m[1] as string);
}

describe("Defend's check-in, from the verifier's sweep to the signer's page", () => {
  it("a healthy sweep leaves a check-in the signer reads as fresh: the page warns of nothing", async () => {
    const w = world();
    const r = await verifierWake(w.wiring());
    expect(r.tick).toBe("written");
    expect(w.ticks()[0]).toMatchObject({ healthy: true });
    expect(w.state.latest(KEY)?.body.equals(heartbeatBytes("v1.0.0"))).toBe(true);
    signerReadsAt(w, w.at + 30_000);
    expect(await warrantWarning()).toBeNull();
  });

  it("every sweep rewrites it: read 30 s after the second sweep, the check-in is that sweep's", async () => {
    const w = world();
    const memos = w.memos();
    await verifierWake(w.wiring({}, memos));
    w.at += 100_000;
    const r = await verifierWake(w.wiring({}, memos));
    expect(r.tick).toBe("written");
    expect(w.state.objects.filter((o) => o.key === KEY)).toHaveLength(2);
    // 130 s after the first sweep's check-in, 30 s after the second's.
    signerReadsAt(w, w.at + 30_000);
    expect(await warrantWarning()).toBeNull();
  });

  it("a healthy verifier whose next sweep runs 100 s does not make the signer warn while it runs", async () => {
    // Sweeps start a minute apart and each check-in is written at its sweep's end: after a sweep that ended at once,
    // a next sweep of 100 s writes its check-in 160 s later. The page is read just before it lands.
    const w = world();
    const memos = w.memos();
    await verifierWake(w.wiring({}, memos));
    signerReadsAt(w, w.at + 159_000);
    expect(await warrantWarning()).toBeNull();
    w.at += 160_000;
    await verifierWake(w.wiring({}, memos));
    signerReadsAt(w, w.at + 1_000);
    expect(await warrantWarning()).toBeNull();
  });

  it("warns at one interval and one whole sweep: silent 180 s is checked in, 181 s is not", async () => {
    const w = world();
    await verifierWake(w.wiring());
    signerReadsAt(w, w.at + 180_000);
    expect(await warrantWarning()).toBeNull();
    signerReadsAt(w, w.at + 181_000);
    expect(await warrantWarning()).toBe(`Defend has not checked in for 3 minutes; ${TAIL}`);
  });

  it("a verifier silent past the bound: the page says for how many minutes", async () => {
    const w = world();
    await verifierWake(w.wiring());
    signerReadsAt(w, w.at + 300_000);
    expect(await warrantWarning()).toBe(`Defend has not checked in for 5 minutes; ${TAIL}`);
  });

  it("a sweep that is not healthy checks nothing in: the page says it could not read one", async () => {
    const w = world();
    w.state.put(`wardensec/${INSTALL_ID}/console/defend/acts/2026100512/aa.json`, "{}");
    w.state.put(`wardensec/${INSTALL_ID}/console/defend/acts/2026100512/aa.json`, "{}", { deleteMarker: true });
    await verifierWake(w.wiring());
    expect(w.ticks()[0]).toMatchObject({ healthy: false });
    expect(w.state.latest(KEY)).toBeUndefined();
    signerReadsAt(w, w.at + 30_000);
    expect(await warrantWarning()).toBe(UNREAD);
  });

  it("a check-in the signer is refused is said, never shown as fresh", async () => {
    const w = world();
    await verifierWake(w.wiring());
    route.signer = () => Promise.resolve(s3Error(403, "AccessDenied"));
    expect(await warrantWarning()).toBe(UNREAD);
  });

  it("a check-in S3 refuses, loses (412) or conflicts on (409) leaves the sweep and its tick as they were", async () => {
    for (const [status, code] of [
      [403, "AccessDenied"],
      [412, "PreconditionFailed"],
      [409, "ConditionalRequestConflict"],
    ] as const) {
      const w = world();
      w.state.override = (req) => (req.method === "PUT" && req.path === `/${KEY}` ? s3Error(status, code) : null);
      const r = await verifierWake(w.wiring());
      expect(r.tick, code).toBe("written");
      expect(w.ticks()[0], code).toMatchObject({ healthy: true });
      expect(w.state.latest(KEY), code).toBeUndefined();
      signerReadsAt(w, w.at + 30_000);
      expect(await warrantWarning(), code).toBe(UNREAD);
    }
  });

  it("a check-in whose ETag read is refused is not written blind, and the sweep stands", async () => {
    const w = world();
    w.state.override = (req) => (req.method === "GET" && req.path === `/${KEY}` ? s3Error(403, "AccessDenied") : null);
    const r = await verifierWake(w.wiring());
    expect(r.tick).toBe("written");
    expect(w.ticks()[0]).toMatchObject({ healthy: true });
    expect(w.state.requests.filter((q) => q.method === "PUT" && q.path === `/${KEY}`)).toEqual([]);
  });

  it("with no release in its environment the verifier is refused whole: no tick, no check-in", async () => {
    const w = world();
    const { WD_RELEASE: _, ...env } = w.env;
    const r = await verifierWake({ ...w.wiring(), env: () => env });
    expect(r.tick).toBe("none");
    expect(w.state.latest(KEY)).toBeUndefined();
  });
});

describe("the check-in's writer", () => {
  it("swaps by the object's ETag, puts the first only where none is, and never counts a lost write as written", async () => {
    const calls: string[] = [];
    const store = (etag: string | null, swap: "ok" | "changed") => ({
      get: () => Promise.resolve(etag === null ? null : { text: "", etag }),
      putIfAbsent: (k: string) => {
        calls.push(`absent ${k}`);
        return Promise.resolve("ok" as const);
      },
      putIfMatch: (k: string, _b: string, e: string) => {
        calls.push(`match ${k} ${e}`);
        return Promise.resolve(swap);
      },
    });
    expect(await writeHeartbeat(heartbeatWriter(store(null, "ok")), "v1.0.0")).toBe(true);
    expect(await writeHeartbeat(heartbeatWriter(store('"e1"', "ok")), "v1.0.0")).toBe(true);
    expect(await writeHeartbeat(heartbeatWriter(store('"e1"', "changed")), "v1.0.0")).toBe(false);
    expect(calls).toEqual([`absent ${HEARTBEAT_REL}`, `match ${HEARTBEAT_REL} "e1"`, `match ${HEARTBEAT_REL} "e1"`]);
    // A release no heartbeat can carry is refused before any write.
    expect(await writeHeartbeat(heartbeatWriter(store(null, "ok")), "")).toBe(false);
    expect(calls).toHaveLength(3);
  });
});
