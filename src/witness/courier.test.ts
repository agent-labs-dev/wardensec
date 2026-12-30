import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import type { IncomingMessage } from "node:http";
import { createServer, type Server } from "node:https";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import { getCACertificates, setDefaultCACertificates } from "node:tls";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { BOARD_URL } from "../notify/__fixtures__/notification.js";
import { gateMail, gateWebhook, withheldText } from "../notify/deliver.js";
import { DeliveryRound, deliverySignals, freshBook } from "../notify/delivery.js";
import { CHANNEL_KINDS, DeliveryStatement, RunWebhookV2, webhookBytes } from "../notify/destination.js";
import companion from "./courier/companion.test.json" with { type: "json" };
import {
  affectedLines,
  chatFrame,
  type FramedMail,
  frameMail,
  installSeal,
  isReporterLine,
  nameAffected,
  sameEndingLines,
} from "./courier/mail.js";
import {
  alarmMailDraft,
  DELIVERY_CHANNEL_KINDS,
  DELIVERY_OUTCOMES,
  deliveryTally,
  type MailSendDeps,
  noticeDraft,
  type PriorRun,
  type RunMailInput,
  recoversKnownGap,
  recoveryMailDraft,
  repeatsKnownGap,
  runMailDraft,
  runMailReasons,
  sendMail,
  sendWebhooks,
  withheldDraft,
} from "./courier/run.js";
import {
  type CourierSigner,
  checkWebhookUrl,
  courierKeyId,
  deliverWebhook,
  isPublicAddress,
  newDeliveryId,
  type PinnedRequest,
  pinnedPost,
  sendWebhook,
  signedMessage,
  verifyWebhook,
  WEBHOOK_RETRY_DELAYS_MS,
  type WebhookDeps,
  type WebhookTarget,
  webhookPayload,
} from "./courier/webhook.js";
import { CONTRACT } from "./obs.contract.js";

// The courier's webhook ("Webhook" and "Sending"; H10, L4). One signed body per message per target: the signature binds
// the target, the delivery and the time, so a genuine all-clear cannot be replayed to another target or later. The URL
// is checked twice, the host resolved once and the checked address connected to; no redirect is followed and no
// response body is read; three attempts, then the courier's retry ticks.

const HERE = dirname(fileURLToPath(import.meta.url));
const TLS = join(HERE, "..", "awslite", "__fixtures__", "tls");
const pem = (n: string): string => readFileSync(join(TLS, n), "utf8");

const KEYS = generateKeyPairSync("ec", { namedCurve: "P-256" });
const SPKI = KEYS.publicKey.export({ type: "spki", format: "der" });
const signer: CourierSigner = {
  spki: SPKI,
  sign: (message) => Promise.resolve(sign("sha256", message, KEYS.privateKey)),
};

const T_MS = Date.UTC(2026, 9, 9, 12, 0, 0);
const TARGET: WebhookTarget = { target_id: "C-0a1b2c3d", url: "https://hooks.example.com/in/abc", format: "json" };

function body(over: Record<string, unknown> = {}) {
  return {
    text: "Run 01J8Z5QK7N9M2P4R6T8V0X1Y3Z: 3 new, 0 open critical.",
    wardensec: {
      v: 2,
      type: "wardensec.run",
      delivery_id: "d-AAAAAAAAAAAAAAAAAAAA",
      target_id: TARGET.target_id,
      install: { mark: "decoy ash vigil cinder" },
      run: {
        run_id: "01J8Z5QK7N9M2P4R6T8V0X1Y3Z",
        profile: "full",
        state: "COMPLETE",
        finished: "2026-10-09T12:00:00Z",
        seal: "kindle quiet basalt lantern spark morrow",
      },
      license: "valid",
      open_alarms: 0,
      links: [{ label: "Board", url: BOARD_URL }],
      ...over,
    },
  };
}

interface Sent {
  req: PinnedRequest;
}

function fakeDeps(answers: (number | "network")[], over: Partial<WebhookDeps> = {}) {
  const sent: Sent[] = [];
  const slept: number[] = [];
  const deps: WebhookDeps = {
    signer,
    release: "1.0.0",
    now: () => T_MS,
    sleep: (ms) => {
      slept.push(ms);
      return Promise.resolve();
    },
    resolve: () => {
      return Promise.resolve([{ address: "93.184.216.34", family: 4 }]);
    },
    transport: (req) => {
      sent.push({ req });
      const a = answers.shift() ?? 200;
      return a === "network" ? Promise.reject(new Error("ECONNRESET")) : Promise.resolve({ status: a });
    },
    ...over,
  };
  return { deps, sent, slept };
}

const header = (req: PinnedRequest, name: string): string => req.headers[name] ?? "";
const pubPem = KEYS.publicKey.export({ type: "spki", format: "pem" }).toString();

describe("the signature binds the target, the delivery and the time", () => {
  it("signs sha256(domain, target, delivery, t, body) with the sending key, and says which key and when", async () => {
    const { deps, sent } = fakeDeps([200]);
    const out = await sendWebhook(TARGET, "{}", "d-abc", deps);
    expect(out).toMatchObject({ status: "delivered", attempts: 1, http_status: 200 });
    const req = sent[0]?.req as PinnedRequest;
    expect(header(req, "content-type")).toBe("application/json");
    expect(header(req, "user-agent")).toBe("wardensec-courier/1.0.0");
    expect(header(req, "wardensec-delivery")).toBe("d-abc/C-0a1b2c3d");
    const sig = /^k=([0-9a-f]{16});t=(\d+);s=([A-Za-z0-9_-]+)$/.exec(header(req, "wardensec-signature"));
    expect(sig?.[1]).toBe(createHash("sha256").update(SPKI).digest("hex").slice(0, 16));
    expect(sig?.[1]).toBe(courierKeyId(SPKI));
    expect(Number(sig?.[2])).toBe(T_MS / 1000);
    expect(signedMessage("C-0a1b2c3d", "d-abc", T_MS / 1000, "{}").toString("latin1")).toBe(
      `wardensec.webhook.v2\0C-0a1b2c3d\0d-abc\0${T_MS / 1000}\0{}`,
    );
    expect(
      await verifyWebhook({
        headers: req.headers,
        body: req.body,
        publicKey: KEYS.publicKey,
        nowS: T_MS / 1000,
        recordFirst: () => true,
        expectTarget: TARGET.target_id,
      }),
    ).toEqual({ ok: true, delivery_id: "d-abc", target_id: "C-0a1b2c3d" });
  });

  it("refuses a replay to another target, a stale or future time, a repeated delivery and a changed body", async () => {
    const { deps, sent } = fakeDeps([200]);
    await sendWebhook(TARGET, '{"text":"all clear"}', "d-abc", deps);
    const req = sent[0]?.req as PinnedRequest;
    const base = {
      headers: req.headers,
      body: req.body,
      publicKey: KEYS.publicKey,
      nowS: T_MS / 1000,
      recordFirst: () => true,
      expectTarget: TARGET.target_id,
    };
    // Another target: the receiver knows its own target id, and the delivery header names the one signed for.
    const moved = { ...req.headers, "wardensec-delivery": "d-abc/C-ffffffff" };
    expect(await verifyWebhook({ ...base, headers: moved })).toEqual({ ok: false, why: "target" });
    expect(await verifyWebhook({ ...base, headers: moved, expectTarget: "C-ffffffff" })).toEqual({
      ok: false,
      why: "signature",
    });
    expect(await verifyWebhook({ ...base, expectTarget: "C-ffffffff" })).toEqual({ ok: false, why: "target" });
    expect(await verifyWebhook({ ...base, nowS: T_MS / 1000 + 301 })).toEqual({ ok: false, why: "time" });
    expect(await verifyWebhook({ ...base, nowS: T_MS / 1000 - 301 })).toEqual({ ok: false, why: "time" });
    expect((await verifyWebhook({ ...base, nowS: T_MS / 1000 + 300 })).ok).toBe(true);
    expect(await verifyWebhook({ ...base, recordFirst: (id) => id !== "d-abc" })).toEqual({
      ok: false,
      why: "replayed",
    });
    expect(await verifyWebhook({ ...base, body: '{"text":"all clear!"}' })).toEqual({ ok: false, why: "signature" });
    const other = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey;
    expect(await verifyWebhook({ ...base, publicKey: other })).toEqual({ ok: false, why: "key" });
    expect(await verifyWebhook({ ...base, headers: { ...req.headers, "wardensec-signature": "k=1;t=x" } })).toEqual({
      ok: false,
      why: "header",
    });
  });

  // verifyWebhook records first, in one step, as
  // the published sample does, so the two agree; a separate seen(id) would leave the write to the caller.
  it("records a delivery id first and atomically, after every other check, so a concurrent duplicate never passes", async () => {
    const { deps, sent } = fakeDeps([200]);
    await sendWebhook(TARGET, '{"text":"all clear"}', "d-abc", deps);
    const req = sent[0]?.req as PinnedRequest;
    // An async store, as SET NX is: it resolves true only for the first caller.
    const ids = new Set<string>();
    const asked: string[] = [];
    const recordFirst = async (id: string): Promise<boolean> => {
      asked.push(id);
      await new Promise((r) => setTimeout(r, 1));
      if (ids.has(id)) return false;
      ids.add(id);
      return true;
    };
    const base = {
      headers: req.headers,
      body: req.body,
      publicKey: KEYS.publicKey,
      nowS: T_MS / 1000,
      recordFirst,
      expectTarget: TARGET.target_id,
    };
    // A forgery, a stale time and another target never spend the id.
    expect(await verifyWebhook({ ...base, body: `${req.body} ` })).toEqual({ ok: false, why: "signature" });
    expect(await verifyWebhook({ ...base, nowS: T_MS / 1000 + 301 })).toEqual({ ok: false, why: "time" });
    expect(await verifyWebhook({ ...base, expectTarget: "C-ffffffff" })).toEqual({ ok: false, why: "target" });
    expect(asked).toEqual([]);
    const verdicts = await Promise.all([verifyWebhook(base), verifyWebhook(base)]);
    expect(verdicts.filter((v) => v.ok)).toHaveLength(1);
    expect(verdicts.filter((v) => !v.ok)).toEqual([{ ok: false, why: "replayed" }]);
    // A store that answers anything but true is a refusal: a truthy value is not a first record.
    for (const answer of [1, "true", undefined, Promise.resolve(1)]) {
      const odd = (() => answer) as unknown as (id: string) => boolean;
      expect(await verifyWebhook({ ...base, recordFirst: odd })).toEqual({ ok: false, why: "replayed" });
    }
  });

  it("signs every attempt afresh, so a retry is never a stale signature", async () => {
    let now = T_MS;
    const sleep = (ms: number): Promise<void> => {
      now += ms;
      return Promise.resolve();
    };
    const { deps, sent } = fakeDeps([503, 200], { now: () => now, sleep });
    await sendWebhook(TARGET, "{}", "d-abc", deps);
    const times = sent.map((s) => /;t=(\d+);/.exec(header(s.req, "wardensec-signature"))?.[1]);
    expect(times).toEqual([String(T_MS / 1000), String(T_MS / 1000 + 2)]);
  });
});

// The receiver sample the website publishes for a webhook receiver, held in data/ so this test can run it.
describe("the published receiver sample", () => {
  const sample = JSON.parse(
    readFileSync(join(HERE, "..", "..", "data", "webhook", "receiver-sample.json"), "utf8"),
  ) as {
    code: string;
  };
  const code = sample.code;
  // Signature refusals are synchronous even when the replay store is asynchronous.
  const verify = new Function("require", `${code}\nreturn verifyWardenWebhookAsync;`)(
    createRequire(import.meta.url),
  ) as (
    headers: Record<string, string>,
    rawBody: string,
    publicKeyPem: string,
    ownTargetId: string,
    recordFirst: (id: string) => boolean | Promise<boolean>,
    nowS?: number,
  ) => boolean | Promise<boolean>;
  // A receiver's store: records an id and answers true only the first time, in one step (a unique key's INSERT).
  const store = () => {
    const ids = new Set<string>();
    const asked: string[] = [];
    const recordFirst = (id: string): boolean => {
      asked.push(id);
      if (ids.has(id)) return false;
      ids.add(id);
      return true;
    };
    return { recordFirst, asked };
  };

  it("adds two labelled signatures over the same delivery and preserves the legacy receiver", async () => {
    const second = {
      algorithm: "ml-dsa-87" as const,
      spki: Buffer.from(companion.spki, "base64"),
      sign: async () => Buffer.from(companion.signature, "base64"),
    };
    const { deps, sent } = fakeDeps([200], { companion: second });
    await sendWebhook(TARGET, "{}", "d-abc", deps);
    const req = sent[0]?.req as PinnedRequest;
    const p256 = header(req, "wardensec-signature");
    expect(header(req, "wardensec-signatures")).toBe(
      `alg=P-256;${p256},alg=ml-dsa-87;k=${courierKeyId(second.spki)};t=${T_MS / 1000};s=${(await second.sign()).toString("base64url")}`,
    );
    expect(await verify(req.headers, req.body, pubPem, TARGET.target_id, () => true, T_MS / 1000)).toBe(true);
    await expect(sendWebhook(TARGET, "changed", "d-abc", deps)).rejects.toThrow(/companion signature/);
    await expect(sendWebhook(TARGET, "{}", "d-abc", { ...deps, companion: { ...second, spki: SPKI } })).rejects.toThrow(
      /companion key/,
    );
    expect(sent).toHaveLength(1);
  });

  it("is about twenty lines of node:crypto and agrees with the notifier", async () => {
    const lines = code.trim().split("\n").length;
    expect(lines).toBeGreaterThanOrEqual(12);
    expect(lines).toBeLessThanOrEqual(30);
    expect(code).not.toMatch(/require\((?!"node:crypto"\))/);
    const { deps, sent } = fakeDeps([200]);
    await sendWebhook(TARGET, '{"text":"x"}', "d-abc", deps);
    const req = sent[0]?.req as PinnedRequest;
    expect(await verify(req.headers, req.body, pubPem, TARGET.target_id, () => true, T_MS / 1000)).toBe(true);
    expect(await verify(req.headers, req.body, pubPem, TARGET.target_id, () => false, T_MS / 1000)).toBe(false);
    expect(await verify(req.headers, `${req.body} `, pubPem, TARGET.target_id, () => true, T_MS / 1000)).toBe(false);
    expect(await verify(req.headers, req.body, pubPem, TARGET.target_id, () => true, T_MS / 1000 + 301)).toBe(false);
  });

  // A sample that asked seen(id) and left the recording to the caller would let two copies
  // of one delivery arriving together both pass the check before either was written. The sample hands the id to one
  // check-and-record step, and only once the signature verifies, so a forgery cannot spend a genuine id.
  it("checks and records a delivery id in one step, after the signature, so a duplicate never passes", async () => {
    const { deps, sent } = fakeDeps([200]);
    await sendWebhook(TARGET, '{"text":"x"}', "d-abc", deps);
    const req = sent[0]?.req as PinnedRequest;
    const { recordFirst, asked } = store();
    expect(await verify(req.headers, `${req.body} `, pubPem, TARGET.target_id, recordFirst, T_MS / 1000)).toBe(false);
    expect(asked).toEqual([]);
    expect(await verify(req.headers, req.body, pubPem, TARGET.target_id, recordFirst, T_MS / 1000)).toBe(true);
    expect(await verify(req.headers, req.body, pubPem, TARGET.target_id, recordFirst, T_MS / 1000)).toBe(false);
    expect(asked).toEqual(["d-abc", "d-abc"]);
    expect(sample.code).not.toMatch(/\bseen\(/);
  });

  // A store whose record step is a Promise (SET NX on any Node Redis client) must accept a genuine delivery
  // once and refuse its copy; unawaited, a Promise is never === true and every delivery was refused.
  it("awaits an async recordFirst, so SET NX accepts a genuine delivery once", async () => {
    const { deps, sent } = fakeDeps([200]);
    await sendWebhook(TARGET, '{"text":"x"}', "d-abc", deps);
    const req = sent[0]?.req as PinnedRequest;
    const ids = new Set<string>();
    const setNx = (id: string): Promise<boolean> => {
      const first = !ids.has(id);
      ids.add(id);
      return new Promise((r) => setTimeout(() => r(first), 1));
    };
    const both = await Promise.all([
      verify(req.headers, req.body, pubPem, TARGET.target_id, setNx, T_MS / 1000),
      verify(req.headers, req.body, pubPem, TARGET.target_id, setNx, T_MS / 1000),
    ]);
    expect(both.sort()).toEqual([false, true]);
    expect(code).toMatch(/^function verifyWardenWebhookAsync\(/m);
    expect(code).toMatch(/an insert on a unique key, or SET NX/);
  });

  // A receiver that records the id and then fails before it acts has lost the delivery: the courier's retry carries the
  // same id and is refused as a replay. The sample says so, and names the two ways a receiver keeps the delivery.
  it("tells the receiver that a retry of a recorded id is refused, and how to keep the delivery", () => {
    const comments = code
      .split("\n")
      .filter((l) => l.startsWith("//"))
      .map((l) => l.replace(/^\/\/ ?/, ""))
      .join(" ");
    expect(comments).toMatch(/retry of a delivery whose id is already recorded is refused as a replay/);
    expect(comments).toMatch(/record the id in the same transaction as the processing/);
    expect(comments).toMatch(/answer 2xx once it is recorded and process from your own queue/);
  });

  it("rejects a forged signature even without await and states each caveat once", async () => {
    const { deps, sent } = fakeDeps([200]);
    await sendWebhook(TARGET, "{}", "d-abc", deps);
    const req = sent[0]?.req as PinnedRequest;
    const { recordFirst, asked } = store();
    let rejected = 0;
    if (!verify(req.headers, "tampered", pubPem, TARGET.target_id, recordFirst, T_MS / 1000)) rejected++;
    expect(rejected).toBe(1);
    expect(asked).toEqual([]);
    for (const warning of ["Promise:", "atomic", "refused as a replay"]) expect(code.split(warning)).toHaveLength(2);
  });

  // An asynchronous store needs an awaited check. The sample
  // carries the awaited, === true call site as its usage line, and that exact line refuses a forgery and accepts a
  // genuine delivery; the old synchronous name is gone, so an old call site throws instead of passing.
  it("shows the awaited call site, and that line refuses a forgery", async () => {
    const { deps, sent } = fakeDeps([200]);
    await sendWebhook(TARGET, '{"text":"all clear"}', "d-abc", deps);
    const req = sent[0]?.req as PinnedRequest;
    const usage = /^\/\/ {3}(if \(\(await verifyWardenWebhookAsync\(.*\)\) !== true\) return reject\(\);)$/m.exec(
      code,
    )?.[1];
    expect(usage).toBeDefined();
    expect(code).not.toMatch(/\bverifyWardenWebhook\b/);
    const AsyncFunction = Object.getPrototypeOf(async () => undefined).constructor as new (
      ...a: string[]
    ) => (...v: unknown[]) => Promise<string>;
    const receive = new AsyncFunction(
      "verifyWardenWebhookAsync",
      "headers",
      "rawBody",
      "publicKeyPem",
      "ownTargetId",
      "recordFirst",
      `const reject = () => "rejected";\n${usage as string}\nreturn "accepted";`,
    );
    const forged = {
      ...req.headers,
      "wardensec-signature": header(req, "wardensec-signature").replace(/s=.*$/, "s=AAAA"),
    };
    const { recordFirst } = store();
    const at = (...a: Parameters<typeof verify>) => verify(a[0], a[1], a[2], a[3], a[4], T_MS / 1000);
    expect(await receive(at, forged, req.body, pubPem, TARGET.target_id, recordFirst)).toBe("rejected");
    expect(await receive(at, req.headers, req.body, pubPem, TARGET.target_id, recordFirst)).toBe("accepted");
    expect(await receive(at, req.headers, req.body, pubPem, TARGET.target_id, recordFirst)).toBe("rejected");
  });

  it("rejects a genuine delivery signed for another target, replayed to this one", async () => {
    const { deps, sent } = fakeDeps([200]);
    await sendWebhook(TARGET, '{"text":"all clear"}', "d-abc", deps);
    const req = sent[0]?.req as PinnedRequest;
    // Target B receives A's signed delivery unchanged: key, time and signature are valid, the id is new to B.
    expect(await verify(req.headers, req.body, pubPem, "C-ffffffff", () => true, T_MS / 1000)).toBe(false);
    expect(await verify(req.headers, req.body, pubPem, TARGET.target_id, () => true, T_MS / 1000)).toBe(true);
  });
});

describe("the URL rule and the address rule", () => {
  it("admits https on 443 to a dotted DNS name, and nothing else", () => {
    expect(checkWebhookUrl("https://hooks.example.com/in/abc").ok).toBe(true);
    expect(checkWebhookUrl("https://hooks.example.com:443/x").ok).toBe(true);
    for (const bad of [
      "http://hooks.example.com/x",
      "https://hooks.example.com:8443/x",
      "https://localhost/x",
      "https://10.0.0.1/x",
      "https://[::1]/x",
      "https://user:pw@hooks.example.com/x",
      `https://hooks.example.com/${"a".repeat(512)}`,
      "not a url",
      "https://0x7f000001/x",
      "https://2130706433/x",
    ]) {
      expect(checkWebhookUrl(bad).ok, bad).toBe(false);
    }
  });

  it("refuses loopback, link-local, private, shared, reserved and mapped addresses", () => {
    for (const a of ["93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"]) expect(isPublicAddress(a), a).toBe(true);
    for (const a of [
      "127.0.0.1",
      "10.1.2.3",
      "172.16.0.1",
      "192.168.1.1",
      "169.254.169.254",
      "100.64.0.1",
      "0.0.0.0",
      "192.0.2.1",
      "198.18.0.1",
      "224.0.0.1",
      "240.0.0.1",
      "255.255.255.255",
      "::1",
      "::",
      "fe80::1",
      "fd00::1",
      "ff02::1",
      "::ffff:127.0.0.1",
      "::ffff:10.0.0.1",
      "64:ff9b::a00:1",
      "2001:db8::1",
      "not an address",
    ]) {
      expect(isPublicAddress(a), a).toBe(false);
    }
  });

  it("resolves once and connects to the checked address: a second answer can never point elsewhere", async () => {
    const answers = [[{ address: "93.184.216.34", family: 4 }], [{ address: "127.0.0.1", family: 4 }]];
    const { deps, sent } = fakeDeps(["network", 503, 200], {
      resolve: () => Promise.resolve(answers.shift() ?? []),
    });
    const out = await sendWebhook(TARGET, "{}", "d-abc", deps);
    expect(out.status).toBe("delivered");
    expect(sent.map((s) => s.req.address)).toEqual(["93.184.216.34", "93.184.216.34", "93.184.216.34"]);
    expect(sent.every((s) => s.req.hostname === "hooks.example.com")).toBe(true);
    // One resolution for all three attempts: the second answer was never asked for.
    expect(answers).toHaveLength(1);
  });

  it("refuses to send when any answer is not public, and when the URL fails at send time", async () => {
    const { deps, sent } = fakeDeps([200], {
      resolve: () =>
        Promise.resolve([
          { address: "93.184.216.34", family: 4 },
          { address: "169.254.169.254", family: 4 },
        ]),
    });
    expect(await sendWebhook(TARGET, "{}", "d-abc", deps)).toEqual({
      status: "refused",
      reason: "address",
      attempts: 0,
    });
    expect(await sendWebhook({ ...TARGET, url: "https://10.0.0.1/x" }, "{}", "d-abc", deps)).toEqual({
      status: "refused",
      reason: "url",
      attempts: 0,
    });
    const none = fakeDeps([200], { resolve: () => Promise.reject(new Error("ENOTFOUND")) });
    expect(await sendWebhook(TARGET, "{}", "d-abc", none.deps)).toMatchObject({ status: "failed", reason: "resolve" });
    expect(sent).toHaveLength(0);
  });
});

describe("retries", () => {
  it("tries three times at 0, 2 and 8 seconds on network errors and 5xx, then leaves it to the retry tick", async () => {
    expect(WEBHOOK_RETRY_DELAYS_MS).toEqual([0, 2000, 8000]);
    const { deps, sent, slept } = fakeDeps(["network", 502, 503]);
    const out = await sendWebhook(TARGET, "{}", "d-abc", deps);
    expect(out).toEqual({ status: "failed", reason: "status", attempts: 3, http_status: 503 });
    expect(sent).toHaveLength(3);
    expect(slept).toEqual([2000, 8000]);
  });

  it("makes one request and waits for nothing when its caller keeps the retries", async () => {
    for (const answer of ["network", 503] as const) {
      const { deps, sent, slept } = fakeDeps([answer, 200]);
      const out = await sendWebhook(TARGET, "{}", "d-abc", { ...deps, singleAttempt: true });
      expect(out).toMatchObject({ status: "failed", attempts: 1 });
      expect([sent.length, slept]).toEqual([1, []]);
    }
  });

  it("starts nothing once its signal aborts: not after signing, not a retry, and it waits for no answer", async () => {
    const early = fakeDeps([200]);
    const stop = new AbortController();
    const signer = {
      ...early.deps.signer,
      sign: async (m: Buffer) => {
        stop.abort();
        return await early.deps.signer.sign(m);
      },
    };
    const out = await sendWebhook(TARGET, "{}", "d-abc", { ...early.deps, signer, signal: stop.signal });
    expect(out).toMatchObject({ status: "failed", attempts: 0 });
    expect(early.sent).toEqual([]);

    const during = new AbortController();
    let posts = 0;
    const transport = (r: PinnedRequest) => {
      posts++;
      expect(r.signal).toBe(during.signal);
      setTimeout(() => during.abort(), 10);
      return new Promise<never>(() => undefined);
    };
    const { deps } = fakeDeps([]);
    expect(await sendWebhook(TARGET, "{}", "d-abc", { ...deps, transport, signal: during.signal })).toMatchObject({
      status: "failed",
      attempts: 1,
    });
    expect(posts).toBe(1);

    const waiting = new AbortController();
    const slow = fakeDeps([503, 200]);
    const sleep = () => {
      waiting.abort();
      return new Promise<never>(() => undefined);
    };
    expect(await sendWebhook(TARGET, "{}", "d-abc", { ...slow.deps, sleep, signal: waiting.signal })).toMatchObject({
      status: "failed",
      http_status: 503,
    });
    expect(slow.sent).toHaveLength(1);
  });

  it("takes a 4xx as final, and a redirect as a failure it never follows", async () => {
    const a = fakeDeps([404]);
    expect(await sendWebhook(TARGET, "{}", "d-abc", a.deps)).toEqual({
      status: "failed",
      reason: "status",
      attempts: 1,
      http_status: 404,
    });
    const b = fakeDeps([302]);
    expect(await sendWebhook(TARGET, "{}", "d-abc", b.deps)).toEqual({
      status: "failed",
      reason: "redirect",
      attempts: 1,
      http_status: 302,
    });
    expect(b.sent).toHaveLength(1);
  });
});

describe("the gated delivery", () => {
  const gate = (b: unknown) => gateWebhook(b, { packs: ["core"], canaries: [], allowed_links: [BOARD_URL] });
  const withheld = (codes: readonly string[]) => withheldText("01J8Z5QK7N9M2P4R6T8V0X1Y3Z", codes);

  it("sends the whole body to a json target and only {text} to a chat target, the bytes the install service judged", async () => {
    const { deps, sent } = fakeDeps([200, 200]);
    const b = body();
    const json = await deliverWebhook({ target: TARGET, body: b, delivery_id: "d-1" }, { ...deps, gate, withheld });
    expect(json).toMatchObject({ status: "delivered", withheld: false });
    expect(sent[0]?.req.body).toBe(webhookBytes(RunWebhookV2.parse(b), "json"));
    const chat = await deliverWebhook(
      { target: { ...TARGET, format: "chat" }, body: b, delivery_id: "d-2" },
      { ...deps, gate, withheld },
    );
    expect(chat.status).toBe("delivered");
    expect(sent[1]?.req.body).toBe(JSON.stringify({ text: b.text }));
    expect(webhookPayload(RunWebhookV2.parse(b), "chat")).toBe(webhookBytes(RunWebhookV2.parse(b), "chat"));
  });

  it("sends the fixed withheld message in place of a refused body, and says the report was withheld: never silence", async () => {
    const { deps, sent } = fakeDeps([200]);
    const leaky = body({ links: [{ label: "Board", url: "https://elsewhere.example.net/" }] });
    const out = await deliverWebhook({ target: TARGET, body: leaky, delivery_id: "d-1" }, { ...deps, gate, withheld });
    expect(out).toMatchObject({ status: "delivered", withheld: true });
    expect(out.withheld && out.codes.length > 0).toBe(true);
    const sentBody = JSON.parse(sent[0]?.req.body ?? "{}") as { text: string };
    expect(Object.keys(sentBody)).toEqual(["text"]);
    expect(sentBody.text).toMatch(
      /^Run 01J8Z5QK7N9M2P4R6T8V0X1Y3Z finished; the report was held back by Warden's safety check: [A-Z0-9_]+\.$/,
    );
    expect(sent[0]?.req.body).not.toContain("elsewhere");
  });

  it("mints delivery ids the body schema and the install service both accept", () => {
    let i = 0;
    // A random source that keeps producing twelve-digit runs is retried until it does not.
    const digits = (n: number) => Buffer.alloc(n, 0x01);
    const ids = Array.from({ length: 50 }, () => newDeliveryId());
    ids.push(newDeliveryId((n) => (i++ < 3 ? digits(n) : Buffer.alloc(n, 0x0a))));
    for (const id of ids) {
      expect(id).toMatch(/^D-[0-9A-HJKMNP-TV-Z]{20}$/);
      expect(id).not.toMatch(/[0-9]{12}|[0-9a-fA-F]{32}/);
      expect(gate(body({ delivery_id: id })).ok, id).toBe(true);
    }
  });
});

describe("the pinned transport against a live TLS peer", () => {
  let saved: string[] = [];
  const servers: Server[] = [];
  const hits: string[] = [];
  beforeAll(() => {
    saved = getCACertificates("default");
    setDefaultCACertificates([...saved, pem("ca.pem")]);
  });
  afterAll(() => {
    setDefaultCACertificates(saved);
    for (const s of servers) s.closeAllConnections();
    for (const s of servers) s.close();
  });

  async function peer(
    handler: (req: IncomingMessage, res: import("node:http").ServerResponse) => void,
    cert = "localhost",
  ) {
    const s = createServer({ key: pem(`${cert}.key.pem`), cert: pem(`${cert}.pem`) }, (req, res) => {
      hits.push(`${req.method} ${req.headers.host} ${req.url}`);
      handler(req, res);
    });
    s.on("tlsClientError", () => undefined);
    servers.push(s);
    await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
    return (s.address() as AddressInfo).port;
  }
  const req = (port: number, path = "/in"): PinnedRequest => ({
    url: new URL(`https://localhost:${port}${path}`),
    hostname: "localhost",
    address: "127.0.0.1",
    family: 4,
    headers: { "content-type": "application/json" },
    body: "{}",
    timeoutMs: 1500,
  });

  it("returns the status of a peer that streams an endless body, without reading it", async () => {
    const port = await peer((_q, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      const tick = setInterval(() => res.write("x".repeat(16384)), 1);
      res.on("close", () => clearInterval(tick));
    });
    const started = Date.now();
    expect(await pinnedPost(req(port))).toEqual({ status: 200 });
    expect(Date.now() - started).toBeLessThan(1500);
  });

  it("reports a redirect's status and never follows it", async () => {
    hits.length = 0;
    const port = await peer((_q, res) => {
      res.writeHead(302, { location: `https://localhost:${port}/elsewhere` });
      res.end();
    });
    expect(await pinnedPost(req(port))).toEqual({ status: 302 });
    expect(hits).toEqual([`POST localhost:${port} /in`]);
  });

  it("connects to the pinned address with the original name for TLS and Host, and refuses a wrong name", async () => {
    hits.length = 0;
    const port = await peer((_q, res) => res.writeHead(204).end());
    // The URL's own host does not resolve; only the pinned address is ever dialled.
    const pinned = { ...req(port), url: new URL(`https://localhost:${port}/in`) };
    expect(await pinnedPost(pinned)).toEqual({ status: 204 });
    expect(hits[0]).toBe(`POST localhost:${port} /in`);
    const wrong = await peer((_q, res) => res.writeHead(204).end(), "elsewhere");
    await expect(pinnedPost(req(wrong))).rejects.toThrow();
  });

  it("tears down a request in flight when its signal aborts, and starts none after", async () => {
    hits.length = 0;
    const stop = new AbortController();
    let closed: (() => void) | undefined;
    const gone = new Promise<void>((r) => {
      closed = r;
    });
    const port = await peer((_q, res) => {
      res.on("close", () => closed?.());
      stop.abort();
    });
    await expect(pinnedPost({ ...req(port), signal: stop.signal })).rejects.toThrow("aborted");
    await gone;
    await expect(pinnedPost({ ...req(port), signal: stop.signal })).rejects.toThrow("aborted");
    expect(hits).toHaveLength(1);
  });

  it("gives up on a peer that never answers, at the timeout", async () => {
    const port = await peer(() => undefined);
    const started = Date.now();
    await expect(pinnedPost({ ...req(port), timeoutMs: 300 })).rejects.toThrow();
    expect(Date.now() - started).toBeLessThan(1500);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// what one run sends. Run mail only when something is new and severe or the run did not complete; every mail
// through the gate, a refused one replaced by the fixed withheld mail; no line ever holds twelve digits in a row; and
// every delivery leaves a statement whose channel kind and outcome are closed words.

describe("run mail triggers", () => {
  const f = (state: string, severity: string, self_code: string | null = null) => ({ state, severity, self_code });

  it("mails on a new, baseline or reopened finding at high or critical, a new self code at high, or an incomplete run", () => {
    expect(runMailReasons("COMPLETE", [])).toEqual([]);
    expect(runMailReasons("COMPLETE", [f("NEW", "high")])).toEqual(["severe"]);
    expect(runMailReasons("COMPLETE", [f("REOPENED", "critical")])).toEqual(["severe"]);
    expect(runMailReasons("COMPLETE", [f("BASELINE", "high")])).toEqual(["severe"]);
    expect(runMailReasons("COMPLETE", [f("NEW", "critical", "LEDGER_REWRITE")])).toEqual(["self"]);
    expect(runMailReasons("PARTIAL", [])).toEqual(["incomplete"]);
    expect(runMailReasons("FAILED", [f("NEW", "high"), f("NEW", "high", "X_Y")])).toEqual([
      "incomplete",
      "severe",
      "self",
    ]);
  });

  it("does not mail on what is standing, changed or below high", () => {
    for (const x of [f("PERSISTING", "critical"), f("CHANGED", "high"), f("NEW", "medium"), f("RESOLVED", "critical")])
      expect(runMailReasons("COMPLETE", [x])).toEqual([]);
  });
});

describe("run mail for the same missed reads", () => {
  const at = (hour: number, day = 19) => `2026-10-${day}T${String(hour).padStart(2, "0")}:00:00.000Z`;
  const gaps = (...keys: string[]) => new Set(keys);
  const told = (time: string, outcome = "delivered") => ({
    history: [{ at: time, message: "run", outcome }],
    waiting: false,
  });
  const none = { history: [], waiting: false };

  it("mails 24 identical hourly checks once, and once more after 07:00 UTC", () => {
    let mails: { history: { at: string; message: string; outcome: string }[]; waiting: boolean } = none;
    let prior: PriorRun | null = null;
    const sent: string[] = [];
    for (let i = 0; i < 24; i++) {
      const finished = new Date(Date.parse(at(8)) + i * 3_600_000).toISOString();
      const now = { state: "PARTIAL", finished, gaps: gaps("iam/3333") };
      if (!repeatsKnownGap(now, prior, mails)) {
        sent.push(finished);
        mails = { ...mails, history: [...mails.history, { at: finished, message: "run", outcome: "delivered" }] };
      }
      prior = now;
    }
    expect(sent).toEqual([at(8), at(7, 20)]);
  });

  it("mails a daily scan that ends before 07:00 UTC every day it misses the same reads", () => {
    const now = { state: "PARTIAL", finished: at(6, 20), gaps: gaps("a") };
    const prior: PriorRun = { state: "PARTIAL", finished: at(6), gaps: gaps("a") };
    // The mail goes a moment after the scan ends, so a day later it is still inside the last 24 hours.
    expect(repeatsKnownGap(now, prior, told("2026-10-19T06:00:30.000Z"))).toBe(false);
    // Two checks on the same side of 07:00 still say it once.
    expect(repeatsKnownGap({ ...now, finished: at(5, 20) }, { ...prior, finished: at(23) }, told(at(8)))).toBe(true);
  });

  it("is news when a read is newly missed, the state is worse, or nobody was told", () => {
    const now = { state: "PARTIAL", finished: at(10), gaps: gaps("a", "b") };
    const prior: PriorRun = { state: "PARTIAL", finished: at(9), gaps: gaps("a", "b", "c") };
    expect(repeatsKnownGap(now, prior, told(at(8)))).toBe(true);
    expect(repeatsKnownGap(now, prior, { history: [], waiting: true })).toBe(true);
    expect(repeatsKnownGap(now, { ...prior, gaps: gaps("a") }, told(at(8)))).toBe(false);
    expect(repeatsKnownGap({ ...now, state: "DEGRADED" }, prior, told(at(8)))).toBe(false);
    expect(repeatsKnownGap(now, { ...prior, state: "COMPLETE" }, told(at(8)))).toBe(false);
    expect(repeatsKnownGap(now, prior, none)).toBe(false);
    expect(repeatsKnownGap(now, prior, told(at(8), "failed"))).toBe(false);
    expect(repeatsKnownGap(now, prior, told(at(9, 18)))).toBe(false);
    // A cause that is not a missed read, or a predecessor whose reads are not known, is never called old.
    expect(repeatsKnownGap({ ...now, gaps: gaps() }, prior, told(at(8)))).toBe(false);
    expect(repeatsKnownGap(now, { ...prior, gaps: null }, told(at(8)))).toBe(false);
    expect(repeatsKnownGap(now, null, told(at(8)))).toBe(false);
  });

  it("says once that a profile is whole again, and stops repeating it when the profile keeps changing", () => {
    const now = { state: "COMPLETE", finished: at(12) };
    const prior: PriorRun = { state: "PARTIAL", finished: at(11), gaps: null };
    expect(recoversKnownGap(now, prior, told(at(8)))).toBe(true);
    expect(recoversKnownGap(now, { ...prior, state: "COMPLETE" }, told(at(8)))).toBe(false);
    expect(recoversKnownGap(now, prior, none)).toBe(false);
    expect(recoversKnownGap({ ...now, state: "PARTIAL" }, prior, told(at(8)))).toBe(false);
    const sent = (n: number) => ({
      history: Array.from({ length: n }, (_, i) => ({ at: at(i + 1), message: "run", outcome: "delivered" })),
      waiting: false,
    });
    // A first mail, three new gaps and the daily mail can be one outage. Six mails in a day are a profile that keeps
    // changing.
    expect(recoversKnownGap(now, prior, sent(5))).toBe(true);
    expect(recoversKnownGap(now, prior, sent(6))).toBe(false);
    for (const profile of ["full", "log"] as const) {
      const draft = recoveryMailDraft(profile, now.finished);
      expect(gateMail(framed(draft), "run", GATE).ok).toBe(true);
    }
    expect(recoveryMailDraft("log", now.finished).subject).toBe("Change check complete again");
  });
});

const GATE = { packs: ["core"] as const, canaries: ["wardensec-canary-7QmZ"] };
const RUN: RunMailInput = {
  profile: "full",
  state: "COMPLETE",
  finished: "2026-10-19T07:00:01.123456Z",
  counts: { new: 2, changed: 0, resolved: 1, reopened: 0, open_critical: 1, open_high: 3 },
  reasons: ["severe", "self"],
  alarms: [{ code: "LEDGER_REWRITE", band: "critical", title: "The run ledger was rewritten" }],
  license: [],
};
const framed = (d: { subject: string; lines: readonly string[] }): FramedMail =>
  frameMail(d, { install_seal: installSeal(createHash("sha256").update("g").digest("hex")) });

describe("the run mail passes the install service and names no run id", () => {
  it("builds fixed words that the install service admits", () => {
    const d = runMailDraft(RUN);
    expect(d.subject).toBe("Full scan complete: 2 new findings, 1 critical open");
    const body = d.lines.join(" ");
    expect(body).toContain("Full scan complete, 19 Oct 2026, 07:00 UTC.");
    expect(body).toContain("In Runs, open this scan to match these counts.");
    expect(body).toContain("Open Findings for resource names and evidence.");
    expect(body).toContain("Findings counted by this scan: 2 new, 0 changed, 1 fixed. Open: 1 critical, 3 high.");
    expect(d.lines.join(" ")).toContain("The run ledger was rewritten. (critical, LEDGER_REWRITE)");
    expect(gateMail(framed(d), "run", GATE).ok).toBe(true);
  });

  it("puts plain alarm meanings before their codes without splitting sentences", () => {
    const codes = ["EVENT_READ_FLOODED", "DEADMAN_UNSUBSCRIBED", "RUN_STOPPED"];
    const draft = runMailDraft({
      ...RUN,
      profile: "log",
      state: "DEGRADED",
      reasons: ["incomplete", "self"],
      alarms: codes.map((code) => ({ code, band: "high", title: "Alarm raised" })),
    });
    expect(draft.lines.slice(-3)).toEqual([
      "Too many events of one kind to read them all. (high, EVENT_READ_FLOODED)",
      "No confirmed recipient for the silence alarm. (high, DEADMAN_UNSUBSCRIBED)",
      "A run stopped early. (high, RUN_STOPPED)",
    ]);
    expect(draft.lines.join(" ")).not.toMatch(/jewel|2026-10-19T/);
    expect(gateMail(framed(draft), "run", GATE).ok).toBe(true);
  });

  it("never holds twelve digits in a row, whatever the counts", () => {
    const huge = { new: 1e15, changed: 1e15, resolved: 1e15, reopened: 1e15, open_critical: 1e15, open_high: 1e15 };
    const d = runMailDraft({ ...RUN, counts: huge });
    expect(`${d.subject}\n${d.lines.join("\n")}`).not.toMatch(/[0-9]{12}/);
    const large = { new: 98765, changed: 4321, resolved: 1234, reopened: 10, open_critical: 4321, open_high: 98765 };
    expect(gateMail(framed(runMailDraft({ ...RUN, counts: large })), "run", GATE).ok).toBe(true);
    const n = noticeDraft([
      { seq: 1e15, kind: "suppress", cls: "loud", keepers: 1e15, solo: false, status: "applied" },
    ]);
    expect(n.lines.join("\n")).not.toMatch(/[0-9]{12}/);
  });

  it("drops an alarm, a notice record or a state that is not of our shape rather than print it", () => {
    const d = runMailDraft({
      ...RUN,
      state: 'x"; rm -rf /',
      alarms: [
        { code: "lower", band: "high", title: "t" },
        { code: "OK_CODE", band: "high", title: 'a "quoted" title' },
      ],
    });
    expect(d.lines[0]).toBe("Full scan state unknown, 19 Oct 2026, 07:00 UTC.");
    expect(d.lines.join(" ")).not.toMatch(/OK_CODE|quoted|lower/);
    const n = noticeDraft([{ seq: 3, kind: "Suppress Me", cls: "loud", keepers: 1, solo: true, status: "applied" }]);
    expect(n.lines.join(" ")).not.toContain("Record #3");
    expect(
      noticeDraft([{ seq: 3, kind: "policy.change", cls: "loud", keepers: 1, solo: true, status: "locked" }]).lines[2],
    ).toBe("Record #3, signed by 1 approver: locked.");
  });

  it("an alarm mail names its first alarm in plain words in the subject, and its code only in the body", () => {
    const d = alarmMailDraft(RUN.alarms, "opened");
    expect(d.subject).toBe("Alarm opened: The run ledger was rewritten");
    expect(d.lines).toEqual([
      "Alarm opened. Read it on the Health page of your console.",
      "The run ledger was rewritten. (critical, LEDGER_REWRITE)",
    ]);
    expect(gateMail(framed(d), "alarm", GATE).ok).toBe(true);
  });
});

describe("the frame of a chat message", () => {
  const draft = { subject: "Under attack: case k-3f9a2c1b", lines: ["A case is Under attack."] };
  const frame = { account: "111122223333", install_id: "aaaaaaab", consoleHost: "console.example.com" };

  it("adds the account, the console's host and the install, and none of the mail rule", () => {
    expect(chatFrame(draft, frame)).toEqual({
      subject: "Under attack: case k-3f9a2c1b (account ending 3333)",
      lines: [
        "A case is Under attack.",
        "Use your saved console address. Compare its hostname with console.example.com.",
        "Install ID: aaaaaaab.",
      ],
    });
  });

  it("leaves out a host, an install id and an account that are not of our shape", () => {
    const odd = { account: "x", install_id: "<!channel>", consoleHost: "https://evil.invalid/x" };
    expect(chatFrame(draft, odd)).toEqual(draft);
    expect(chatFrame(draft, { consoleHost: null })).toEqual(draft);
  });

  it("keeps the account the message is about, and says once which install reported it", () => {
    const about = { ...draft, subject: "Under attack: case k-3f9a2c1b (account ending 7777)" };
    const own = "Reported by the Warden install in account ending 3333.";
    for (const framed of [chatFrame(about, frame), frameMail(about, { ...frame, install_seal: null })]) {
      expect(framed.subject).toBe(about.subject);
      expect(framed.lines.filter((l) => l === own)).toHaveLength(1);
    }
    // The install's own account needs no second mention.
    const same = chatFrame(about, { ...frame, account: "777777777777" });
    expect(same.lines.join(" ")).not.toContain("Reported by");
  });

  it("moves the account a draft's own line names into its subject, inside the subject's limit", () => {
    const lines = [...draft.lines, ...affectedLines("777777777777")];
    expect(lines.at(-1)).toBe("Affected account: ending 7777.");
    expect(nameAffected({ ...draft, lines })).toEqual({ subject: `${draft.subject} (account ending 7777)`, lines });
    expect(nameAffected({ subject: "x".repeat(99), lines }).subject).toMatch(/^x+\.\.\. \(account ending 7777\)$/);
    expect(nameAffected({ subject: "x".repeat(99), lines }).subject).toHaveLength(99);
    expect(nameAffected(draft)).toEqual(draft);
    for (const id of [undefined, "7777", "not an account"]) expect(affectedLines(id)).toEqual([]);
  });

  it("tells two accounts with the same last four digits apart by their full ids, and prints neither", () => {
    const [own, other] = ["111122223333", "333333333333"];
    const line = "Reported by the Warden install in another account that also ends 3333.";
    expect(sameEndingLines(other, own)).toEqual([line]);
    expect(isReporterLine(line)).toBe(true);
    for (const [a, b] of [
      [own, own],
      ["777777777777", own],
      [undefined, own],
      ["3333", own],
    ])
      expect(sameEndingLines(a, b)).toEqual([]);
  });
});

describe("sending: gate, withheld, publish, and the delivery statement", () => {
  const sent: { subject: string; message: string }[] = [];
  const deps = (over: Partial<MailSendDeps> = {}): MailSendDeps => ({
    frame: framed,
    gate: (m, kind) => gateMail(m, kind, GATE),
    publish: (subject, message) => {
      sent.push({ subject, message });
      return Promise.resolve();
    },
    newId: () => "d-1",
    ...over,
  });

  it("publishes a mail the install service admits and records a delivered email", async () => {
    sent.length = 0;
    const st = await sendMail(runMailDraft(RUN), "run", RUN.finished, deps());
    expect(st).toEqual({
      v: 1,
      delivery_id: "d-1",
      channel_kind: "email",
      outcome: "delivered",
      message: "run",
      attempts: 1,
      withheld: false,
    });
    expect(DeliveryStatement.parse(st)).toEqual(st);
    expect(sent[0]?.message.split("\n").find((line) => line.startsWith("Install check words"))).toMatch(
      /^Install check words: (?:[a-z]+ ){5}[a-z]+$/,
    );
    expect(sent[0]?.message).not.toMatch(/Watchdog|Signature:/);
  });

  it("replaces a refused mail by the fixed withheld mail, never by silence", async () => {
    sent.length = 0;
    const leaky = { subject: "x", lines: ["Account 111122223333 is wide open."] };
    const st = await sendMail(leaky, "run", RUN.finished, deps());
    expect(st).toMatchObject({ outcome: "refused", withheld: true, reason: "withheld", attempts: 1 });
    expect(sent).toHaveLength(1);
    expect(sent[0]?.message.replace(/\n/g, " ")).toMatch(/failed a mail safety check \([A-Z][A-Z0-9_]+\)\./);
    expect(sent[0]?.message).not.toContain("111122223333");
    expect(withheldDraft("run", RUN.finished, "G10:SWEEP_HIT").lines.join(" ")).toBe(
      "Warden held back the report of the run that finished 19 Oct 2026, 07:00 UTC: it failed a mail safety check (G10:SWEEP_HIT). Read it on your console.",
    );
  });

  it("records a failed publish and a missing topic, and never throws", async () => {
    const failing = await sendMail(
      runMailDraft(RUN),
      "run",
      null,
      deps({ publish: () => Promise.reject(new Error("x")) }),
    );
    expect(failing).toMatchObject({ outcome: "failed", reason: "publish" });
    expect(await sendMail(runMailDraft(RUN), "run", null, deps({ publish: null }))).toMatchObject({
      outcome: "skipped",
      reason: "no_topic",
      attempts: 0,
    });
  });

  it("webhook deliveries leave statements too, and the tally counts by closed words", async () => {
    const targets: WebhookTarget[] = [{ target_id: "t-1", url: "https://hooks.example.com/x", format: "json" }];
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const signer: CourierSigner = {
      spki: publicKey.export({ type: "spki", format: "der" }),
      sign: async (m) => sign("sha256", m, privateKey),
    };
    const base = {
      signer,
      release: "r1",
      now: () => 1_700_000_000_000,
      sleep: () => Promise.resolve(),
      resolve: async () => [{ address: "93.184.216.34", family: 4 }],
      newId: () => "d-2",
      withheld: (codes: readonly string[]) => withheldText("01HZX4S3ZQ7Y8N2M5K6J7H8G9F", codes),
      gate: () => ({ ok: false as const, codes: ["PAYLOAD_INVALID"] }),
    };
    const refused = await sendWebhooks(targets, {}, "run", { ...base, transport: async () => ({ status: 204 }) });
    expect(refused).toEqual([
      {
        v: 1,
        delivery_id: "d-2",
        channel_kind: "webhook",
        outcome: "refused",
        message: "run",
        attempts: 1,
        withheld: true,
        reason: "withheld",
        target_id: "t-1",
      },
    ]);
    for (const status of [503, 404, 302]) {
      const [failure] = await sendWebhooks(targets, {}, "run", { ...base, transport: async () => ({ status }) });
      if (!failure) throw new Error("missing statement");
      expect(failure).toMatchObject({
        outcome: "failed",
        withheld: true,
        reason: status === 302 ? "redirect" : "status",
        attempts: status === 503 ? 3 : 1,
      });
      const round = new DeliveryRound(freshBook(T_MS, null), T_MS);
      round.record(failure, { route: "webhook", draft: { subject: "Report", lines: ["Report"] }, finished: null });
      expect(round.book.targets["t-1"]?.last_delivered).toBeNull();
      expect(round.book.pending).toHaveLength(1);
      expect(deliverySignals(round.book, T_MS + 86_400_000, "111122223333").map((s) => s.code)).toContain(
        "REPORT_UNDELIVERED",
      );
    }
    let sent = false;
    const [blocked] = await sendWebhooks(targets, {}, "run", {
      ...base,
      resolve: async () => [{ address: "127.0.0.1", family: 4 }],
      transport: () => {
        sent = true;
        return Promise.resolve({ status: 204 });
      },
    });
    expect(sent).toBe(false);
    expect(blocked).toMatchObject({ outcome: "refused", withheld: true, attempts: 0, reason: "address" });
    const failed = await sendWebhooks(targets, {}, "run", {
      ...base,
      gate: () => ({ ok: true as const, body: { text: "ok" } }),
      transport: async () => ({ status: 404 }),
    });
    expect(failed[0]).toMatchObject({ outcome: "failed", reason: "status", attempts: 1 });
    for (const st of [...refused, ...failed]) expect(DeliveryStatement.parse(st)).toEqual(st);
    expect(deliveryTally([...refused, ...failed]).webhook).toEqual({ delivered: 0, failed: 1, refused: 1, skipped: 0 });
  });

  it("channel_kind and outcome are closed enums, one list each, declared in the contract", () => {
    expect(DELIVERY_CHANNEL_KINDS).toEqual(["email", "webhook"]);
    expect(DELIVERY_OUTCOMES).toEqual(["delivered", "failed", "refused", "skipped"]);
    expect(CHANNEL_KINDS).toBe(DELIVERY_CHANNEL_KINDS);
    expect(CONTRACT.enums.DeliveryChannelKind).toBe(DELIVERY_CHANNEL_KINDS);
    expect(CONTRACT.enums.DeliveryOutcome).toBe(DELIVERY_OUTCOMES);
    const ok = {
      v: 1,
      delivery_id: "d-1",
      channel_kind: "email",
      outcome: "delivered",
      message: "run",
      attempts: 1,
      withheld: false,
    };
    expect(DeliveryStatement.safeParse({ ...ok, channel_kind: "sms" }).success).toBe(false);
    expect(DeliveryStatement.safeParse({ ...ok, outcome: "bounced" }).success).toBe(false);
    expect(DeliveryStatement.safeParse({ ...ok, address: "a@b.c" }).success).toBe(false);
    expect(DeliveryStatement.safeParse({ ...ok, delivery_id: "run-111122223333" }).success).toBe(false);
  });
});
