import { describe, expect, it, vi } from "vitest";
import { s3Client } from "../awslite/s3.js";
import { Bucket } from "../testing/__fixtures__/awslite-bucket.js";
import { sealEntry } from "./ledger.js";
import { publishActMail } from "./steps.js";
import { mailCursor } from "./steps-acts.js";
import { DefendStore, HEAD_KEY, ledgerKey, replayCheck, seqOfKey, verdictKey } from "./store.js";

// The verifier's version-aware view of its prefixes, against a local fake of one versioned bucket: a delete marker or a
// second version under `defend/` or `console/defend/` is `tampered`; reads are pinned to the listed version; writes are
// conditional; and the replay guard holds through the decided index even when the verdict key is hidden.

const CREDS = {
  accessKeyId: "ASIAEXAMPLEEXAMPLE01",
  secretAccessKey: "secretsecretsecretsecretsecretsecretsecr",
  sessionToken: "sessiontokensessiontoken",
};
const ROOT = "wardensec/prod/";
const H = "ab".repeat(32);

function setup() {
  const bucket = new Bucket("wd-state");
  const s3 = s3Client({ region: "eu-west-1", credentials: () => CREDS, transport: bucket.transport });
  return { bucket, store: new DefendStore({ s3, bucket: "wd-state", instance: "prod" }) };
}

describe("keys", () => {
  it("names ledger slots by a 12-digit seq and reads them back", () => {
    expect(ledgerKey(0)).toBe("defend/ledger/000000000000.json");
    expect(seqOfKey(ledgerKey(4711))).toBe(4711);
    expect(seqOfKey("defend/ledger/4711.json")).toBeNull();
    expect(seqOfKey("defend/ledger/000000000001.json.bak")).toBeNull();
    expect(() => ledgerKey(-1)).toThrow(RangeError);
    expect(verdictKey(H)).toBe(`defend/verdicts/${H}.json`);
    expect(() => verdictKey("../x")).toThrow(RangeError);
  });

  it("refuses a key outside the Defend prefixes and an instance it does not address", async () => {
    const { store } = setup();
    await expect(store.read("authority/r/x.json")).rejects.toThrow(RangeError);
    await expect(store.putOnce("findings/x.json", "{}")).rejects.toThrow(RangeError);
    await expect(store.putOnce(HEAD_KEY, "{}")).rejects.toThrow(RangeError);
    const s3 = s3Client({ region: "eu-west-1", credentials: () => CREDS, transport: new Bucket("b").transport });
    expect(() => new DefendStore({ s3, bucket: "b", instance: "../x" })).toThrow(RangeError);
  });
});

describe("the tamper scan", () => {
  it("passes a clean bucket and returns its live keys sorted", async () => {
    const { bucket, store } = setup();
    bucket.put(`${ROOT}defend/ledger/000000000001.json`, "{}");
    bucket.put(`${ROOT}defend/ledger/000000000000.json`, "{}");
    bucket.put(`${ROOT}console/defend/acts/2026101912/${H}.json`, "{}");
    bucket.put(`${ROOT}findings/x.json`, "{}");
    const scan = await store.scan(["defend/", "console/defend/"]);
    expect(scan.tampered).toEqual([]);
    expect(scan.keys).toEqual([
      `console/defend/acts/2026101912/${H}.json`,
      "defend/ledger/000000000000.json",
      "defend/ledger/000000000001.json",
    ]);
  });

  it("names a delete marker under defend/ and under console/defend/", async () => {
    const { bucket, store } = setup();
    bucket.put(`${ROOT}defend/verdicts/${H}.json`, "{}");
    bucket.put(`${ROOT}defend/verdicts/${H}.json`, "", { deleteMarker: true });
    bucket.put(`${ROOT}console/defend/sigs/${H}/c.json`, "", { deleteMarker: true });
    const scan = await store.scan(["defend/", "console/defend/"]);
    expect(scan.tampered).toEqual([
      { reason: "delete_marker", key: `console/defend/sigs/${H}/c.json` },
      { reason: "delete_marker", key: `defend/verdicts/${H}.json` },
    ]);
    expect(scan.keys).toEqual([]);
  });

  it("names a second version of a write-once key, but not of the head, which is swapped", async () => {
    const { bucket, store } = setup();
    bucket.put(`${ROOT}defend/ledger/000000000000.json`, "{}");
    bucket.put(`${ROOT}defend/ledger/000000000000.json`, '{"forged":true}');
    bucket.put(`${ROOT}${HEAD_KEY}`, "{}");
    bucket.put(`${ROOT}${HEAD_KEY}`, "{}");
    const scan = await store.scan(["defend/"]);
    expect(scan.tampered).toEqual([{ reason: "extra_version", key: "defend/ledger/000000000000.json" }]);
    expect(scan.keys).toEqual([HEAD_KEY]);
  });

  it("names a delete marker on the head", async () => {
    const { bucket, store } = setup();
    bucket.put(`${ROOT}${HEAD_KEY}`, "{}");
    bucket.put(`${ROOT}${HEAD_KEY}`, "", { deleteMarker: true });
    expect((await store.scan(["defend/"])).tampered).toEqual([{ reason: "delete_marker", key: HEAD_KEY }]);
    expect(await store.readHead()).toEqual({ state: "tampered", tamper: { reason: "delete_marker", key: HEAD_KEY } });
  });

  it("names a delete marker on the head buried below the first listing page", async () => {
    const { bucket, store } = setup();
    bucket.put(`${ROOT}${HEAD_KEY}`, '{"seq":0}');
    bucket.put(`${ROOT}${HEAD_KEY}`, "", { deleteMarker: true });
    for (let i = 0; i < 1005; i++) bucket.put(`${ROOT}${HEAD_KEY}`, '{"seq":0}');
    expect(await store.readHead()).toEqual({
      state: "tampered",
      tamper: { reason: "delete_marker", key: HEAD_KEY },
    });
    expect(await store.read(HEAD_KEY)).toEqual({
      state: "tampered",
      tamper: { reason: "delete_marker", key: HEAD_KEY },
    });
  });

  it("reads a clean head with more than one listing page of versions", async () => {
    const { bucket, store } = setup();
    for (let i = 0; i < 1005; i++) bucket.put(`${ROOT}${HEAD_KEY}`, '{"seq":0}');
    bucket.put(`${ROOT}${HEAD_KEY}`, '{"seq":1}');
    expect(await store.readHead()).toMatchObject({ state: "present", text: '{"seq":1}' });
  });
});

describe("reads", () => {
  it("reads the one version the listing showed, by its id", async () => {
    const { bucket, store } = setup();
    const v = bucket.put(`${ROOT}defend/ledger/000000000000.json`, '{"a":1}');
    const r = await store.read("defend/ledger/000000000000.json");
    expect(r).toMatchObject({ state: "present", text: '{"a":1}', versionId: v.versionId });
    const get = bucket.requests.at(-1);
    expect(get?.method).toBe("GET");
    expect(new URLSearchParams(get?.queryString).get("versionId")).toBe(v.versionId);
  });

  it("answers absent for a key never written and tampered for a hidden or doubled one", async () => {
    const { bucket, store } = setup();
    expect(await store.read("defend/ledger/000000000000.json")).toEqual({ state: "absent" });
    bucket.put(`${ROOT}defend/ledger/000000000000.json`, "{}");
    bucket.put(`${ROOT}defend/ledger/000000000000.json`, "", { deleteMarker: true });
    expect(await store.read("defend/ledger/000000000000.json")).toMatchObject({
      state: "tampered",
      tamper: { reason: "delete_marker" },
    });
    bucket.put(`${ROOT}defend/ledger/000000000001.json`, "{}");
    bucket.put(`${ROOT}defend/ledger/000000000001.json`, "{}");
    expect(await store.read("defend/ledger/000000000001.json")).toMatchObject({
      state: "tampered",
      tamper: { reason: "extra_version" },
    });
  });
});

describe("writes", () => {
  it("writes a slot once, with If-None-Match, and answers exists to the second writer", async () => {
    const { bucket, store } = setup();
    expect(await store.putOnce("defend/ledger/000000000000.json", '{"a":1}')).toBe("written");
    expect(bucket.requests.at(-1)?.headers["if-none-match"]).toBe("*");
    expect(await store.putOnce("defend/ledger/000000000000.json", '{"a":2}')).toBe("exists");
    expect(bucket.latest(`${ROOT}defend/ledger/000000000000.json`)?.body.toString()).toBe('{"a":1}');
  });

  it("swaps the head from the ETag it read, and loses to a writer that moved it first", async () => {
    const { bucket, store } = setup();
    const first = await store.swapHead('{"seq":0}', null);
    expect(first).toMatchObject({ ok: true });
    expect(bucket.requests.at(-1)?.headers["if-none-match"]).toBe("*");
    expect(await store.swapHead('{"seq":0}', null)).toBe("lost");
    if (first === "lost") throw new Error("unreachable");
    const second = await store.swapHead('{"seq":1}', first.etag);
    expect(second).toMatchObject({ ok: true });
    expect(bucket.requests.at(-1)?.headers["if-match"]).toBe(first.etag);
    expect(await store.swapHead('{"seq":2}', first.etag)).toBe("lost");
    expect(await store.readHead()).toMatchObject({ state: "present", text: '{"seq":1}' });
  });
});

describe("the replay guard", () => {
  it("is fresh only with no verdict key and no decided entry", async () => {
    const { store } = setup();
    expect(await replayCheck(store, new Set(), H)).toBe("fresh");
  });

  it("refuses a written verdict", async () => {
    const { bucket, store } = setup();
    bucket.put(`${ROOT}${verdictKey(H)}`, "{}");
    expect(await replayCheck(store, new Set(), H)).toBe("replay");
  });

  it("refuses by the decided index even when the verdict key is hidden", async () => {
    const { store } = setup();
    // The verdict was never stored, or its write was lost: the ledger still decided the act.
    expect(await replayCheck(store, new Set([H]), H)).toBe("replay");
  });

  it("calls a delete marker on the verdict tamper, not fresh", async () => {
    const { bucket, store } = setup();
    bucket.put(`${ROOT}${verdictKey(H)}`, "{}");
    bucket.put(`${ROOT}${verdictKey(H)}`, "", { deleteMarker: true });
    expect(await replayCheck(store, new Set(), H)).toBe("tampered");
    expect(await replayCheck(store, new Set([H]), H)).toBe("tampered");
  });
});

it("two wakes publishing the same held row deliver one notice", async () => {
  const { store } = setup();
  const at = "2026-10-19T12:00:00Z";
  const event = {
    account: "444455556666",
    region: "eu-west-1",
    event_id: "0f0e0d0c-0b0a-4908-8706-050403020100",
    event_time: at,
    sha256: H,
  };
  const notice = sealEntry({ kind: "held_firing", order: H, hold: "budget", event }, null, {
    at,
    verifier_build: H,
    authority_anchor: { head: H, hash: H, count: 1, seq: 0 },
  });
  const sent: string[] = [];
  const ports = () => ({
    entries: async () => [notice],
    cursor: mailCursor(store, async () => false, Date.now),
    act: async () => null,
    topic: {
      publish: (s: string) => Promise.resolve(void sent.push(s)),
    },
    mail: { console_origin: "https://console.example.test" },
    log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  });
  await Promise.all([publishActMail(ports()), publishActMail(ports())]);
  expect(sent).toHaveLength(1);
  await publishActMail(ports());
  expect(sent).toHaveLength(1);
});

it("an abandoned notice claim can be retried after the owning wake times out", async () => {
  const { bucket, store } = setup();
  let at = Date.now();
  bucket.clock = () => at;
  const cursor = () =>
    mailCursor(
      store,
      async () => false,
      () => at,
    );
  await expect(cursor().deliver(1, () => Promise.reject(new Error("wake stopped")))).rejects.toThrow("wake stopped");
  const send = vi.fn(() => Promise.resolve("ok" as const));
  expect(await cursor().deliver(1, send)).toBe("busy");
  expect(send).not.toHaveBeenCalled();
  at += 121001;
  expect(await cursor().deliver(1, send)).toBe("ok");
  expect(send).toHaveBeenCalledTimes(1);
});
