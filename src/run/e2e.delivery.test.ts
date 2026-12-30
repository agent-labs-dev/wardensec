import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { FoldClock } from "../authority/time.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { RunLedgerRecord, stateKeys } from "../model/index.js";
import { DeliveryBook } from "../notify/delivery.js";
import * as digest from "../notify/digest.js";
import { firstNoticeStore, replayFirstNotices } from "../notify/first-notices.js";
import { decodePosture } from "../posture/store.js";
import { fakeBucket } from "../state/__fixtures__/fakes.js";
import { PostRecord, StateStore } from "../state/s3.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { DAY, HOUR, keeperId, Ledger, MIN, newKey } from "../testing/authority-ledger.js";
import { ledgerSources } from "../testing/authority-run.js";
import {
  courierKeyId,
  courierPublicKeyPem,
  type PinnedRequest,
  stagedCourierSigner,
} from "../witness/courier/webhook.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
  NOTICE_CALLS,
  NOTICE_PUBLISHED,
} from "./__fixtures__/estate.js";
import { deployedStageSeams, type RunResult, runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// end to end: the run's own push step (persist_post) is the courier. The scope step reads the delivery book the
// previous round wrote and raises what it holds; the round sends the daily letter to the notice topic and to the signed
// report room; the book is written back and the run record carries each target's history. The network and the topic are
// the only stand-ins.

const posts: PinnedRequest[] = [];
const GONE_URL = "https://hooks.slack.com/services/T0ABC123/B0ABC123/zyxwvutsrqponmlkjihgfedc";
vi.mock("node:dns/promises", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:dns/promises")>();
  return { ...real, lookup: () => Promise.resolve([{ address: "34.0.0.10", family: 4 }]) };
});
vi.mock("../witness/courier/webhook.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../witness/courier/webhook.js")>();
  return {
    ...real,
    pinnedPost: (r: PinnedRequest) => {
      // The second room never answers: it is the target that goes silent.
      if (r.url.toString() === GONE_URL) return Promise.resolve({ status: 503 });
      posts.push(r);
      return Promise.resolve({ status: 200 });
    },
  };
});

const K1 = keeperId(1);
const ROOM_URL = "https://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx";
const ROOM = "C-0000000c";
const GONE = "C-0000000d";
const fp = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const log = createObsLogger({ level: "silent" });

describe("the push step's delivery round, through the run", () => {
  const TIMEOUT = 120_000;
  const mails: { subject: string; message: string }[] = [];
  const noticeCalls: string[] = [];
  let result: RunResult;
  let book: DeliveryBook;
  let record: RunLedgerRecord | null = null;
  let now = 0;
  let bytes: Uint8Array = new Uint8Array();
  let posture: Uint8Array | undefined;
  let instance = "";
  let post: PostRecord | null = null;
  let firstNotice: unknown;
  const replayed: string[] = [];

  beforeAll(async () => {
    const estate = makeOfflineEstate();
    // The first round, 07:00 UTC the day before: the second room fails, and the book and the run record say so.
    estate.clock.advance(HOUR);
    const first = estate.clock.now();
    now = first + 25 * HOUR;
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const L = new Ledger(HUB, config.config.instance_id);
    L.t = first - 2 * DAY;
    const a = newKey(K1);
    L.genesis([a], undefined, {
      channels: [
        { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
        { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: K1 },
        { channel_id: ROOM, role: "report", kind: "webhook", fp: fp(ROOM_URL), format: "chat" },
        { channel_id: GONE, role: "report", kind: "webhook", fp: fp(GONE_URL), format: "chat" },
      ],
      egress: { hosts: ["hooks.slack.com"] },
    });
    L.put("secret.stage", K1, { secret: "notify_address", value_id: "v_x", fingerprint: fp(ROOM_URL) }, { key: a });
    L.put("secret.stage", K1, { secret: "notify_address", value_id: "v_y", fingerprint: fp(GONE_URL) }, { key: a });
    L.wait(DAY + HOUR);
    L.t = Math.min(L.t, first - MIN);
    const key = stateKeys.delivery({ instance_id: config.config.instance_id, profile: config.config.scan.profile });
    const noticeBucket = fakeBucket([], `wardensec-advisories-${HUB}-${config.config.instance_id}-n`);
    const round = (n: number) => {
      installAwsMocks(estate.clock, estate.scenario);
      return runLifecycle({
        config,
        log,
        env: ENV,
        paths,
        clock: estate.clock,
        random: deterministicRandom(`delivery-${n}`),
        ...buildStages({
          ...estate.deps(n),
          firstNoticeS3: () => noticeBucket.client,
          authority: () => ledgerSources(L, () => ({})),
          authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
          slackWebhooks: () => Promise.resolve([ROOM_URL, GONE_URL]),
        }),
        gate: () => Promise.resolve({ run: true, trigger: "scheduled", sentence: "Scheduled run." }),
      });
    };
    estate.scenario.confirmSubscription = "pending";
    const firstDigest = vi.spyOn(digest, "caseDigestDraft").mockReturnValueOnce({
      subject: "Last hour: case summary",
      lines: ["One case remains open."],
    });
    let started!: () => void;
    const startedReceipt = new Promise<void>((resolve) => {
      started = resolve;
    });
    const heldReceipt = vi.spyOn(StateStore.prototype, "putRunDelivery").mockImplementation(() => {
      started();
      return new Promise(() => undefined);
    });
    const firstRun = round(1);
    await startedReceipt;
    const firstResult = await Promise.race([
      firstRun,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error("Receipt held the published run open")), 10_000).unref(),
      ),
    ]);
    expect(heldReceipt).toHaveBeenCalled();
    heldReceipt.mockRestore();
    expect(firstResult.state).not.toBe("FAILED_POST");
    firstDigest.mockRestore();
    if (config.secrets === undefined) throw new Error("missing fixture secrets");
    const store = firstNoticeStore(noticeBucket.client, HUB, config.config.instance_id, config.secrets);
    firstNotice = (await store.read())?.batch;
    expect(noticeBucket.objects.get("r")).toBeDefined();
    expect(Buffer.from(noticeBucket.objects.get("r") ?? []).toString()).not.toContain("Full scan");
    const firstPost = PostRecord.parse(
      estate.bucket.getJson(stateKeys.post(config.config.instance_id, firstResult.run_id)),
    );
    expect(firstPost.notice_held).toBeGreaterThan(0);
    expect(NOTICE_PUBLISHED.some(({ subject }) => subject.startsWith("Full scan"))).toBe(false);
    let confirmed = false;
    const tick = {
      store,
      now: () => estate.clock.now(),
      eligible: () => Promise.resolve(confirmed ? ["owner@example.com"] : []),
      gate: { packs: config.policy.detectors.packs, canaries: [] },
      publish: ({ subject }: { subject: string }) => {
        replayed.push(subject);
        return Promise.resolve("accepted" as const);
      },
    };
    await replayFirstNotices(tick);
    expect(replayed).toEqual([]);
    confirmed = true;
    await replayFirstNotices(tick);
    await replayFirstNotices(tick);
    expect((await store.read())?.batch.entries).toEqual([]);
    // 08:00 UTC the next day: the letter is due, and the second room has received nothing for 25 hours.
    estate.clock.advance(25 * HOUR);
    posts.length = 0;
    // One address on the Notice topic is still waiting for its confirmation when this round reads it.
    estate.scenario.confirmSubscription = "pending";
    result = await round(2);
    mails.push(...NOTICE_PUBLISHED);
    noticeCalls.push(...NOTICE_CALLS);
    post = PostRecord.parse(estate.bucket.getJson(stateKeys.post(config.config.instance_id, result.run_id)));
    bytes = estate.bucket.objects.get(key) ?? new Uint8Array();
    instance = config.config.instance_id;
    posture = estate.bucket.objects.get(stateKeys.posture(config.config.instance_id));
    book = DeliveryBook.parse(JSON.parse(new TextDecoder().decode(bytes)));
    const head = estate.bucket.objects.get(stateKeys.ledgerHead(config.config.instance_id));
    record = head === undefined ? null : RunLedgerRecord.parse(JSON.parse(new TextDecoder().decode(head)));
  }, TIMEOUT);

  it("raises REPORT_UNDELIVERED on this run's board from the book the previous round wrote", () => {
    const raised = result.artifacts.findings.filter(
      (f) => f.rule_id === "V-025" && f.facts.code === "REPORT_UNDELIVERED",
    );
    expect(raised).toHaveLength(1);
    expect(raised[0]?.severity.assigned).toBe("high");
  });

  it("sends the letter to the notice topic and to the signed report room, once", () => {
    expect(mails.filter((m) => m.subject.startsWith("Daily report"))).toHaveLength(1);
    const letters = posts.filter((p) => p.body.includes("Daily report"));
    expect(letters.map((p) => p.url.toString())).toEqual([ROOM_URL]);
    // The run's own clock moved on while it ran: the letter went at its post step, the same UTC day.
    expect(Date.parse(book.letter_at ?? "")).toBeGreaterThanOrEqual(now);
    expect(book.letter_at?.slice(0, 10)).toBe(new Date(now).toISOString().slice(0, 10));
  });

  it("durably holds the first scan's notices before SNS while the recipient is pending", () => {
    expect(firstNotice).toMatchObject({
      closed: true,
      entries: expect.arrayContaining([
        expect.objectContaining({
          status: "held",
          notice: { subject: expect.stringContaining("Full scan"), message: expect.any(String) },
        }),
      ]),
    });
    const kept = firstNotice as { entries: { notice: { subject: string } }[] };
    expect(replayed).toEqual(kept.entries.map(({ notice }) => `Late: ${notice.subject.slice(0, 93)}`));
    expect(replayed.some((subject) => subject.startsWith("Late: Last hour:"))).toBe(true);
  });

  it("records what the Notice topic accepted and the subscriptions it read, with their time", () => {
    // The case digest goes through its own publisher after the run's delivery receipt is written.
    const report = mails.filter((m) => m.subject.startsWith("Full scan ") || m.subject.startsWith("Daily report"));
    expect(report).toHaveLength(2);
    expect(mails.some((m) => m.subject.startsWith("Last hour:"))).toBe(true);
    expect(post?.notice_published).toBe(report.length);
    expect(post?.notice_subscriptions).toMatchObject({ confirmed: 0, pending: 1 });
    expect(Date.parse(post?.notice_subscriptions?.at ?? "")).toBeGreaterThanOrEqual(now);
    // A full scan names no full-scan baseline of its own.
    expect(post?.full_baseline).toBeUndefined();
  });

  it("reads the Notice subscriptions before its first publish, so the receipt dates the state it published under", () => {
    expect(noticeCalls.indexOf("publish")).toBeGreaterThan(-1);
    expect(noticeCalls.indexOf("list")).toBeGreaterThan(-1);
    expect(noticeCalls.indexOf("list")).toBeLessThan(noticeCalls.indexOf("publish"));
  });

  it("writes the book back and carries each target's history in the run record", () => {
    expect(book.targets.notice?.last_delivered).not.toBeNull();
    expect(book.targets[ROOM]?.history.map((h) => [h.message, h.outcome])).toContainEqual(["letter", "delivered"]);
    expect(record?.delivery?.letter).toBe(book.letter_at);
    expect(record?.delivery?.targets.map((t) => t.target_id)).toEqual([ROOM, GONE, "notice"].sort());
  });

  it("vouches for the book it wrote in the run record, so the next run trusts those bytes and no others", () => {
    expect(record?.delivery?.book_sha256).toBe(createHash("sha256").update(bytes).digest("hex"));
  });

  // (wiring audit 2 D6): the run writes the assurance panel's facts after its fold, and the letter's line reads them. A
  // live value no run read is null in the object, so the line would say it is not read; reads the guard.
  it("writes the assurance facts the console and the CLI read, and the letter prints their line", () => {
    expect(posture).toBeDefined();
    const facts = decodePosture(posture ?? new Uint8Array(), now + HOUR);
    expect(facts).not.toBeNull();
    expect(facts?.keepers.map((k) => k.key_class)).toEqual(["device_bound"]);
    // This line's subject changed: the run now reads the guard row. The estate is a member account whose organisation
    // holds no root SCP that is this release's guard, so the live value is read, and it is none.
    expect(facts?.guard).toEqual({ signed: "none", live: "none", member_account: true });
    expect(instance).not.toBe("");
    const letter = mails.find((m) => m.subject.startsWith("Daily report"));
    expect(letter?.message.replace(/\s+/g, " ")).toMatch(
      /Approvers: 1, [^,]+, as signed on \d{1,2} [A-Z][a-z]{2} \d{4}\. Organization policy: none\./,
    );
  });
});

// end to end: the deployed run's own seam (deployedStageSeams, what makeRunCommand builds its stages with) reads the
// staged URLs from Secret wardensec-push-staged where the scanner CronJob mounts it. A Slack notice reaches the signed
// room whose URL the gate wrote there; a signed room with no staged URL is a failed `unstaged` delivery, raised as
// REPORT_UNDELIVERED a day later, never a silent skip.
describe("Slack through the mounted push-staged Secret, as the deployed run reads it", () => {
  const TIMEOUT = 120_000;
  const UNSTAGED = "C-0000000e";
  let result: RunResult;
  let book: DeliveryBook;
  const SIGNING_KEY = "Q7mZ-4kd_9TbRw2xQ7mZ-4kd_9TbRw2xQ7mZ";
  let courierFile: { v: number; key_id: string; public_key: string } | null = null;

  beforeAll(async () => {
    posts.length = 0;
    const estate = makeOfflineEstate();
    estate.clock.advance(HOUR);
    const first = estate.clock.now();
    const mount = makeTempDir("wd-push-staged-");
    // What ESO writes from the gate's PutSecretValue: one URL per line (src/gate/openings.ts pushStagedText).
    writeFileSync(join(mount, "notify_address"), `${ROOM_URL}\n`);
    writeFileSync(join(mount, "webhook_signing_key"), SIGNING_KEY);
    const paths = { ...makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML }), pushStagedDir: mount };
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const L = new Ledger(HUB, config.config.instance_id);
    L.t = first - 2 * DAY;
    const a = newKey(K1);
    L.genesis([a], undefined, {
      channels: [
        { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
        { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: K1 },
        { channel_id: ROOM, role: "report", kind: "webhook", fp: fp(ROOM_URL), format: "chat" },
        { channel_id: UNSTAGED, role: "report", kind: "webhook", fp: fp(GONE_URL), format: "chat" },
      ],
      egress: { hosts: ["hooks.slack.com"] },
    });
    L.put("secret.stage", K1, { secret: "notify_address", value_id: "v_x", fingerprint: fp(ROOM_URL) }, { key: a });
    // The mounted signing key signs only as the keepers' newest applied stage of it.
    L.put(
      "secret.stage",
      K1,
      { secret: "webhook_signing_key", value_id: "v_k", fingerprint: fp(SIGNING_KEY) },
      { key: a },
    );
    L.wait(DAY + HOUR);
    L.t = Math.min(L.t, first - MIN);
    const seams = deployedStageSeams({ HTTPS_PROXY: "http://wardensec-egress:3128" });
    const key = stateKeys.delivery({ instance_id: config.config.instance_id, profile: config.config.scan.profile });
    const round = (n: number) => {
      installAwsMocks(estate.clock, estate.scenario);
      return runLifecycle({
        config,
        log,
        env: ENV,
        paths,
        clock: estate.clock,
        random: deterministicRandom(`push-staged-${n}`),
        ...buildStages({
          ...estate.deps(n),
          authority: () => ledgerSources(L, () => ({})),
          authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
          slackWebhooks: seams.slackWebhooks,
          slackTransport: seams.slackTransport,
          courierSigner: seams.courierSigner,
        }),
        gate: () => Promise.resolve({ run: true, trigger: "scheduled", sentence: "Scheduled run." }),
      });
    };
    await round(1);
    estate.clock.advance(25 * HOUR);
    result = await round(2);
    const bytes = estate.bucket.objects.get(key) ?? new Uint8Array();
    book = DeliveryBook.parse(JSON.parse(new TextDecoder().decode(bytes)));
    const published = estate.bucket.objects.get(
      stateKeys.courierKey({ instance_id: config.config.instance_id, profile: config.config.scan.profile }),
    );
    courierFile =
      published === undefined ? null : (JSON.parse(new TextDecoder().decode(published)) as typeof courierFile);
  }, TIMEOUT);

  it("posts to the signed room whose URL the mounted Secret holds, and to nothing else", () => {
    expect(posts.length).toBeGreaterThan(0);
    expect([...new Set(posts.map((p) => p.url.toString()))]).toEqual([ROOM_URL]);
    expect([...new Set(posts.map((p) => p.proxy))]).toEqual(["http://wardensec-egress:3128"]);
    expect(book.targets[ROOM]?.history.map((h) => [h.message, h.outcome])).toContainEqual(["letter", "delivered"]);
  });

  it("states the signed room with no staged URL as undelivered, and raises REPORT_UNDELIVERED for it", () => {
    expect(book.targets[UNSTAGED]?.history.map((h) => [h.message, h.outcome, h.reason])).toContainEqual([
      "letter",
      "failed",
      "unstaged",
    ]);
    const raised = result.artifacts.findings.filter(
      (f) => f.rule_id === "V-025" && f.facts.code === "REPORT_UNDELIVERED",
    );
    expect(raised.map((f) => [f.facts.subject, f.facts.kind])).toEqual([[UNSTAGED, "webhook"]]);
  });

  // the same mount's staged signing key is the courier key; its public half is published for receivers.
  it("publishes the sending key the deployed run derives from the mounted signing key", () => {
    const signer = stagedCourierSigner(SIGNING_KEY);
    expect(courierFile).toEqual({
      v: 1,
      key_id: courierKeyId(signer?.spki ?? Buffer.alloc(0)),
      public_key: courierPublicKeyPem(signer?.spki ?? Buffer.alloc(0)),
    });
  });
});

// A value someone other than the gate wrote into the push-staged secret (secretsmanager:UpdateSecret from a hub
// principal, synced by ESO) must sign nothing: the deployed seam signs only with a mounted key whose sha256 is the
// fingerprint of the newest applied webhook_signing_key stage.
describe("the sending key is the approvers' staged key or none", () => {
  const KEEPERS = "Q7mZ-4kd_9TbRw2xQ7mZ-4kd_9TbRw2xQ7mZ";
  const FORGED = "Zz9Y-attacker-key_000000000000000000";
  const ctxOf = (value: string) => {
    const mount = makeTempDir("wd-push-staged-");
    writeFileSync(join(mount, "webhook_signing_key"), value);
    return { run: { paths: { pushStagedDir: mount } } } as never;
  };
  const seam = deployedStageSeams().courierSigner;

  it("derives the signer from a mounted key of the staged fingerprint", async () => {
    const signer = await seam(ctxOf(KEEPERS), fp(KEEPERS));
    expect(signer?.spki).toEqual(stagedCourierSigner(KEEPERS)?.spki);
  });

  it("reads the initial empty fields as unconfigured and propagates a failed file read", async () => {
    const ctx = ctxOf("");
    await expect(seam(ctx, null)).resolves.toBeNull();
    const mount = makeTempDir("wd-push-staged-");
    const inPod = { run: { paths: { pushStagedDir: mount } } } as never;
    const notifications = deployedStageSeams().slackWebhooks;
    writeFileSync(join(mount, "notify_address"), "");
    await expect(notifications(inPod)).resolves.toEqual([]);
    mkdirSync(join(mount, "webhook_signing_key"));
    await expect(seam(inPod, null)).rejects.toMatchObject({ code: "EISDIR" });
  });

  it("refuses a mounted key of any other fingerprint, and one with no applied stage at all", async () => {
    await expect(seam(ctxOf(FORGED), fp(KEEPERS))).rejects.toThrow(/not the one the approvers staged last/);
    await expect(seam(ctxOf(KEEPERS), null)).rejects.toThrow(/not the one the approvers staged last/);
    expect(await seam(ctxOf(""), fp(KEEPERS))).toBeNull();
  });
});

describe("a Notice publish AWS answers without a message ID", () => {
  it("is counted as failed, never as accepted or delivered", async () => {
    const estate = makeOfflineEstate();
    estate.clock.advance(HOUR);
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const L = new Ledger(HUB, config.config.instance_id);
    L.t = estate.clock.now() - 2 * DAY;
    L.genesis([newKey(K1)], undefined, {
      channels: [
        { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
        { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: K1 },
      ],
    });
    estate.scenario.confirmSubscription = "confirmed";
    estate.scenario.noticeWithoutMessageId = true;
    installAwsMocks(estate.clock, estate.scenario);
    const result = await runLifecycle({
      config,
      log,
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom("no-message-id"),
      ...buildStages({
        ...estate.deps(1),
        firstNoticeS3: () => fakeBucket([], `wardensec-advisories-${HUB}-${config.config.instance_id}-n`).client,
        authority: () => ledgerSources(L, () => ({})),
        authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
      }),
      gate: () => Promise.resolve({ run: true, trigger: "scheduled", sentence: "Scheduled run." }),
    });
    expect(NOTICE_PUBLISHED.length).toBeGreaterThan(0);
    const post = PostRecord.parse(estate.bucket.getJson(stateKeys.post(config.config.instance_id, result.run_id)));
    expect(post.notice_published ?? 0).toBe(0);
    const key = stateKeys.delivery({ instance_id: config.config.instance_id, profile: config.config.scan.profile });
    const book = DeliveryBook.parse(JSON.parse(new TextDecoder().decode(estate.bucket.objects.get(key))));
    const outcomes = book.targets.notice?.history.map((h) => h.outcome) ?? [];
    expect(outcomes).toContain("failed");
    expect(outcomes).not.toContain("delivered");
    expect(book.targets.notice?.last_delivered ?? null).toBeNull();
  }, 120_000);
});
