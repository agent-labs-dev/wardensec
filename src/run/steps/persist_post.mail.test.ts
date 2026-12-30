import { createPublicKey } from "node:crypto";
import { SNSClient } from "@aws-sdk/client-sns";
import { describe, expect, it, vi } from "vitest";
import { FoldClock } from "../../authority/time.js";
import { createObsLogger } from "../../log.js";
import { stateKeys } from "../../model/index.js";
import type { CollectorReceipt } from "../../model/receipt.js";
import * as advisoryNotice from "../../notify/advisory-notice.js";
import * as publishes from "../../notify/alert-publishes.js";
import * as outbox from "../../notify/case-outbox.js";
import { CaseNoticeOutbox } from "../../notify/case-outbox-shapes.js";
import { WebhookBody } from "../../notify/destination.js";
import * as digest from "../../notify/digest.js";
import { slackWebhookFingerprint } from "../../notify/slack-webhook.js";
import { fakeBucket } from "../../state/__fixtures__/fakes.js";
import { DAY, HOUR, keeperId, Ledger, newKey } from "../../testing/authority-ledger.js";
import { ledgerSources } from "../../testing/authority-run.js";
import * as courier from "../../witness/courier/run.js";
import {
  type CourierSigner,
  courierPublicKeyPem,
  type PinnedRequest,
  stagedCourierSigner,
  verifyWebhook,
} from "../../witness/courier/webhook.js";
import { HUB, makeOfflineEstate, NOTICE_PUBLISHED } from "../__fixtures__/estate.js";
import { LIVE_INSTANCE, type LiveRunOptions, liveRun } from "../__fixtures__/live-runs.js";
import * as writer from "../case-notice-writer.js";
import { compositionOf } from "../composition.js";
import type { RunStages, StepContext } from "../lifecycle.js";
import { casesOf, setCases } from "./common.js";

// Which runs mail the notice topic when a check stays incomplete, over nine runs of one estate. In a file of its own:
// persist_post.test.ts already fills most of a worker's heap.

describe("run mail for a check that stays incomplete", () => {
  it("mails once for the same missed reads, again for a new one and each day, and once on recovery", async () => {
    const estate = makeOfflineEstate();
    // The reads this run misses, by their place in the run's own receipts.
    let missed = 0;
    const around = (stages: RunStages): RunStages => ({
      ...stages,
      async collect_aws(ctx, a) {
        const outcome = await stages.collect_aws(ctx, a);
        const whole = a.receipts.flatMap((r, i) => (r.status === "OK" && r.errors.length === 0 ? [i] : []));
        for (const i of whole.slice(0, missed)) {
          a.receipts[i] = {
            ...(a.receipts[i] as CollectorReceipt),
            status: "FAILED",
            reason: "ReadFailed",
            errors: [{ api: "cloudtrail:LookupEvents", code: "InternalError", count: 1 }],
          };
        }
        return missed === 0 ? outcome : { ...outcome, state: "PARTIAL" as const };
      },
    });
    const at = (hour: number) => {
      const day = Math.floor(estate.clock.now() / DAY) * DAY;
      const next = day + hour * HOUR;
      estate.clock.advance((next > estate.clock.now() ? next : next + DAY) - estate.clock.now());
    };
    let index = 0;
    const check = async (miss: number) => {
      missed = miss;
      const run = await liveRun(estate, ++index, { again: true, profile: "log", around });
      expect(run.state).toBe(miss === 0 ? "COMPLETE" : "PARTIAL");
      return NOTICE_PUBLISHED.map((m) => m.subject).filter((s) => s.startsWith("Change check"));
    };
    await liveRun(estate, ++index);
    at(8);
    await check(0);
    at(9);
    expect(await check(1)).toEqual([expect.stringContaining("Change check not all read")]);
    for (const hour of [10, 11]) {
      at(hour);
      expect(await check(1), `${hour}:00`).toEqual([]);
    }
    // Another read fails: that is news.
    at(13);
    expect(await check(2)).toEqual([expect.stringContaining("Change check not all read")]);
    // The next day's first check after 07:00 UTC says it again, once.
    at(7);
    expect(await check(2)).toEqual([expect.stringContaining("Change check not all read")]);
    at(8);
    expect(await check(2)).toEqual([]);
    at(9);
    expect(await check(0)).toEqual([expect.stringContaining("Change check complete again")]);
  }, 240_000);
});

const DIGEST = "1 new suspected case";
type Estate = ReturnType<typeof makeOfflineEstate>;

// A run that finds an attack and opens one suspected case, so an alert and a digest are both due. `account` is the
// account the cases are about.
async function attack(
  o: Pick<LiveRunOptions, "deps" | "instance"> = {},
  arrange: (e: Estate) => Pick<LiveRunOptions, "deps"> | undefined = () => undefined,
  account?: string,
  within: (ctx: StepContext) => StepContext = (ctx) => ctx,
) {
  const estate = makeOfflineEstate();
  await liveRun(estate, 1, o.instance === undefined ? {} : { instance: o.instance });
  estate.clock.advance(HOUR);
  estate.scenario.plants = true;
  estate.scenario.planted_at = new Date(estate.clock.now() - HOUR / 2).toISOString();
  const more = arrange(estate) ?? {};
  const lines: string[] = [];
  const advisory = vi.spyOn(advisoryNotice, "sweepAdvisoryNotices");
  const recorded = vi.spyOn(publishes, "recordNotice");
  const around = (stages: RunStages): RunStages => ({
    ...stages,
    persist_post(ctx, a) {
      const c = compositionOf(a);
      const decided = casesOf(c);
      if (decided === null) throw new Error("the run decided no cases");
      const cases = decided.cases.map((r) => {
        const { headline } = r.case;
        return account === undefined
          ? r
          : { ...r, case: { ...r.case, headline: { ...headline, slots: { ...headline.slots, account } } } };
      });
      setCases(c, { ...decided, cases, new_suspected: 1 });
      return stages.persist_post(within(ctx), a);
    },
  });
  try {
    const run = await liveRun(estate, 2, {
      ...o,
      ...more,
      again: true,
      around,
      log: createObsLogger({ level: "warn", destination: { write: (line) => lines.push(line) } }),
    });
    return {
      run,
      estate,
      advisories: advisory.mock.calls.length,
      kinds: recorded.mock.calls.map((call) => call[2]),
      digests: NOTICE_PUBLISHED.filter((m) => m.subject.startsWith(DIGEST)).length,
      undelivered: lines.flatMap((line) => {
        const l = JSON.parse(line) as { msg?: string; destination?: string };
        return l.msg === "push.notify.undelivered" ? [l.destination] : [];
      }),
      dropped: lines.flatMap((line) => {
        const l = JSON.parse(line) as { reason?: string; count?: number };
        return l.reason === "CASE_ALERT_RECORD_FULL" ? [l.count] : [];
      }),
    };
  } finally {
    advisory.mockRestore();
    recorded.mockRestore();
  }
}

// Case alerts, the digest, the advisory notices and the posture record each fail alone.
describe("one failed notice does not hold the others", () => {
  it("sends the digest and advisory notices when a case alert is blocked", async () => {
    const key = stateKeys.caseNoticeOutbox(LIVE_INSTANCE);
    const seen = await attack({}, (estate) => {
      estate.bucket.failPut = (k) => (k === key ? new Error("outbox write failed") : null);
      return undefined;
    });
    expect(seen.run.state).toBe("COMPLETE");
    expect(NOTICE_PUBLISHED.some((m) => m.message.includes("Notice ID:"))).toBe(false);
    expect(seen).toMatchObject({ digests: 1, advisories: 1 });
    expect(seen.undelivered).toEqual(["case_outbox"]);
  }, 60_000);

  it("tries a failed digest once more, and sends the advisory notices either way", async () => {
    let refused = 0;
    const seen = await attack({}, (estate) => {
      Object.defineProperty(estate.scenario, "noticeWithoutMessageId", {
        get: () => (NOTICE_PUBLISHED.at(-1)?.subject.startsWith(DIGEST) && ++refused === 1 ? true : undefined),
      });
      return undefined;
    });
    expect(seen).toMatchObject({ digests: 2, advisories: 1 });
    expect(seen.undelivered).toEqual(["case_digest"]);
    // The first may have arrived all the same, so both name the same digest.
    const ids = NOTICE_PUBLISHED.filter((m) => m.subject.startsWith(DIGEST)).map(
      (m) => /^Digest ID: .+, Full scan\./m.exec(m.message)?.[0],
    );
    expect(ids[0]).toBeDefined();
    expect(ids[1]).toBe(ids[0]);
  }, 60_000);

  it("does not wait to try again a digest that could not be built", async () => {
    const waits: number[] = [];
    const build = vi.spyOn(digest, "caseDigestDraft").mockImplementation(() => {
      throw new Error("unreadable counts");
    });
    try {
      const seen = await attack({}, undefined, undefined, (ctx) => {
        const { clock } = ctx.run;
        build.mockClear();
        const sleep = (ms: number) => {
          waits.push(ms);
          return clock.sleep(ms);
        };
        return { ...ctx, run: { ...ctx.run, clock: { now: () => clock.now(), sleep } as typeof clock } };
      });
      expect(build).toHaveBeenCalledTimes(1);
      expect(waits).toEqual([]);
      expect(seen).toMatchObject({ digests: 0, advisories: 1 });
      expect(seen.undelivered).toEqual(["case_digest"]);
    } finally {
      build.mockRestore();
    }
  }, 60_000);

  it("does not wait to try again a digest that its queue would not hold", async () => {
    const estate = makeOfflineEstate();
    estate.scenario.confirmSubscription = "pending";
    const queue = fakeBucket();
    queue.failPut = () => new Error("queue write refused");
    const waits: number[] = [];
    const lines: { destination?: string; reason?: string }[] = [];
    const send = vi.spyOn(courier, "sendMail");
    const around = (stages: RunStages): RunStages => ({
      ...stages,
      persist_post(ctx, a) {
        const c = compositionOf(a);
        const decided = casesOf(c);
        if (decided === null) throw new Error("the run decided no cases");
        setCases(c, { ...decided, new_suspected: 1 });
        const { clock } = ctx.run;
        const sleep = (ms: number) => {
          waits.push(ms);
          return clock.sleep(ms);
        };
        const run = { ...ctx.run, clock: { now: () => clock.now(), sleep } as typeof clock };
        return stages.persist_post({ ...ctx, run }, a);
      },
    });
    await liveRun(estate, 1, {
      around,
      deps: { firstNoticeS3: () => queue.client },
      log: createObsLogger({ level: "warn", destination: { write: (line) => lines.push(JSON.parse(line)) } }),
    });
    const digests = send.mock.calls.filter(([draft]) => draft.subject.startsWith(DIGEST));
    expect(digests).toHaveLength(1);
    expect(waits).toEqual([]);
    expect(NOTICE_PUBLISHED.filter((m) => m.subject.startsWith(DIGEST))).toEqual([]);
    expect(lines.filter((l) => l.destination === "case_digest")).toMatchObject([
      { reason: "FIRST_NOTICE_HOLD_FAILED" },
    ]);
  }, 60_000);

  it.each([true, false])(
    "tries a failed case alert again after its sweep threw, only while this scan is still the one writer (%s)",
    async (still) => {
      let refused = 0;
      let sweeps = 0;
      const { sweepCaseNotices } = outbox;
      const { proveCaseNoticeWriter } = writer;
      const prove = vi
        .spyOn(writer, "proveCaseNoticeWriter")
        .mockImplementation((...args) =>
          sweeps > 0 && !still ? Promise.resolve(false) : proveCaseNoticeWriter(...args),
        );
      const sweep = vi.spyOn(outbox, "sweepCaseNotices").mockImplementation(async (input) => {
        await sweepCaseNotices(input);
        if (++sweeps === 1) throw new Error("another alert's marker was refused");
      });
      try {
        const seen = await attack({}, (estate) => {
          Object.defineProperty(estate.scenario, "noticeWithoutMessageId", {
            get: () => (NOTICE_PUBLISHED.at(-1)?.message.includes("Notice ID:") && ++refused === 1 ? true : undefined),
          });
          sweeps = 0;
          sweep.mockClear();
          return undefined;
        });
        expect(sweep.mock.calls.map(([input]) => input.owned)).toEqual([true, still]);
        expect(alertRows(seen.estate)).toEqual(still ? [["provider_accepted", 2]] : [["pending", 1]]);
        expect(seen.undelivered).toEqual(["case_outbox"]);
      } finally {
        prove.mockRestore();
        sweep.mockRestore();
      }
    },
    60_000,
  );

  // The mail service refuses the first case alert only.
  const failOnce = (estate: Estate): undefined => {
    let refused = 0;
    Object.defineProperty(estate.scenario, "noticeWithoutMessageId", {
      get: () => (NOTICE_PUBLISHED.at(-1)?.message.includes("Notice ID:") && ++refused === 1 ? true : undefined),
    });
  };
  const alertRows = (estate: Estate | undefined) =>
    CaseNoticeOutbox.parse(estate?.bucket.getJson(stateKeys.caseNoticeOutbox(LIVE_INSTANCE))).rows.map((r) => [
      r.state,
      r.tries?.length,
    ]);

  it("sends a case alert that failed once in the same run", async () => {
    const seen = await attack({}, failOnce);
    expect(alertRows(seen.estate)).toEqual([["provider_accepted", 2]]);
    expect(seen).toMatchObject({ digests: 1, advisories: 1 });
  }, 60_000);

  it("starts no second try, and does not wait, with 30 seconds or less left", async () => {
    const waits: number[] = [];
    const seen = await attack({}, failOnce, undefined, (ctx) => {
      const { clock } = ctx.run;
      return {
        ...ctx,
        deadline: Object.create(ctx.deadline, { remaining: { value: () => 30_000 } }) as typeof ctx.deadline,
        run: {
          ...ctx.run,
          clock: {
            now: () => clock.now(),
            sleep: (ms: number) => {
              waits.push(ms);
              return clock.sleep(ms);
            },
          } as typeof clock,
        },
      };
    });
    expect(alertRows(seen.estate)).toEqual([["pending", 1]]);
    expect(waits).toEqual([]);
  }, 60_000);

  it("starts no second try when the wait itself used up the time", async () => {
    let left = 40_000;
    const seen = await attack({}, failOnce, undefined, (ctx) => {
      const { clock } = ctx.run;
      return {
        ...ctx,
        deadline: Object.create(ctx.deadline, { remaining: { value: () => left } }) as typeof ctx.deadline,
        run: {
          ...ctx.run,
          clock: {
            now: () => clock.now(),
            sleep: (ms: number) => {
              left = 15_000;
              return clock.sleep(ms);
            },
          } as typeof clock,
        },
      };
    });
    expect(alertRows(seen.estate)).toEqual([["pending", 1]]);
    expect(seen).toMatchObject({ digests: 1, advisories: 1 });
  }, 60_000);

  // The step has 3.5 seconds for a second try once it has waited.
  const little = (ctx: StepContext): StepContext => {
    const { clock } = ctx.run;
    let left = 40_000;
    return {
      ...ctx,
      deadline: Object.create(ctx.deadline, { remaining: { value: () => left } }) as typeof ctx.deadline,
      run: {
        ...ctx.run,
        clock: {
          now: () => clock.now(),
          sleep: (ms: number) => {
            left = 18_500;
            return clock.sleep(ms);
          },
        } as typeof clock,
      },
    };
  };

  it.each([
    ["digest", DIGEST, "case_digest"],
    ["case alert", "Under attack", "case_outbox"],
  ])(
    "ends a second try of a %s that hangs before its time is up",
    async (_, subject, destination) => {
      const second: { signal: AbortSignal | undefined; ended: boolean }[] = [];
      let tries = 0;
      // The estate builds its mail client again as a run starts, so this stands in from the post step on.
      const hang = (ctx: StepContext): StepContext => {
        const { send } = SNSClient.prototype;
        vi.spyOn(SNSClient.prototype, "send").mockImplementation(function (this: SNSClient, ...args: unknown[]) {
          const [command, options] = args as [{ input: { Subject?: string } }, { abortSignal?: AbortSignal }?];
          if (!command.input.Subject?.startsWith(subject)) return Reflect.apply(send, this, args);
          if (++tries === 1) return Promise.reject(new Error("throttled"));
          const mine = { signal: options?.abortSignal, ended: false };
          second.push(mine);
          return new Promise((_resolve, reject) => {
            mine.signal?.addEventListener("abort", () => {
              mine.ended = true;
              reject(new Error("aborted"));
            });
          });
        } as never);
        return little(ctx);
      };
      const seen = await attack({}, undefined, undefined, hang).finally(() => vi.restoreAllMocks());
      expect(second.map((t) => [t.signal?.aborted, t.ended])).toEqual([[true, true]]);
      expect(seen.run.state).toBe("COMPLETE");
      expect(seen.advisories).toBe(1);
      expect(tries).toBe(2);
      if (destination === "case_digest") expect(seen.undelivered).toEqual([destination, destination]);
      // The outcome of the try that was ended is on record: nothing is left without an answer.
      else expect(alertRows(seen.estate)).toEqual([["pending", 2]]);
    },
    60_000,
  );

  it("logs the waiting alerts it dropped although the sweep then fails", async () => {
    const key = stateKeys.caseNoticeOutbox(LIVE_INSTANCE);
    const seen = await attack({}, (estate) => {
      const id = (i: number) => i.toString(16).padStart(64, "0");
      const time = new Date(estate.clock.now() - HOUR).toISOString();
      const email = {
        id: id(0),
        episode: id(0),
        case_id: id(0),
        case_sha256: id(0),
        kind: "under_attack",
        since: time,
        severity: "critical",
        source_profile: "full",
        source_run_id: "01J8Z5QK7N9M2P4R6T8V0X1Y3Z",
        detected_at: time,
        committed_at: time,
      } as const;
      const waiting = Array.from({ length: 4800 }, (_, i) => ({
        ...email,
        id: id(i + 1),
        notice_id: email.id,
        target: { channel_id: `C-${id(i).slice(-8)}`, fp: id(1) },
        state: "pending" as const,
      }));
      const sent = { ...email, state: "provider_accepted" as const, attempt_at: time, acknowledged_at: time };
      estate.bucket.putJson(
        key,
        CaseNoticeOutbox.parse({
          v: 1,
          rows: [sent, ...waiting],
          checked: [],
          closed: [],
          discovery: "complete",
          cursors: {},
        }),
      );
      let writes = 0;
      estate.bucket.failPut = (k) => (k === key && ++writes > 1 ? new Error("outbox write failed") : null);
      return undefined;
    });
    expect(seen.dropped).toEqual([expect.any(Number)]);
    expect(seen.dropped[0]).toBeGreaterThan(0);
    expect(seen.undelivered).toEqual(["case_outbox", "case_outbox"]);
  }, 60_000);

  it("sends the run mail when the posture record cannot be built", async () => {
    const readFlowLogs = () => Promise.reject(new Error("unexpected posture failure"));
    const seen = await attack({ deps: { readFlowLogs } });
    expect(seen.kinds).toContain("run");
    expect(seen.undelivered).toEqual(["posture"]);
  }, 60_000);
});

// The install lives in one account and watches others: an alert names the account under attack, on every channel.
describe("case alerts on every signed channel", () => {
  const VICTIM = "777777777777";
  const SLACK = "https://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx";
  const ALARMS = "https://hooks.example.com/alarms";
  const REPORTS = "https://hooks.example.com/reports";
  const signer = stagedCourierSigner("test-only-courier-value".repeat(2)) as CourierSigner;

  async function alerts(
    account: string | undefined,
    key: CourierSigner | null = signer,
    status: (url: string) => number = () => 200,
    within?: (ctx: StepContext) => StepContext,
  ) {
    const posts: PinnedRequest[] = [];
    const seen = await attack(
      { instance: "aaaaaaab" },
      (estate) => {
        const actor = keeperId(1);
        const ledger = new Ledger(HUB, "aaaaaaab");
        ledger.t = estate.clock.now() - 2 * DAY;
        const hook = (channel_id: string, role: string, format: string, url: string) => ({
          channel_id,
          role,
          kind: "webhook",
          format,
          fp: slackWebhookFingerprint(url),
        });
        ledger.genesis([newKey(actor)], undefined, {
          channels: [
            { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
            { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: actor },
            hook("C-0000000c", "report", "chat", SLACK),
            hook("C-0000000d", "alarm", "json", ALARMS),
            hook("C-0000000e", "report", "json", REPORTS),
          ],
          egress: { hosts: ["hooks.example.com", "hooks.slack.com"] },
        });
        return {
          deps: {
            authority: () => ledgerSources(ledger),
            authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
            slackWebhooks: async () => [SLACK, ALARMS, REPORTS],
            courierSigner: () => Promise.resolve(key),
            slackTransport: {
              resolve: () => Promise.resolve([{ address: "34.0.0.10", family: 4 as const }]),
              transport: (request: PinnedRequest) => {
                posts.push(request);
                return Promise.resolve({ status: status(request.url.href) });
              },
            },
          },
        };
      },
      account,
      within,
    );
    const to = (url: string) => posts.filter((p) => p.url.href === url);
    const typed = (url: string) => to(url).map((p) => JSON.parse(p.body).wardensec.type as string);
    return {
      seen,
      email: NOTICE_PUBLISHED.filter((m) => m.message.includes("Notice ID:")),
      slack: to(SLACK)
        .map((p) => JSON.parse(p.body).text as string)
        .filter((t) => t.includes("Notice ID:")),
      cases: to(ALARMS).filter((p) => p.body.includes("wardensec.case")),
      reports: typed(REPORTS),
    };
  }

  it("names the attacked account by email and in Slack, and the install's own below", async () => {
    const { email, slack, seen } = await alerts(VICTIM);
    expect(seen.undelivered).toEqual([]);
    expect([email.length, slack.length]).toEqual([1, 1]);
    const own = `Reported by the Warden install in account ending ${HUB.slice(-4)}.`;
    for (const text of [email[0]?.message, slack[0]]) expect(text).toContain("Affected account: ending 7777.");
    expect(email[0]?.subject).toMatch(/^Under attack: .*\(account ending 7777\)$/);
    expect(email[0]?.message).toContain(own);
    expect(slack[0]?.split("\n")[0]).toBe(email[0]?.subject);
    expect(slack[0]).toContain(own);
    expect(slack[0]).toContain("Install ID: aaaaaaab.");
  }, 60_000);

  it("sends one signed alert, naming the attacked account, to a webhook set to Alarms and none to Reports", async () => {
    const { email, cases, reports } = await alerts(VICTIM);
    expect(cases).toHaveLength(1);
    const post = cases[0] as PinnedRequest;
    const body = WebhookBody.parse(JSON.parse(post.body));
    expect(body.text).toContain("(account ending 7777).");
    expect(body.wardensec).toMatchObject({
      type: "wardensec.case",
      target_id: "C-0000000d",
      case: { state: "under_attack", notice_id: /Notice ID: (\S+)/.exec(email[0]?.message ?? "")?.[1] },
    });
    const verdict = await verifyWebhook({
      headers: post.headers,
      body: post.body,
      publicKey: createPublicKey(courierPublicKeyPem(signer.spki)),
      nowS: Number(/t=(\d+)/.exec(post.headers["wardensec-signature"] ?? "")?.[1]),
      recordFirst: () => true,
      expectTarget: "C-0000000d",
    });
    expect(verdict).toMatchObject({ ok: true });
    // Reports takes run summaries, never a case alert.
    expect(reports).toEqual(["wardensec.run"]);
  }, 60_000);

  it("says so when the attacked account and the install's end in the same four digits", async () => {
    const { email, slack, cases } = await alerts(`${"0".repeat(8)}${HUB.slice(-4)}`);
    const ending = HUB.slice(-4);
    const line = `Reported by the Warden install in another account that also ends ${ending}.`;
    expect(email[0]?.subject).toContain(`(account ending ${ending})`);
    for (const text of [email[0]?.message, slack[0], cases[0]?.body]) {
      expect(text?.split(line)).toHaveLength(2);
      expect(text).not.toMatch(/(?<![0-9a-f])[0-9]{12}(?![0-9a-f])/);
    }
  }, 60_000);

  it("makes one request for each try of a webhook that fails, each with its own delivery id", async () => {
    let left = 40_000;
    const down = (url: string) => (url === ALARMS ? 503 : 200);
    const { cases, seen } = await alerts(VICTIM, signer, down, (ctx) => {
      const { clock } = ctx.run;
      return {
        ...ctx,
        deadline: Object.create(ctx.deadline, { remaining: { value: () => left } }) as typeof ctx.deadline,
        run: {
          ...ctx.run,
          clock: {
            now: () => clock.now(),
            sleep: (ms: number) => {
              left = 18_000;
              return clock.sleep(ms);
            },
          } as typeof clock,
        },
      };
    });
    const outbox = CaseNoticeOutbox.parse(
      seen.estate.bucket.getJson(stateKeys.caseNoticeOutbox({ instance_id: "aaaaaaab", profile: "full" })),
    );
    const row = outbox.rows.find((r) => r.target?.channel_id === "C-0000000d");
    expect(row?.tries?.map((t) => t.outcome)).toEqual(["send_failed", "send_failed"]);
    expect(cases).toHaveLength(2);
    expect(new Set(cases.map((p) => p.headers["wardensec-delivery"])).size).toBe(2);
    // The second try had only what was left of the step's time.
    expect(cases[1]?.timeoutMs).toBeLessThanOrEqual(3_000);
  }, 60_000);

  it("names the install's own account when the case names none it can print", async () => {
    const { email, slack } = await alerts("not an account");
    const own = `(account ending ${HUB.slice(-4)})`;
    expect(email[0]?.subject).toContain(own);
    expect(slack[0]?.split("\n")[0]).toContain(own);
    expect(`${email[0]?.message}${slack[0]}`).not.toContain("Reported by the Warden install");
  }, 60_000);

  it("holds the webhook's alert for a later run when no signing key is staged, and still posts to Slack", async () => {
    const { email, slack, cases } = await alerts(VICTIM, null);
    expect([email.length, slack.length, cases.length]).toEqual([1, 1, 0]);
  }, 60_000);
});
