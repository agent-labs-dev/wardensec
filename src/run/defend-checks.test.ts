import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Writable } from "node:stream";
import { gzipSync } from "node:zlib";
import { GetObjectCommand, ListObjectVersionsCommand, S3Client } from "@aws-sdk/client-s3";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import type { DefendConfig } from "../authority/kernel/kinds/defend.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { CloudTrailClient, LookupInput } from "../awslite/svc/cloudtrail.js";
import { readOnlyDefendS3 } from "../cli/defend-store.js";
import { VirtualClock } from "../collectors/aws/__fixtures__/virtual-clock.js";
import type { LaneObjectReader } from "../collectors/aws/trail-stream.js";
import { createObsLogger } from "../log.js";
import type { AccountId, Region, RunId } from "../model/index.js";
import { type DefendEntry, type EntryDraft, sealEntry } from "../verifier/ledger.js";
import { ledgerKey } from "../verifier/store.js";
import { type DefendCheckInput, runDefendChecks } from "./defend-checks.js";
import {
  DEFEND_TRAIL_MAX_HOURS,
  DEFEND_TRAIL_MIN_HOURS,
  type DefendTrailPorts,
  defendTrailHours,
} from "./defend-trail.js";

// the Defend audit's trail on the run path. runDefendChecks reads the `defend` family from the lane's objects of the
// run's window (real gzip ndjson objects through the production collector) and looks up each key the undo ledger owes a
// trail (the awslite CloudTrail client's shape), so DEFEND_UNLEDGERED_WRITE, DEFEND_UNCONFIRMED and
// DEFEND_IDENTITY_SPOOFED are proven or raised instead of always partial.

const HUB = "111111111111" as AccountId;
const SPOKE = "444455556666" as AccountId;
const HOME = "eu-west-1" as Region;
const NOW = Date.parse("2026-10-19T14:00:00Z");
const BUCKET = "wd-state";
const INSTANCE = "prod";
const KEY_APPLIED = "ASIAEXAMPLEEXAMPLE02";
const KEY_ROGUE = "ASIAROGUEROGUEROGUE9";

type Obj = { [k: string]: Json };
const vector = JSON.parse(
  readFileSync(join(import.meta.dirname, "../verifier/__vectors__/records/00.json"), "utf8"),
) as { text: string; expect: { hash: string } };
const ACT = vector.expect.hash;
const ACT_ROLE = `arn:aws:iam::${SPOKE}:role/Wardensec-Defend-Act`;

function sealed(drafts: readonly EntryDraft[]): DefendEntry[] {
  const out: DefendEntry[] = [];
  for (const d of drafts)
    out.push(
      sealEntry(d, out.at(-1) ?? null, {
        verifier_build: "b".repeat(64),
        at: "2026-10-19T12:00:00Z",
        authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 7, seq: 6 },
      }),
    );
  return out;
}

/** One call AWS answered ok at 12:00, two hours before the run: the trail owes a write under its key. */
function ledgerOf(op: string): DefendEntry[] {
  return sealed([
    {
      kind: "accepted",
      act_hash: ACT,
      request: JSON.parse(vector.text) as Obj,
      matches_suggestion: false,
      expires_at: "2026-10-19T18:00:00Z",
      t: { judge_ms: 40, hands_ms: 0, read_back_ms: null },
    },
    {
      kind: "applied",
      act_hash: ACT,
      call: {
        item: 0,
        step: 0,
        op,
        account: SPOKE,
        region: "global",
        resource_arn: `arn:aws:iam::${SPOKE}:role/ci-deployer`,
        params: { PolicyArn: `arn:aws:iam::${SPOKE}:policy/wardensec/DenyAll` },
        session: {
          role_arn: ACT_ROLE,
          session_name: `wd-a-${ACT.slice(0, 32)}`,
          source_identity: `wd-defend-${ACT.slice(0, 32)}`,
          access_key_id: KEY_APPLIED,
          mode: "act",
          expires: "2026-10-19T12:15:00Z",
        },
        aws_request_id: "r-1",
        outcome: "ok",
      },
    },
  ]);
}

let n = 0;
/** A CloudTrail record as AWS writes it, by an issuer, under a key. */
function record(o: { key: string; issuer: string; at: number; request?: string; source?: string }): Obj {
  n++;
  return {
    eventVersion: "1.09",
    eventID: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`,
    eventTime: new Date(o.at).toISOString(),
    eventSource: "iam.amazonaws.com",
    eventName: "AttachRolePolicy",
    awsRegion: "us-east-1",
    requestID: o.request ?? `req-${n}`,
    readOnly: false,
    eventType: "AwsApiCall",
    recipientAccountId: SPOKE,
    userIdentity: {
      type: "AssumedRole",
      arn: `${o.issuer.replace(":iam::", ":sts::").replace(":role/", ":assumed-role/")}/s`,
      accountId: SPOKE,
      accessKeyId: o.key,
      sessionContext: {
        sessionIssuer: {
          type: "Role",
          arn: o.issuer,
          principalId: "AROAEXAMPLEEXAMPLE01",
          accountId: SPOKE,
          userName: o.issuer.split("/").pop() as string,
        },
        sourceIdentity: o.source ?? `wd-defend-${ACT.slice(0, 32)}`,
      },
    },
  };
}

/** The lane's objects: one drained batch at 13:00, each line as the drain writes it (src/lane/event.ts objectLine). */
function lane(records: readonly Obj[], unreadable = false): LaneObjectReader & { gets: number } {
  const key = "events/2026/10/19/13/20261019T130000Z-0000abcd-1.ndjson.gz";
  const lines = records.map((detail, i) =>
    JSON.stringify({
      v: 1,
      queue: "lane",
      message_id: `m-${i}`,
      sent_ms: NOW - 3_600_000,
      omitted: [],
      event: {
        version: "0",
        id: `e-${i}`,
        "detail-type": "AWS API Call via CloudTrail",
        source: "aws.iam",
        account: SPOKE,
        region: "us-east-1",
        detail,
      },
    }),
  );
  const out = {
    gets: 0,
    list: async (prefix: string) => (key.startsWith(prefix) ? [key] : []),
    get: () => {
      out.gets++;
      if (unreadable) return Promise.reject(new Error("AccessDenied"));
      return Promise.resolve(gzipSync(Buffer.from(`${lines.join("\n")}\n`, "utf8")));
    },
  };
  return out;
}

interface Lookups {
  asked: { account: string; region: string; input: LookupInput }[];
}

function ports(
  laneReader: LaneObjectReader,
  answer: (key: string) => Obj[] | "refused",
  asked: Lookups["asked"],
): DefendTrailPorts {
  return {
    lane: laneReader,
    lookup: async (account, region) =>
      ({
        lookupAll: (input: LookupInput) => {
          asked.push({ account, region, input });
          const a = answer(input.attribute?.value ?? "");
          if (a === "refused") return Promise.resolve({ outcome: "refused", code: "AccessDenied" });
          return Promise.resolve({
            outcome: "read",
            events: a.map((r) => ({
              eventId: String(r.eventID),
              eventName: String(r.eventName),
              eventSource: String(r.eventSource),
              eventTime: new Date(String(r.eventTime)),
              readOnly: "false",
              username: null,
              accessKeyId: (r.userIdentity as Obj).accessKeyId as string,
              resources: [],
              cloudTrailEvent: JSON.stringify(r),
            })),
          });
        },
      }) satisfies Pick<CloudTrailClient, "lookupAll">,
  };
}

const CONFIG: DefendConfig = {
  source: "record",
  by: "a".repeat(64),
  since_ms: NOW - 86_400_000,
  classes: ["standard"] as never,
  scope: { accounts: [HUB, SPOKE], clusters: [] },
  signed_scope: { accounts: [HUB, SPOKE], clusters: [] },
  hold: [{ account_id: HUB, mode: "account" }],
  release_keyset_sha256: "e".repeat(64),
  breakglass: [],
  protected: [],
  settings: {},
  settings_by: [],
};

function input(o: {
  ledger: readonly DefendEntry[];
  lane: LaneObjectReader;
  lookups?: Lookups;
  answer?: (key: string) => Obj[] | "refused";
  // Each ledger object's GET, lane object's GET and key lookup costs this much of a virtual clock.
  pace?: { clock: VirtualClock; ms: number };
}): DefendCheckInput {
  const s3 = new S3Client({ region: HOME });
  const objects = new Map(o.ledger.map((x, i) => [`wardensec/${INSTANCE}/${ledgerKey(i)}`, canon(x)]));
  mockClient(s3)
    .on(ListObjectVersionsCommand)
    .callsFake((q: { Prefix?: string }) => ({
      IsTruncated: false,
      Versions: [...objects.keys()]
        .filter((k) => k.startsWith(q.Prefix ?? ""))
        .map((Key) => ({ Key, VersionId: "v1", IsLatest: true, ETag: '"e"' })),
    }))
    .on(GetObjectCommand)
    .callsFake(async (q: { Key: string }) => {
      if (o.pace !== undefined) await o.pace.clock.sleep(o.pace.ms);
      const text = objects.get(q.Key);
      if (text === undefined) throw Object.assign(new Error("NoSuchKey"), { name: "NoSuchKey" });
      return { ETag: '"e"', Body: { transformToByteArray: async () => new TextEncoder().encode(text) } };
    });
  return {
    now: NOW,
    hub: HUB,
    home_region: HOME,
    mgmt_account: null,
    config: CONFIG,
    accounts: [
      { account: HUB, regions: [HOME] },
      { account: SPOKE, regions: [HOME] },
    ],
    clusters: [],
    ports: {
      iam: () => null,
      ec2: () => null,
      eks: () => null,
      organizations: () => null,
      k8s: async () => null as never,
    },
    logs: null,
    ledger: { s3: readOnlyDefendS3(s3), bucket: BUCKET, instance: INSTANCE },
    a17Path: async () => null,
    // The hourly run: the audit, without the estate half.
    profile: "log",
    trailSource: {
      ports: ports(
        o.pace === undefined
          ? o.lane
          : {
              ...o.lane,
              get: async (k) => {
                await o.pace?.clock.sleep(o.pace.ms);
                return await o.lane.get(k);
              },
            },
        o.answer ?? (() => []),
        o.lookups?.asked ?? [],
      ),
      window_hours: 3,
      clock: { now: () => NOW } as never,
      log: createObsLogger({ level: "silent" }),
      run_id: "run-1" as RunId,
      hub: { account: HUB, region: HOME },
    },
  };
}

const codes = (r: { signals: readonly { code: string }[] }) => [...new Set(r.signals.map((s) => s.code))].sort();
const receipt = (r: { receipts: readonly { code: string; status: string }[] }, code: string) =>
  r.receipts.find((x) => x.code === code)?.status;
it("distinguishes a missing legacy baseline from a failed lookup and a signed baseline with unread IAM", async () => {
  const full = { ...input({ ledger: [], lane: lane([]) }), profile: "full" as const };
  expect((await runDefendChecks(full)).pathBaselineAbsent).toBe(true);
  const failed = await runDefendChecks({
    ...full,
    a17Path: () => Promise.reject(new Error("denied")),
  });
  expect(failed.pathBaselineAbsent).toBeUndefined();
  expect(receipt(failed, "DEFEND_PATH_CHANGED")).toBe("unobserved");
  const signed = await runDefendChecks({
    ...full,
    authority: {
      decisions: [],
      policy_by: {},
      genesis: {
        defend_deployment: {
          facts: {
            path_targets: ["arn:aws:signer:profile", "arn:aws:lambda:code-signing-config:config"],
            path_access: [],
          },
        },
      },
    } as unknown as NonNullable<DefendCheckInput["authority"]>,
  });
  expect(signed.pathBaselineAbsent).toBeUndefined();
  expect(receipt(signed, "DEFEND_PATH_CHANGED")).toBe("unobserved");
});

const C10 = ["DEFEND_IDENTITY_SPOOFED", "DEFEND_UNCONFIRMED", "DEFEND_UNLEDGERED_WRITE"];
const c10Codes = (r: { signals: readonly { code: string }[] }) => codes(r).filter((c) => C10.includes(c));

const appliedWrite = () =>
  record({ key: KEY_APPLIED, issuer: ACT_ROLE, at: Date.parse("2026-10-19T12:00:05Z"), request: "r-1" });

describe("the Defend audit's trail, from the lane and the lookups by key (C17)", () => {
  it("a Defend-role write with no ledger entry raises DEFEND_UNLEDGERED_WRITE, filed by account and region", async () => {
    const rogue = record({ key: KEY_ROGUE, issuer: ACT_ROLE, at: Date.parse("2026-10-19T12:30:00Z") });
    const r = await runDefendChecks(
      input({ ledger: ledgerOf("attach_role_policy"), lane: lane([appliedWrite(), rogue]) }),
    );
    expect(c10Codes(r)).toEqual(["DEFEND_UNLEDGERED_WRITE"]);
    expect(r.signals.find((s) => s.code === "DEFEND_UNLEDGERED_WRITE")).toMatchObject({
      account: SPOKE,
      region: "us-east-1",
      subject: `access_key:${KEY_ROGUE}`,
    });
    for (const code of C10) expect(receipt(r, code), code).toBe("complete");
    expect(r.audit?.c10.status).toBe("FAIL");
  });

  it("a clean trail proves the three checks: every receipt complete, C10 PASS, no finding", async () => {
    const asked: Lookups["asked"] = [];
    const r = await runDefendChecks(
      input({ ledger: ledgerOf("attach_role_policy"), lane: lane([appliedWrite()]), lookups: { asked } }),
    );
    expect(c10Codes(r)).toEqual([]);
    for (const code of C10) expect(receipt(r, code), code).toBe("complete");
    expect(r.audit?.c10).toMatchObject({ status: "PASS", writes: 1, matched: 1, missing: 0 });
    // The ledger's key is looked up in its own account and IAM's region, from its first use to now.
    expect(asked.map((a) => [a.account, a.region, a.input.attribute])).toEqual([
      [SPOKE, "us-east-1", { key: "AccessKeyId", value: KEY_APPLIED }],
    ]);
    expect(asked[0]?.input.startTime?.toISOString()).toBe("2026-10-19T11:45:00.000Z");
  });

  it("the lane missed the write and the lookup by its key shows it: confirmed, never DEFEND_UNCONFIRMED", async () => {
    const r = await runDefendChecks(
      input({ ledger: ledgerOf("attach_role_policy"), lane: lane([]), answer: () => [appliedWrite()] }),
    );
    expect(c10Codes(r)).toEqual([]);
    expect(receipt(r, "DEFEND_UNCONFIRMED")).toBe("complete");
  });

  it("neither the lane nor the lookup holds the call's write: DEFEND_UNCONFIRMED", async () => {
    const r = await runDefendChecks(input({ ledger: ledgerOf("attach_role_policy"), lane: lane([]) }));
    expect(c10Codes(r)).toEqual(["DEFEND_UNCONFIRMED"]);
    expect(r.signals.find((s) => s.code === "DEFEND_UNCONFIRMED")?.subject).toBe(`access_key:${KEY_APPLIED}`);
  });

  it("Defend's identity worn under another role raises DEFEND_IDENTITY_SPOOFED", async () => {
    const worn = record({
      key: "ASIACICICICICICICIC1",
      issuer: `arn:aws:iam::${SPOKE}:role/ci`,
      at: Date.parse("2026-10-19T12:40:00Z"),
    });
    const r = await runDefendChecks(
      input({ ledger: ledgerOf("attach_role_policy"), lane: lane([appliedWrite(), worn]) }),
    );
    expect(c10Codes(r)).toEqual(["DEFEND_IDENTITY_SPOOFED"]);
  });

  it("an unreadable lane object is a gap, never absence: the trail's codes are partial, the lookup still decides", async () => {
    const rogueOnly = lane(
      [record({ key: KEY_ROGUE, issuer: ACT_ROLE, at: Date.parse("2026-10-19T12:30:00Z") })],
      true,
    );
    const r = await runDefendChecks(
      input({ ledger: ledgerOf("attach_role_policy"), lane: rogueOnly, answer: () => [appliedWrite()] }),
    );
    expect(rogueOnly.gets).toBe(1);
    expect(c10Codes(r)).toEqual([]);
    expect(receipt(r, "DEFEND_UNLEDGERED_WRITE")).toBe("partial");
    expect(receipt(r, "DEFEND_IDENTITY_SPOOFED")).toBe("partial");
    expect(receipt(r, "DEFEND_UNCONFIRMED")).toBe("complete");
    expect(r.audit?.c10.status).toBe("PARTIAL");
  });

  it("a refused lookup and an unreadable lane leave DEFEND_UNCONFIRMED partial, with no finding it cannot prove", async () => {
    const r = await runDefendChecks(
      input({ ledger: ledgerOf("attach_role_policy"), lane: lane([], true), answer: () => "refused" }),
    );
    expect(c10Codes(r)).toEqual([]);
    expect(receipt(r, "DEFEND_UNCONFIRMED")).toBe("partial");
  });

  it("a fence op is never owed a trail (the act role only invokes the writer): no lookup, no DEFEND_UNCONFIRMED", async () => {
    const asked: Lookups["asked"] = [];
    const r = await runDefendChecks(
      input({ ledger: ledgerOf("write_role_fence"), lane: lane([]), lookups: { asked } }),
    );
    expect(asked).toEqual([]);
    expect(c10Codes(r)).toEqual([]);
    for (const code of C10) expect(receipt(r, code), code).toBe("complete");
  });

  it("reads the run's event window, never less than three hours nor more than six", () => {
    expect(defendTrailHours(NOW, [])).toBe(DEFEND_TRAIL_MIN_HOURS);
    expect(defendTrailHours(NOW, [{ from: new Date(NOW - 3_600_000).toISOString() as never }])).toBe(3);
    expect(defendTrailHours(NOW, [{ from: new Date(NOW - 4.5 * 3_600_000).toISOString() as never }])).toBe(5);
    expect(defendTrailHours(NOW, [{ from: new Date(NOW - 86_400_000).toISOString() as never }])).toBe(
      DEFEND_TRAIL_MAX_HOURS,
    );
  });
});

// the four words of a second reading go to Defend's confirmation topic; with no confirmed subscription there they
// reach no approver, and Health says so.
describe("DEFEND_CONFIRM_UNSUBSCRIBED", () => {
  const run = (confirmTopic: DefendCheckInput["confirmTopic"]) =>
    runDefendChecks({
      ...input({ ledger: ledgerOf("attach_role_policy"), lane: lane([appliedWrite()]) }),
      confirmTopic,
    });

  it("is raised while the subscription waits for its confirmation, and while there is none", async () => {
    const pending = await run(async () => ({ confirmed: 0, pending: 1 }));
    expect(pending.signals.find((s) => s.code === "DEFEND_CONFIRM_UNSUBSCRIBED")).toMatchObject({
      account: HUB,
      subject: "subscription_unconfirmed",
      facts: { confirmed: 0, pending: 1 },
    });
    expect(receipt(pending, "DEFEND_CONFIRM_UNSUBSCRIBED")).toBe("complete");
    const none = await run(async () => ({ confirmed: 0, pending: 0 }));
    expect(none.signals.find((s) => s.code === "DEFEND_CONFIRM_UNSUBSCRIBED")?.subject).toBe("no_subscription");
  });

  it("is clear once one is confirmed, and unobserved, never clear, when the topic was not read", async () => {
    const ok = await run(async () => ({ confirmed: 1, pending: 0 }));
    expect(codes(ok)).not.toContain("DEFEND_CONFIRM_UNSUBSCRIBED");
    expect(receipt(ok, "DEFEND_CONFIRM_UNSUBSCRIBED")).toBe("complete");
    for (const read of [null, async () => null, async () => Promise.reject(new Error("AccessDenied"))]) {
      const r = await run(read);
      expect(codes(r)).not.toContain("DEFEND_CONFIRM_UNSUBSCRIBED");
      expect(receipt(r, "DEFEND_CONFIRM_UNSUBSCRIBED")).toBe("unobserved");
    }
  });
});

describe("the Defend checks' reads, under a paced store", () => {
  it("reads the ledger and the lane side by side, and logs one line per read with how it ended and how long", async () => {
    const clock = new VirtualClock(NOW);
    const lines: { msg?: string; read?: string; outcome?: string; count?: number; duration_ms?: number }[] = [];
    const log = createObsLogger({
      level: "info",
      destination: new Writable({
        write: (chunk, _e, cb) => {
          for (const t of String(chunk).split("\n")) if (t.trim() !== "") lines.push(JSON.parse(t));
          cb();
        },
      }),
    });
    const ledger = ledgerOf("attach_role_policy");
    const pace = { clock, ms: 10_000 };
    const r = await clock.drive(
      runDefendChecks({ ...input({ ledger, lane: lane([appliedWrite()]), pace }), log, clock }),
    );
    expect(receipt(r, "DEFEND_REVERT_OVERDUE")).toBe("complete");
    const reads = lines.filter((l) => l.msg === "selfcheck.defend" && l.read !== undefined);
    expect(reads.map((l) => [l.read, l.outcome])).toEqual(
      expect.arrayContaining([
        ["ledger", "read"],
        ["lane", "read"],
      ]),
    );
    const ledgerMs = reads.find((l) => l.read === "ledger")?.duration_ms ?? 0;
    const laneMs = reads.find((l) => l.read === "lane")?.duration_ms ?? 0;
    expect(ledgerMs).toBeGreaterThanOrEqual(ledger.length * pace.ms);
    expect(laneMs).toBeGreaterThanOrEqual(pace.ms);
    // Side by side: the two take the longer one's time, not the sum. The key lookups follow the ledger.
    const keysMs = reads.find((l) => l.read === "keys")?.duration_ms ?? 0;
    expect(clock.now() - NOW).toBe(Math.max(ledgerMs, laneMs) + keysMs);
  });
});

// The run record names the first read the integrity numbers need that was refused, so Health can say why it cannot
// tell: the undo ledger before the verifier's ticks.
describe("the read the Defend numbers could not make", () => {
  it("names the refused ledger listing with its error, and the tick when only the tick was not read", async () => {
    const i = input({ ledger: ledgerOf("attach_role_policy"), lane: lane([appliedWrite()]) });
    const ok = await runDefendChecks(i);
    expect(ok.anchor?.live).not.toBeNull();
    // This input gives no logs session, so the tick is the read not made.
    expect(ok.unread).toEqual({ read: "tick", reason: "no_session" });
    const s3 = new S3Client({ region: HOME });
    mockClient(s3)
      .on(ListObjectVersionsCommand)
      .rejects(Object.assign(new Error("Access Denied"), { name: "AccessDenied" }));
    const refused = await runDefendChecks({
      ...i,
      ledger: { s3: readOnlyDefendS3(s3), bucket: BUCKET, instance: INSTANCE },
    });
    expect(refused.unread).toEqual({ read: "ledger", reason: "AccessDenied" });
    expect(refused.anchor?.live).toBeNull();
  });
});
