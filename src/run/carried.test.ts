import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { renderContainPanel } from "../console/pages/defend-review.js";
import { findingRow } from "../console/pages/findings.js";
import { containGoneWords } from "../console/words/finding.js";
import { madeBy } from "../diff/lifecycle.js";
import { event, evidence, finding as sampleFinding } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import type { Coverage } from "../model/index.js";
import type { KeyedHash } from "../model/primitives.js";
import { ContainGone, type FindingContainEntry, RUN_CONTAIN_MAX_BYTES } from "../model/run-contain.js";
import { HandleTable } from "../normalise/handles.js";
import { StateError } from "../state/errors.js";
import type { StateStore } from "../state/s3.js";
import { seededRng } from "../testing/rng.js";
import { readBaselineShown, shownKey } from "./carried.js";
import { arnIndexOf, iamWholeOf, runContainOf, targetChangesOf } from "./case-targets.js";
import { dashboardFinding, whatSegments } from "./digest.js";
import { heldHandlesOf, inOwnHandles } from "./held-handles.js";

// A row a run carries holds its baseline's handles: it is named by what that board named it, in this run's table, and
// offers what that board's Contain panel offered, less what this run's own reads show gone.

const keyed = (v: string) => createHash("sha256").update(`k${v}`).digest("hex").slice(0, 32) as KeyedHash;
const ACCOUNT = "123456789012";
const ROLE = `arn:aws:iam::${ACCOUNT}:role/wd-c2-target`;
const OPS = `arn:aws:iam::${ACCOUNT}:role/ops-admin`;
const SESSION = `arn:aws:sts::${ACCOUNT}:assumed-role/ops-admin/ops`;
const COVERAGE = { receipts: [] } as unknown as Coverage;
const CALL_AT = "2026-11-14T10:02:18.000Z";

function carriedRow(): Finding {
  const fingerprint = fingerprintFor("V-003", 1, ["carried-names"]);
  return {
    ...sampleFinding(),
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: "V-003",
    title: "IAM role created by a non-deployer principal",
    facts: { last_call_at: CALL_AT },
    evidence: [{ ref: "t/00abaa52-0000-4000-8000-000000000001", fields: [], ahash_at_eval: "a".repeat(64) }],
    resources: [
      { handle: "user-7", type: "AssumedRole", asset_class: "identity" },
      { handle: "res-12", type: "AWS::IAM::Role", asset_class: "identity" },
    ],
  } as Finding;
}

const args = (handles: HandleTable, made: ReadonlySet<string>, held?: ReturnType<typeof heldHandlesOf>) => ({
  handles,
  verdicts: null,
  suppressions: [],
  accounts: [],
  coverage: COVERAGE,
  made,
  ...(held === undefined ? {} : { held }),
});

describe("a carried row's names", () => {
  const f = carriedRow();
  const shown = new Map([
    [
      f.finding_id,
      new Map([
        [shownKey({ handle: "user-7", type: "AssumedRole" }), SESSION],
        [shownKey({ handle: "res-12", type: "AWS::IAM::Role" }), ROLE],
      ]),
    ],
  ]);
  // This run drew the same numbers for something else.
  const thisRun = () => {
    const handles = new HandleTable({ rng: seededRng(3) });
    for (let i = 0; i < 12; i++) handles.resource(`unrelated-${i}`);
    for (let i = 0; i < 7; i++) handles.principal(`arn:aws:iam::${ACCOUNT}:user/other-${i}`);
    return handles;
  };
  const resolve = (handles: HandleTable, names = shown) =>
    heldHandlesOf({ held: [], evidence: [], events: [], handles, keyed, shown: names });

  it("are the names its baseline's board gave it, on the board, the observed line and the digest line", () => {
    const handles = thisRun();
    const held = resolve(handles);
    const row = dashboardFinding(f, args(handles, new Set(), held));
    expect(row.resources.map((r) => r.name)).toEqual([SESSION, ROLE]);
    expect(row.observed).toContain(ROLE);
    expect(row.observed).toContain(SESSION);
    expect(row.observed).not.toContain("unrelated");
    const what = whatSegments(f, new Set(), held);
    const own = what.filter((s) => s.kind === "handle").map((s) => handles.expand(String(s.handle))?.text);
    expect(own).toEqual([SESSION, ROLE]);
    // The same kind of handle as the board's: a principal stays a principal.
    expect(held.carried(f, f.resources[0] as never)).toMatch(/^user-/);
  });

  it("are nothing for a resource its baseline's board did not name, never this run's entry of the number", () => {
    const handles = thisRun();
    const row = dashboardFinding(f, args(handles, new Set(), resolve(handles, new Map())));
    expect(row.resources.map((r) => r.name)).toEqual([undefined, undefined]);
    expect(JSON.stringify(row)).not.toContain("unrelated");
  });

  it("are this run's own once this run made the row again", () => {
    const handles = thisRun();
    const row = dashboardFinding(f, args(handles, new Set([f.fingerprint]), resolve(handles)));
    expect(row.resources.map((r) => r.name)).not.toContain(ROLE);
  });
});

function iamCall(name: string, at: string, roleName: string, handles: HandleTable, tid: string): EventRecord {
  const base = event();
  return {
    ...base,
    tid,
    time: at,
    account: ACCOUNT,
    event_source: "iam.amazonaws.com",
    event_name: name,
    request: { roleName: handles.resource(roleName) },
    principal: { ...base.principal, handle: handles.principal(SESSION) },
  } as unknown as EventRecord;
}

const target = (arn: string) => ({ cloud: "aws", account: ACCOUNT, region: "global", type: "iam.role", arn }) as const;

describe("a target the run's reads show gone", () => {
  const handles = new HandleTable({ rng: seededRng(5) });
  const index = arnIndexOf({ evidence: [], events: [], handles, keyed });
  const changes = (events: EventRecord[], evidence_: EvidenceRecord[] = [], whole = false) =>
    targetChangesOf({ events, evidence: evidence_, handles, index, keyed, iamWhole: () => whole });

  it("is deleted by a deletion after the finding's call, with when and by whom", () => {
    const del = iamCall("DeleteRole", "2026-11-14T11:26:01.000Z", "wd-c2-target", handles, "t/del-1");
    expect(changes([del]).gone(target(ROLE), CALL_AT, new Set())).toEqual({
      arn: ROLE,
      type: "iam.role",
      why: "deleted",
      at: "2026-11-14T11:26:01.000Z",
      by: SESSION,
    });
    // A deletion before the finding's call is another role's end.
    expect(changes([del]).gone(target(ROLE), "2026-11-14T11:30:00.000Z", new Set())).toBeNull();
    // Another role of the account is not touched.
    expect(changes([del]).gone(target(OPS), CALL_AT, new Set())).toBeNull();
  });

  it("is made again by a later creation of the same name that the finding does not cite", () => {
    const del = iamCall("DeleteRole", "2026-11-14T11:26:01.000Z", "wd-c2-target", handles, "t/del-2");
    const make = iamCall("CreateRole", "2026-11-14T11:27:00.000Z", "wd-c2-target", handles, "t/make-2");
    expect(changes([make, del]).gone(target(ROLE), CALL_AT, new Set())?.why).toBe("again");
    // The finding's own creation is not a making again.
    const own = iamCall("CreateRole", CALL_AT, "wd-c2-target", handles, "t/own-2");
    expect(changes([own]).gone(target(ROLE), CALL_AT, new Set(["t/own-2"]))).toBeNull();
  });

  it("is absent only from a whole IAM read of the account taken after the finding's call", () => {
    const read = (at: string): EvidenceRecord =>
      ({
        ...evidence(),
        kind: "iam.role",
        observed_at: at,
        source: { ...evidence().source, account: ACCOUNT },
      }) as EvidenceRecord;
    const after = [read("2026-11-14T12:00:00.000Z")];
    expect(changes([], after, true).gone(target(ROLE), CALL_AT, new Set())).toEqual({
      arn: ROLE,
      type: "iam.role",
      why: "absent",
    });
    expect(changes([], after, false).gone(target(ROLE), CALL_AT, new Set())).toBeNull();
    expect(changes([], [read("2026-11-14T10:00:00.000Z")], true).gone(target(ROLE), CALL_AT, new Set())).toBeNull();
    expect(changes([], after, true).gone(target(ROLE), undefined, new Set())).toBeNull();
  });
});

describe("a carried row's Contain facts", () => {
  const f = carriedRow();
  const kept: FindingContainEntry = {
    finding_id: f.finding_id as never,
    targets: [target(OPS), target(ROLE)],
    trail_events: [],
  };
  // This run's index holds the row's handle number for another role.
  const handles = new HandleTable({ rng: seededRng(9) });
  for (let i = 0; i < 11; i++) handles.resource(`x-${i}`);
  const other = `arn:aws:iam::${ACCOUNT}:role/someone-else`;
  const h = handles.resource(other);
  // This run also read the row's role itself, under its own handle.
  const mine = handles.resource(ROLE);
  const index = arnIndexOf({
    evidence: [],
    events: [
      {
        ...event(),
        resources: [
          { type: "AWS::IAM::Role", arn_h: keyed(other), handle: h },
          { type: "AWS::IAM::Role", arn_h: keyed(ROLE), handle: mine },
        ],
      } as EventRecord,
    ],
    handles,
    keyed,
  });
  const contain = (made: ReadonlySet<string>, events: EventRecord[] = [], handle = h, prior = kept) =>
    runContainOf(
      "01K4M0000000000000000000AA",
      "b".repeat(64),
      [{ ...f, resources: [{ ...f.resources[1], handle } as never] }],
      index,
      { get: () => undefined },
      undefined,
      {
        carried: { made, contain: new Map([[f.finding_id, prior]]) },
        changes: targetChangesOf({ events, evidence: [], handles, index, keyed, iamWhole: () => false }),
      },
    ).findings[0];

  it("are what its baseline offered, never this run's target under the same number", () => {
    expect(contain(new Set())?.targets.map((t) => (t.cloud === "aws" ? t.arn : t.cluster_arn))).toEqual([OPS, ROLE]);
    // Filed again from this run's own read, the row's role is the one its own handle names.
    expect(
      contain(new Set([f.fingerprint]), [], mine)?.targets.map((t) => (t.cloud === "aws" ? t.arn : t.cluster_arn)),
    ).toEqual([ROLE]);
  });

  it("keep what the baseline found gone when the row is filed again", () => {
    const gone = { arn: ROLE, type: "iam.role" as const, why: "again" as const, at: "2026-11-14T11:27:00.000Z" };
    const x = contain(new Set([f.fingerprint]), [], mine, { ...kept, targets: [target(OPS)], gone: [gone] });
    expect(x?.targets ?? []).toEqual([]);
    expect(x?.gone).toEqual([gone]);
  });

  it("leave out a target this run's read shows deleted, and say so", () => {
    const del = iamCall("DeleteRole", "2026-11-14T11:26:01.000Z", "wd-c2-target", handles, "t/del-9");
    const x = contain(new Set(), [del]);
    expect(x?.targets.map((t) => (t.cloud === "aws" ? t.arn : t.cluster_arn))).toEqual([OPS]);
    expect(x?.gone).toEqual([
      { arn: ROLE, type: "iam.role", why: "deleted", at: "2026-11-14T11:26:01.000Z", by: SESSION },
    ]);
  });
});

describe("the Contain panel of a finding whose target is gone", () => {
  const gone = { arn: ROLE, type: "iam.role" as const, by: SESSION };
  it("says why, never that the records name no target", () => {
    const html = renderContainPanel({
      path: "/f/x",
      options: [],
      intent: null,
      why: null,
      gone: [containGoneWords({ ...gone, why: "deleted" }, "11:26 UTC")],
    });
    expect(html).toContain("The role ‹wd-c2-target› was deleted at 11:26 UTC by ‹ops-admin/ops›.");
    expect(html).not.toContain("name no target");
    expect(containGoneWords({ ...gone, why: "absent" }, null)).toBe(
      "The role ‹wd-c2-target› no longer exists: Warden's whole read of IAM did not find it. There is nothing left to contain.",
    );
    expect(containGoneWords({ ...gone, why: "again" }, "11:27 UTC")).toContain(
      "A role named ‹wd-c2-target› was made again at 11:27 UTC by ‹ops-admin/ops›. AWS gave it another id",
    );
  });

  it("with nothing gone, still says the records name no target", () => {
    const html = renderContainPanel({ path: "/f/x", options: [], intent: null, why: null });
    expect(html).toContain("name no target");
  });
});

describe("the order a surface shows a finding's resources in", () => {
  it("leads with what the cited write names and puts its caller last; a row citing records keeps their order", () => {
    const handles = new HandleTable({ rng: seededRng(11) });
    const e = iamCall("CreateRole", CALL_AT, "wd-c2-target", handles, "t/order-1");
    const caller = { handle: e.principal.handle, type: "AssumedRole", asset_class: "identity" };
    const role = { handle: handles.resource(ROLE), type: "AWS::IAM::Role", asset_class: "identity" };
    const cites = [{ ref: "t/order-1", fields: [], ahash_at_eval: "a".repeat(64) }];
    const f = { ...carriedRow(), evidence: cites, resources: [caller, role] } as Finding;
    const held = heldHandlesOf({ held: [], evidence: [], events: [e], handles, keyed });
    expect(held.shown(f, true).map((x) => String(handles.expand(String(x.own))?.text))).toEqual([ROLE, SESSION]);
    // A standing-admin row cites the principal's records: the principal, its profile and its policy, as read.
    const records = ["AWS::IAM::Role", "AWS::IAM::InstanceProfile", "AWS::IAM::Policy"].map((type, i) => ({
      handle: handles.resource(`record-${i}`),
      type,
      asset_class: "identity",
    }));
    const g = {
      ...carriedRow(),
      evidence: [{ ref: "e/order-2", fields: [], ahash_at_eval: "a".repeat(64) }],
      resources: records,
    } as Finding;
    expect(held.shown(g, true).map((x) => x.type)).toEqual(records.map((r) => r.type));
  });
});

describe("a resource no run could name", () => {
  it("is told by its kind on the row, the observed line and the Findings cell, never by its handle", () => {
    const handles = new HandleTable({ rng: seededRng(13) });
    const f = carriedRow();
    // A handle this run's table never drew: nothing expands it.
    const stray = {
      own: () => "res-999",
      carried: () => null,
      shown: (x: Finding) => x.resources.map((r) => ({ type: r.type, handle: r.handle, own: "res-999" })),
    };
    const row = dashboardFinding(f, args(handles, new Set([f.fingerprint]), stray as never));
    expect(row.observed).not.toMatch(/res-999|user-7|res-12/);
    const cell = findingRow(dashboardFinding(f, args(handles, new Set(), resolve0(handles))));
    expect(cell.replace(/<[^>]*>/g, " ")).not.toMatch(/user-7|res-12/);
    expect(cell).toContain("A role session with a hidden name");
  });
});

function resolve0(handles: HandleTable) {
  return heldHandlesOf({ held: [], evidence: [], events: [], handles, keyed, shown: new Map() });
}

describe("a row a later run files again from a read that no longer names it", () => {
  it("keeps the name its board gave the one resource of that kind", () => {
    const f = carriedRow();
    const handles = new HandleTable({ rng: seededRng(17) });
    // A held record under the row's role handle that nothing this run read names.
    const record = {
      ...evidence(),
      resource: { type: "AWS::IAM::Role", stable_id_h: keyed("AROAUNNAMED00000001"), handle: "res-12" },
    } as EvidenceRecord;
    const shown = new Map([[f.finding_id, new Map([[shownKey({ handle: "res-3", type: "AWS::IAM::Role" }), ROLE]])]]);
    const ownKeys = new Map([[f.finding_id, new Set([shownKey({ handle: "res-3", type: "AWS::IAM::Role" })])]]);
    const held = (names: typeof shown, shownOwn = ownKeys) =>
      heldHandlesOf({ held: [record], evidence: [], events: [], handles, keyed, shown: names, shownOwn });
    const named = (names: typeof shown, shownOwn = ownKeys) =>
      dashboardFinding(f, args(handles, new Set([f.fingerprint]), held(names, shownOwn))).resources.map((r) => r.name);
    expect(named(new Map())).not.toContain(ROLE);
    expect(named(shown)).toContain(ROLE);
    // The board's one role was a name a write added, not the finding's own: it is never taken for the own one.
    expect(named(shown, new Map())).not.toContain(ROLE);
  });
});

describe("the baseline's board and Contain facts", () => {
  const board = { findings: [] } as unknown as Awaited<ReturnType<StateStore["getDashboardRunInput"]>>;
  const store = (o: { board?: () => Promise<unknown>; contain?: () => Promise<unknown> }) =>
    ({
      scope: { instance_id: "wardensec", profile: "log" },
      getDashboardRunInput: o.board ?? (() => Promise.resolve(board)),
      getJson: o.contain ?? (() => Promise.resolve(null)),
    }) as unknown as Parameters<typeof readBaselineShown>[0];
  const RUN = "01K4M0000000000000000000AA" as never;
  const transient = () => Promise.reject(Object.assign(new Error("slow down"), { name: "SlowDown" }));

  it("carry the board's names without its offers when its Contain file does not parse", async () => {
    const bad = () => Promise.reject(new StateError("STATE_OBJECT_INVALID", "did not parse"));
    const named = {
      findings: [{ fid: "f/x", resources: [{ type: "AWS::IAM::Role", handle: "res-1", name: ROLE }] }],
    } as unknown as typeof board;
    const read = await readBaselineShown(store({ board: () => Promise.resolve(named), contain: bad }), RUN);
    expect(read?.contain_unread).toBe(true);
    expect(read?.contain.size).toBe(0);
    expect(read?.names.get("f/x")?.get("res-1|AWS::IAM::Role")).toBe(ROLE);
  });

  it("are nothing when the baseline wrote no board, and an error otherwise, never a board of nameless rows", async () => {
    await expect(readBaselineShown(store({ board: () => Promise.resolve(null) }), RUN)).resolves.toBeNull();
    await expect(readBaselineShown(store({}), RUN)).resolves.toMatchObject({ names: new Map() });
    await expect(readBaselineShown(store({ board: transient }), RUN)).rejects.toThrow("slow down");
    await expect(readBaselineShown(store({ contain: transient }), RUN)).rejects.toThrow("slow down");
  });
});

describe("what a run shows as its own", () => {
  it("is never a row it kept as the board had it", () => {
    const row = (fp: string, last: string) => ({ ...sampleFinding(), fingerprint: fp, last_seen: last }) as Finding;
    const board = [row("a", "2026-11-14T10:00:00Z"), row("b", "2026-11-14T10:00:00Z")];
    const out = [row("a", "2026-11-14T10:00:00Z"), row("b", "2026-11-14T11:00:00Z")];
    expect([...madeBy(out, out, board)]).toEqual(["b"]);
    expect([...madeBy(out, [out[1] as Finding], [])]).toEqual(["b"]);
  });
});

describe("a deletion's caller and status", () => {
  const handles = new HandleTable({ rng: seededRng(19) });
  const index = arnIndexOf({ evidence: [], events: [], handles, keyed });
  const of = (e: EventRecord) =>
    targetChangesOf({ events: [e], evidence: [], handles, index, keyed, iamWhole: () => false }).gone(
      target(ROLE),
      CALL_AT,
      new Set(),
    );

  it("leaves out a caller that is no principal's ARN, and keeps the deletion", () => {
    const e = iamCall("DeleteRole", "2026-11-14T11:26:01.000Z", "wd-c2-target", handles, "t/svc-1");
    const svc = { ...e, principal: { ...e.principal, handle: handles.principal("cloudformation.amazonaws.com") } };
    const g = of(svc as EventRecord);
    expect(g).toEqual({ arn: ROLE, type: "iam.role", why: "deleted", at: "2026-11-14T11:26:01.000Z" });
    expect(ContainGone.safeParse(g).success).toBe(true);
  });

  it("is nothing from a refused deletion", () => {
    const e = iamCall("DeleteRole", "2026-11-14T11:26:01.000Z", "wd-c2-target", handles, "t/no-1");
    expect(of({ ...e, error_code: "AccessDenied" } as EventRecord)).toBeNull();
  });

  it("reads IAM whole only from this run's OK read of that account", () => {
    const whole = iamWholeOf([
      { collector: "iam", account: ACCOUNT, status: "OK" },
      { collector: "iam", account: "210987654321", status: "PARTIAL" },
    ] as never);
    expect([whole(ACCOUNT), whole("210987654321"), whole("111122223333")]).toEqual([true, false, false]);
  });
});

describe("what cases and the agents read of a carried row", () => {
  it("is its resources by the names its board gave them, never its baseline's numbers", () => {
    const f = carriedRow();
    const handles = new HandleTable({ rng: seededRng(23) });
    for (let i = 0; i < 12; i++) handles.resource(`unrelated-${i}`);
    const shown = new Map([[f.finding_id, new Map([[shownKey({ handle: "res-12", type: "AWS::IAM::Role" }), ROLE]])]]);
    const held = heldHandlesOf({ held: [], evidence: [], events: [], handles, keyed, shown });
    const read = inOwnHandles(f, held, new Set());
    expect(read.resources.map((r) => String(handles.expand(r.handle)?.text))).toEqual([ROLE]);
    // Made by this run, its own numbers stand.
    expect(inOwnHandles(f, held, new Set([f.fingerprint])).resources).toEqual(f.resources);
  });
});

describe("the Contain file a run writes", () => {
  it("holds no more than its readers read", () => {
    const handles = new HandleTable({ rng: seededRng(29) });
    const index = arnIndexOf({ evidence: [], events: [], handles, keyed });
    const long = (i: number, j: number) => target(`arn:aws:iam::${ACCOUNT}:role/${"r".repeat(150)}-${i}-${j}`);
    const rows = Array.from(
      { length: 2000 },
      (_, i) => ({ ...carriedRow(), finding_id: findingIdFor(fingerprintFor("V-003", 1, [`row-${i}`])) }) as Finding,
    );
    const contain = new Map(
      rows.map((f, i) => [
        f.finding_id,
        {
          finding_id: f.finding_id as never,
          targets: Array.from({ length: 16 }, (_, j) => long(i, j)),
          trail_events: [],
        },
      ]),
    );
    const out = runContainOf(
      "01K4M0000000000000000000AA",
      "b".repeat(64),
      rows,
      index,
      { get: () => undefined },
      undefined,
      {
        carried: { made: new Set(), contain },
      },
    );
    expect(out.findings.length).toBeGreaterThan(0);
    expect(out.findings.length).toBeLessThan(2000);
    expect(Buffer.byteLength(JSON.stringify(out))).toBeLessThanOrEqual(RUN_CONTAIN_MAX_BYTES);
  });
});
