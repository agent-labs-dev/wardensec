import { describe, expect, it } from "vitest";
import { PlannerClaim } from "../../../agent/turn.js";
import { ACCOUNT, aggregates, event, RUN_ID } from "../../../model/__fixtures__/samples.js";
import { EVENT_FAMILIES, type EventFamily, type EventPrincipal, type EventRecord } from "../../../model/event.js";
import type { CollectorReceipt } from "../../../model/receipt.js";
import { type CheckOutcome, Claim, checkClaim, LINEAGE_CLAIM_TYPES } from "../../claims.js";
import { lineageDepth, lineageTree } from "../../lineage.js";
import { renderSentence, statementSentence } from "../../sentences.js";
import { buildEvidenceStore, type EvidenceStore } from "../../store.js";

// the lineage claims by example. replicates is depth 2 by non-iac actors at any branching factor; role
// hops alone are not creation; a workload handed a role is a child whose role sessions act for it; a trust edit opening
// a role to an outside account makes that account a child; fanout counts the whole tree in 24 hours; none of them is
// ever rejected for a lineage that is merely small.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (c: string): string => c.repeat(32 / c.length);
const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + min * 60_000).toISOString();
const OUTSIDE = "999988887777";

const ORIGIN = { arn_h: h("1"), access_key_h: h("2"), handle: "user-7" } as const;
const U_NEW = h("3"); // a user the origin created
const K_NEW = h("4"); // that user's key
const ROLE = h("5"); // a role the origin created
const SESS = h("6"); // the origin's session of that role
const PROFILE = h("7");
const INSTANCE = h("8");
const FN = h("9");
const FN_ROLE = h("a");
const OPENED = h("b"); // an existing role a trust edit opened
const EXT_SESS = h("c");

function ev(n: number, min: number, p: Partial<EventPrincipal>, over: Partial<EventRecord> = {}): EventRecord {
  const base = event();
  const e = {
    ...base,
    tid: tid(n),
    time: T(min),
    request: {},
    resources: [],
    ...over,
    principal: { ...base.principal, ...p },
  } as EventRecord;
  if (over.response_ref === undefined) delete (e as { response_ref?: unknown }).response_ref;
  return e;
}

const E = {
  origin: ev(1, 0, ORIGIN, { event_source: "s3.amazonaws.com", event_name: "ListBuckets", read_only: true }),
  createUser: ev(2, 5, ORIGIN, { event_name: "CreateUser", lineage: { user_h: U_NEW } }),
  userKey: ev(3, 6, ORIGIN, {
    event_name: "CreateAccessKey",
    response_ref: { access_key_h: K_NEW },
    lineage: { user_h: U_NEW },
  }),
  // The created user, with its new key, runs an instance handed an admin profile: depth 2.
  runInstances: ev(
    4,
    20,
    { arn_h: h("d"), handle: "user-8", access_key_h: K_NEW, name_h: U_NEW },
    {
      event_source: "ec2.amazonaws.com",
      event_name: "RunInstances",
      lineage: { workload: "instance", passed_h: PROFILE, workloads_h: [INSTANCE] },
    },
  ),
  // The instance's role session acts for the instance.
  instanceCall: ev(
    5,
    30,
    {
      arn_h: h("e"),
      handle: "user-9",
      type: "AssumedRole",
      access_key_h: h("f"),
      session_issuer_h: h("0"),
      session_name_h: INSTANCE,
      ec2_role_delivery: true,
    },
    { event_source: "iam.amazonaws.com", event_name: "CreateAccessKey", response_ref: { access_key_h: h("01") } },
  ),
};

function receipt(): CollectorReceipt {
  return {
    collector: "cloudtrail-events",
    account: ACCOUNT,
    region: "us-east-1",
    status: "OK",
    pages: 1,
    next_token_exhausted: true,
    items: 1,
    bytes: 1,
    api_calls: 1,
    duration_ms: 1,
    errors: [],
    controls: [],
    expected_actions_denied: [],
  } as unknown as CollectorReceipt;
}

function storeOf(events: readonly EventRecord[], vouched = true): EvidenceStore {
  const families = (Object.keys(EVENT_FAMILIES) as EventFamily[]).map((family) => ({
    family,
    status: "OK" as const,
    names: EVENT_FAMILIES[family].map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
  }));
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-09T00:00:00Z",
    horizon: "2026-09-09T00:00:00Z",
    evidence: [],
    events,
    findings: [],
    history: { baseline: [], resolved: [] },
    aggregates: aggregates(),
    coverage: {
      receipts: vouched ? [receipt()] : [],
      controls: [],
      regions_by_account: { [ACCOUNT]: ["us-east-1"] },
      clusters: [],
      event_families: [{ account: ACCOUNT, region: "us-east-1", families }],
    },
  });
}

const verdict = (o: CheckOutcome): string => (o.reason === undefined ? o.status : `${o.status}:${o.reason}`);
const ALL = Object.values(E);
const CLOSURE = { closure: ["user-7", "user-8", ...ALL.map((e) => e.tid)] };
const check = (claim: unknown, store: EvidenceStore = storeOf(ALL)): CheckOutcome => checkClaim(claim, CLOSURE, store);

describe("replicates", () => {
  it("confirms at depth 2 and cites the path: the origin's CreateUser and key, then the new user's RunInstances", () => {
    const o = check({ t: "replicates", root: E.origin.tid });
    expect(verdict(o)).toBe("confirmed");
    expect(o.defect).toBe(false);
    expect(o.cites.map((c) => c.ref)).toEqual([E.userKey.tid, E.runInstances.tid]);
    expect(o.cites[1]?.fields).toEqual(["event_name", "time", "lineage.workloads_h", "principal.access_key_h"]);
    // A principal handle roots the tree at that principal's earliest event.
    expect(verdict(check({ t: "replicates", root: "user-7" }))).toBe("confirmed");
  });

  it("is not confirmed at depth 1, and is never rejected for it: the store holds a window, replication any time", () => {
    const shallow = [E.origin, E.createUser, E.userKey];
    expect(verdict(check({ t: "replicates", root: E.origin.tid }, storeOf(shallow)))).toBe(
      "undecidable:OUTSIDE_WINDOW",
    );
    expect(verdict(check({ t: "replicates", root: E.origin.tid }, storeOf(shallow, false)))).toBe(
      "undecidable:NOT_COVERED",
    );
  });

  it("does not count role hops: a person chaining sessions creates nothing", () => {
    const hop1 = ev(10, 5, ORIGIN, {
      event_source: "sts.amazonaws.com",
      event_name: "AssumeRole",
      response_ref: { access_key_h: SESS },
      lineage: { role_h: h("21") },
    });
    const hop2 = ev(
      11,
      6,
      { type: "AssumedRole", arn_h: h("22"), access_key_h: SESS, session_issuer_h: h("23"), name_h: h("21") },
      { event_source: "sts.amazonaws.com", event_name: "AssumeRole", response_ref: { access_key_h: h("24") } },
    );
    const store = storeOf([E.origin, hop1, hop2]);
    const tree = lineageTree(E.origin.tid, store);
    expect(tree?.nodes.map((n) => [n.edge, n.depth])).toEqual([
      [null, 0],
      [null, 0],
      ["session_of", 0],
      ["session_of", 0],
    ]);
    expect(verdict(check({ t: "replicates", root: E.origin.tid }, store))).toBe("undecidable:OUTSIDE_WINDOW");
  });

  it("a session of a role the lineage created acts as that role: what it creates is depth 2", () => {
    const createRole = ev(12, 5, ORIGIN, { event_name: "CreateRole", lineage: { role_h: ROLE } });
    const assume = ev(13, 6, ORIGIN, {
      event_source: "sts.amazonaws.com",
      event_name: "AssumeRole",
      response_ref: { access_key_h: SESS },
      lineage: { role_h: ROLE },
    });
    const made = ev(
      14,
      7,
      { type: "AssumedRole", arn_h: h("25"), access_key_h: SESS, session_issuer_h: h("26"), name_h: ROLE },
      { event_name: "CreateUser", lineage: { user_h: h("27") } },
    );
    const store = storeOf([E.origin, createRole, assume, made]);
    expect(
      lineageDepth(
        lineageTree(E.origin.tid, store) ?? { origin: E.origin.tid, nodes: [], members: [], truncated: false },
      ),
    ).toBe(2);
    expect(verdict(check({ t: "replicates", root: E.origin.tid }, store))).toBe("confirmed");
  });

  it("never counts a failed call or a CloudFormation deployer call, and rejects an iac root", () => {
    const denied = { ...E.runInstances, error_code: "AccessDenied" };
    const iac = { ...E.runInstances, deployer_via: "iac" as const };
    for (const r of [denied, iac]) {
      expect(
        verdict(check({ t: "replicates", root: E.origin.tid }, storeOf([E.origin, E.createUser, E.userKey, r]))),
      ).toBe("undecidable:OUTSIDE_WINDOW");
    }
    const iacRoot = { ...E.origin, deployer_via: "iac" as const };
    expect(verdict(check({ t: "replicates", root: E.origin.tid }, storeOf([iacRoot, E.createUser, E.userKey])))).toBe(
      "rejected:MISMATCH",
    );
  });

  it("refuses a root outside the case, and cannot check one the store does not hold", () => {
    expect(verdict(check({ t: "replicates", root: tid(99) }))).toBe("rejected:UNKNOWN_REF");
    expect(verdict(checkClaim({ t: "replicates", root: tid(99) }, { closure: [tid(99)] }, storeOf(ALL)))).toBe(
      "undecidable:REF_UNRESOLVED",
    );
  });
});

describe("workload_child", () => {
  it("confirms a workload the creator handed a role, and cites the workload's own role session", () => {
    const o = check({ t: "workload_child", creator: "user-8", workload: E.runInstances.tid });
    expect(verdict(o)).toBe("confirmed");
    expect(o.cites.map((c) => c.ref)).toEqual([E.runInstances.tid, E.instanceCall.tid]);
    // The instance's session acts for the instance: its CreateAccessKey is a child of the workload, at depth 3.
    const tree = lineageTree(E.origin.tid, storeOf(ALL));
    const key = tree?.nodes.find((n) => n.id === `key:${h("01")}`);
    expect(key).toMatchObject({ parent: `workload:${INSTANCE}`, depth: 3, edge: "minted" });
  });

  it("joins a function's session only under the role it was handed", () => {
    const create = ev(20, 5, ORIGIN, {
      event_source: "lambda.amazonaws.com",
      event_name: "CreateFunction20150331",
      lineage: { workload: "function", passed_h: FN_ROLE, workloads_h: [FN] },
    });
    const session = (n: number, issuer: string) =>
      ev(
        n,
        10,
        {
          type: "AssumedRole",
          arn_h: h("28"),
          access_key_h: h(`3${n % 10}`),
          session_issuer_h: issuer,
          session_name_h: FN,
        },
        { event_name: "CreateUser", lineage: { user_h: h(`4${n % 10}`) } },
      );
    const own = session(21, FN_ROLE);
    const other = session(22, h("29"));
    const tree = lineageTree(E.origin.tid, storeOf([E.origin, create, own, other]));
    expect(tree?.nodes.filter((n) => n.depth === 2).map((n) => n.via)).toEqual([own.tid]);
  });

  it("rejects another principal's create, a failed one, an iac one and a call that creates no workload", () => {
    const store = storeOf(ALL);
    expect(verdict(check({ t: "workload_child", creator: "user-7", workload: E.runInstances.tid }, store))).toBe(
      "rejected:MISMATCH",
    );
    expect(verdict(check({ t: "workload_child", creator: "user-8", workload: E.createUser.tid }, store))).toBe(
      "rejected:MISMATCH",
    );
    for (const bad of [
      { ...E.runInstances, error_code: "UnauthorizedOperation" },
      { ...E.runInstances, deployer_via: "iac" as const },
    ]) {
      const o = check({ t: "workload_child", creator: "user-8", workload: bad.tid }, storeOf([E.origin, bad]));
      expect(verdict(o)).toBe("rejected:MISMATCH");
    }
  });

  it("cannot check a create that does not record the role it handed", () => {
    const bare = { ...E.runInstances, lineage: { workload: "instance" as const, workloads_h: [INSTANCE] } };
    expect(
      verdict(check({ t: "workload_child", creator: "user-8", workload: bare.tid }, storeOf([E.origin, bare]))),
    ).toBe("undecidable:FIELD_ABSENT");
  });
});

describe("trust edits", () => {
  it("make the outside account a child, and its sessions of the opened role act for it", () => {
    const edit = ev(30, 5, ORIGIN, {
      event_name: "UpdateAssumeRolePolicy",
      lineage: { role_h: OPENED, outside: [OUTSIDE] },
    });
    const assume = ev(
      31,
      10,
      { type: "AssumedRole", account: OUTSIDE, in_org: false, arn_h: h("2a"), access_key_h: h("2b") },
      {
        event_source: "sts.amazonaws.com",
        event_name: "AssumeRole",
        response_ref: { access_key_h: EXT_SESS },
        lineage: { role_h: OPENED },
      },
    );
    const made = ev(
      32,
      15,
      { type: "AssumedRole", arn_h: h("2c"), access_key_h: EXT_SESS, name_h: OPENED, session_issuer_h: h("2d") },
      { event_name: "CreateUser", lineage: { user_h: h("2e") } },
    );
    const tree = lineageTree(E.origin.tid, storeOf([E.origin, edit, assume, made]));
    expect(tree?.nodes.map((n) => [n.id.split(":")[0], n.edge, n.depth])).toEqual([
      ["key", null, 0],
      ["principal", null, 0],
      ["external", "trust", 1],
      ["key", "session_of", 1],
      ["iam", "minted", 2],
    ]);
    // An in-organisation caller assuming the same role is not the outside account.
    const inside = { ...assume, principal: { ...assume.principal, account: ACCOUNT, in_org: true } };
    expect(lineageTree(E.origin.tid, storeOf([E.origin, edit, inside, made]))?.nodes).toHaveLength(3);
  });
});

describe("fanout", () => {
  const four = [0, 1, 2, 3].map((i) =>
    ev(40 + i, 5 + i * 60, ORIGIN, { event_name: "CreateUser", lineage: { user_h: h(`5${i}`) } }),
  );
  const store = storeOf([E.origin, ...four]);

  it("confirms 4 creations within 24 hours inside the window, citing each", () => {
    const o = check(
      { t: "fanout", origin: E.origin.tid, window: { from: "2026-09-08T06", to: "2026-09-08T10" } },
      store,
    );
    expect(verdict(o)).toBe("confirmed");
    expect(o.cites.map((c) => c.ref)).toEqual(four.map((e) => e.tid));
  });

  it("does not confirm 3, never rejects for a short count, and cannot check hours outside the store", () => {
    const short = { t: "fanout", origin: E.origin.tid, window: { from: "2026-09-08T06", to: "2026-09-08T08" } };
    expect(verdict(check(short, store))).toBe("undecidable:OUTSIDE_WINDOW");
    const late = { t: "fanout", origin: E.origin.tid, window: { from: "2026-09-08T06", to: "2026-09-09T02" } };
    expect(verdict(check(late, store))).toBe("undecidable:OUTSIDE_WINDOW");
    const backwards = { t: "fanout", origin: E.origin.tid, window: { from: "2026-09-08T10", to: "2026-09-08T06" } };
    expect(verdict(check(backwards, store))).toBe("rejected:CLAIM_SCHEMA");
  });
});

describe("the lineage claims in the union", () => {
  it("are proposable in the planner's shape, and every statement renders", () => {
    const claims = [
      { t: "workload_child", creator: "user-8", workload: E.runInstances.tid },
      { t: "fanout", origin: "user-7", window: { from: "2026-09-08T06", to: "2026-09-08T10" } },
      { t: "replicates", root: E.origin.tid },
    ];
    expect(claims.map((c) => c.t)).toEqual([...LINEAGE_CLAIM_TYPES]);
    for (const c of claims) {
      expect(Claim.safeParse(c).success, c.t).toBe(true);
      expect(PlannerClaim.safeParse(c).success, c.t).toBe(true);
    }
    expect(renderSentence(statementSentence("replicates"), { root: "user-7", account: ACCOUNT, depth: 2 })).toEqual([
      { text: "Something " },
      { ref: "user-7" },
      { text: ` (${ACCOUNT}) created went on to create more, a lineage depth of at least 2.` },
    ]);
  });
});
