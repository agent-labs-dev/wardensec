import { describe, expect, it } from "vitest";
import { filedBy } from "../diff/lifecycle.js";
import { finding } from "../model/__fixtures__/samples.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import type { Coverage, EvidenceRecord } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { HandleTable } from "../normalise/handles.js";
import { boardInputOf, dashboardFinding, digestItems, whatSegments } from "./digest.js";
import { heldHandlesOf } from "./held-handles.js";

// A finding a run carries on the board from an earlier run keeps that run's display handles, and handles are drawn
// afresh by every run: this run's table may hold the same handle for something else (here a Kubernetes audit row). The
// board names a resource only for a finding this run's rules made.

const ROLE = "arn:aws:iam::123456789012:role/ops-target";
const AUDIT_ROW = "eks:network-policy-controller|patch|networking.k8s.aws|policyendpoints||wardensec|allow";
const COVERAGE = {
  accounts: [],
  regions_by_account: {},
  clusters: [],
  receipts: [],
  controls: { pass: 0, fail: 0, na: 0 },
  org_mode: "none",
  planned_collectors: [],
  cluster_reads: {},
} as unknown as Coverage;

function created(handle: string): Finding {
  const fingerprint = fingerprintFor("V-003", 1, ["carried-role"]);
  return {
    ...finding(),
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: "V-003",
    title: "IAM role created by a non-deployer principal",
    resources: [{ handle: handle as `res-${number}`, type: "AWS::IAM::Role", asset_class: "identity" }],
  } as Finding;
}

const args = (handles: HandleTable, made: ReadonlySet<string> | undefined) => ({
  handles,
  verdicts: null,
  suppressions: [],
  accounts: [],
  coverage: COVERAGE,
  ...(made === undefined ? {} : { made }),
});

describe("a carried finding on the board", () => {
  it("is named by the run that made it, and never by another run's entry under the same handle", () => {
    const earlier = new HandleTable({ rng: seededRng(7) });
    const handle = earlier.resource(ROLE);
    const f = created(handle);
    const made = dashboardFinding(f, args(earlier, new Set([f.fingerprint])));
    expect(made.resources[0]?.name).toBe(ROLE);

    // The next run draws its own table; the same handle now stands for one of its audit rows.
    const later = new HandleTable({ rng: seededRng(7) });
    expect(later.resource(AUDIT_ROW)).toBe(handle);
    const carried = dashboardFinding(f, args(later, new Set()));
    expect(carried.resources[0]?.name).toBeUndefined();
    expect(carried.resources[0]?.handle).toBe(handle);
    expect(JSON.stringify(carried)).not.toContain("network-policy-controller");
  });
});

describe("a finding this run made on a held record", () => {
  // The held run's table drew the role's handle; this run drew the same number for an audit row.
  const keyed = keyedHasher();
  const held = new HandleTable({ rng: seededRng(7) });
  const handle = held.resource(ROLE);
  const ref = "e/held-role";
  const record = {
    eid: ref,
    kind: "iam.role",
    resource: { type: "AWS::IAM::Role", stable_id_h: keyed("AROAEXAMPLE0000000041"), handle },
    material: { Arn_h: keyed(ROLE) },
  } as unknown as EvidenceRecord;
  const f = { ...created(handle), evidence: [{ ref, fields: [], ahash_at_eval: "a".repeat(64) }] } as Finding;
  const made = new Set([f.fingerprint]);
  const thisRun = () => {
    const now = new HandleTable({ rng: seededRng(7) });
    expect(now.resource(AUDIT_ROW)).toBe(handle);
    return now;
  };
  const resolve = (now: HandleTable) =>
    heldHandlesOf({ held: [record], evidence: [], events: [], handles: now, keyed });
  const item = (now: HandleTable) =>
    digestItems({
      findings: [{ ...f, state: "NEW" }],
      byEid: new Map(),
      handles: now,
      held: resolve(now),
      ranking: null,
      verdicts: null,
      repost: new Set(),
      made,
    })[0];

  it("names nothing by the held record's handle, which this run's table holds for something else", () => {
    const now = thisRun();
    const drawn = dashboardFinding(f, { ...args(now, made), held: resolve(now) });
    expect(drawn.resources[0]?.name).toBeUndefined();
    expect(JSON.stringify(drawn)).not.toContain("network-policy-controller");
    expect(item(now)?.what).not.toContainEqual({ kind: "handle", handle });
    // A record this run read itself is this run's: its handle names it.
    expect(dashboardFinding(f, args(now, made)).resources[0]?.name).toBe(AUDIT_ROW);
  });

  it("names the resource by what this run read of it, found by the keyed identity both runs share", () => {
    const now = thisRun();
    // An event of this run named the role by its ARN.
    const own = now.resource(ROLE);
    const drawn = dashboardFinding(f, { ...args(now, made), held: resolve(now) });
    expect(drawn.resources[0]).toMatchObject({ type: "AWS::IAM::Role", handle, name: ROLE });
    expect(drawn.observed).toContain(ROLE);
    expect(drawn.observed).not.toContain("network-policy-controller");
    // The digest's line names it by this run's handle for it, which its side table expands.
    expect(item(now)?.what).toContainEqual({ kind: "handle", handle: own });
  });
});

describe("a held resource this run cannot name, in the digest line", () => {
  it("is still told by what it is, never left out", () => {
    const quiet = {
      own: () => null,
      carried: () => null,
      shown: (x: Finding) => x.resources.map((r) => ({ type: r.type, handle: r.handle, own: null })),
    };
    // A kind the line's words refuse: the resource is told in plain words, never by its number.
    const f = { ...created("res-1"), resources: [{ handle: "res-7", type: "‹›", asset_class: "identity" }] } as Finding;
    const what = whatSegments(f, undefined, quiet);
    expect(what.slice(1)).toEqual([{ kind: "text", text: "(its name was not read)" }]);
  });
});

describe("a carried finding in the digest and the board-day list", () => {
  it("names its resources by kind and handle as text, and looks up no owner", () => {
    const later = new HandleTable({ rng: seededRng(7) });
    const handle = later.resource(AUDIT_ROW);
    const f = { ...created(handle), state: "NEW" } as Finding;
    const made = new Set([f.fingerprint]);
    expect(whatSegments(f, made)).toContainEqual({ kind: "handle", handle });
    const carried = whatSegments(f, new Set());
    expect(carried).not.toContainEqual({ kind: "handle", handle });
    expect(carried).toContainEqual({ kind: "text", text: "AWS::IAM::Role (its name was not read)" });
    expect(JSON.stringify(carried)).not.toContain(handle);
    const items = digestItems({
      findings: [f],
      byEid: new Map(),
      handles: later,
      ranking: null,
      verdicts: null,
      repost: new Set(),
      made: new Set(),
    });
    expect(items[0]?.what).toEqual(carried);
    // The cited record carries an owner tag under this run's handles; a carried finding cites the earlier run's.
    const ref = "e/carried-role";
    const tagged = {
      untrusted: { "material.Tags[0].Key": later.string("owner"), "material.Tags[0].Value": later.string("ops-team") },
    };
    const byEid = new Map([[ref, tagged]]) as unknown as Parameters<typeof boardInputOf>[1];
    const open = {
      ...f,
      state: "PERSISTING",
      evidence: [{ ref, fields: [], ahash_at_eval: "a".repeat(64) }],
    } as Finding;
    const at = "2026-09-08T06:00:00.000Z";
    expect(boardInputOf([open], byEid, later, [], at, new Set([open.fingerprint])).open[0]?.owner_handle).toBeDefined();
    const item = (made: ReadonlySet<string>) =>
      digestItems({
        findings: [open],
        byEid,
        handles: later,
        ranking: null,
        verdicts: null,
        repost: new Set([open.fingerprint]),
        made,
      })[0];
    expect(item(new Set([open.fingerprint]))?.owner_handle).toBeDefined();
    expect(item(new Set())?.owner_handle).toBeUndefined();
    const board = boardInputOf([open], byEid, later, [], at, new Set());
    expect(board.open[0]?.what).toEqual(whatSegments(open, new Set()));
    expect(board.open[0]?.owner_handle).toBeUndefined();
  });
});

describe("what a carrying run makes", () => {
  it("leaves out the meta and behavioral findings the board keeps", () => {
    const of = (mode: Finding["mode"]) => ({ ...finding(), mode }) as Finding;
    const found = [of("log"), of("state"), of("meta"), of("behavioral")];
    expect(filedBy(found, true).map((f) => f.mode)).toEqual(["log", "state"]);
    expect(filedBy(found, false)).toHaveLength(4);
  });
});
