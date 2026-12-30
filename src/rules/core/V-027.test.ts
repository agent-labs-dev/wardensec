import { describe, expect, it } from "vitest";
import { type Finding, type KeyedHash, sha256Hex } from "../../model/index.js";
import { ACCOUNT, baseInput, healthyReceipts, OTHER_ACCOUNT, receipt } from "../__fixtures__/estate.js";
import { flowEgressRecord } from "../__fixtures__/flow.js";
import {
  bucketReadied,
  DATA_H,
  DEPLOYER_H,
  dataTrail,
  deleteObjects,
  dropEncryption,
  expireObjects,
  getObjects,
  minutesAgo,
  OPERATOR_H,
  objectDataRead,
  objectsHit,
  plainTrail,
  replicate,
  SENSITIVE_H,
  s3Call,
  sseCWrite,
  streamReceipts,
  suspendVersioning,
  TRAIL_BUCKET_H,
  V027_FIXTURES,
} from "../__fixtures__/V-027.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import type { RuleCtx } from "../types.js";
import { TITLES, V027 } from "./V-027.js";

const POLICY = { sensitive_buckets_h: [SENSITIVE_H] };
const h32 = (s: string): KeyedHash => sha256Hex(s).slice(0, 32);

function run(over: Partial<Input>): Finding[] {
  // The judged account's object data was read, unless a case says otherwise.
  const ctx = buildRuleCtx(
    RuleCtxInput.parse(baseInput({ policy: POLICY, event_families: objectDataRead(), ...over })),
  );
  const out = runEngine([V027], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

// Object events on an estate whose S3 data events were read: a logging trail selecting them, the stream OK.
const read = (events: Input["events"]): Finding[] =>
  run({ events, evidence: [dataTrail()], receipts: streamReceipts() });

const byCode = (fs: readonly Finding[], code: string): Finding[] => fs.filter((f) => f.facts.code === code);

describe("V-027 bucket readied for destruction or copied away", () => {
  it("one finding per (check, identity, scope, bucket), CRITICAL for a sensitive bucket", () => {
    const events = bucketReadied();
    const fs = run({ events });
    expect(fs.map((f) => f.facts.code).sort()).toEqual([
      "ENCRYPTION_REMOVED",
      "LIFECYCLE_EXPIRY",
      "REPLICATION_OUT",
      "REPLICATION_OUT",
      "VERSIONING_SUSPENDED",
    ]);
    const [v] = byCode(fs, "VERSIONING_SUSPENDED");
    expect(v?.title).toBe(TITLES.VERSIONING_SUSPENDED);
    expect(v?.severity.floor).toBe("high");
    expect(v?.facts).toMatchObject({ principal_h: OPERATOR_H, bucket_h: DATA_H, calls: 1, sensitive_bucket: false });
    expect(v?.evidence.map((c) => c.ref)).toEqual([events[0]?.tid]);
    expect(byCode(fs, "ENCRYPTION_REMOVED")[0]?.severity.floor).toBe("critical");
    expect(byCode(fs, "LIFECYCLE_EXPIRY")[0]?.facts.min_expiration_days).toBe(1);
  });

  it("replication: an outside account is CRITICAL; an unstated owner HIGH unless the caller is outside", () => {
    const fs = byCode(run({ events: bucketReadied() }), "REPLICATION_OUT");
    const out = fs.find((f) => f.facts.principal_h === OPERATOR_H);
    expect(out?.facts.destination).toBe("external");
    expect(out?.severity.floor).toBe("critical");
    const unstated = run({ events: [replicate(minutesAgo(5), null)] });
    expect(unstated[0]?.facts.destination).toBe("unstated");
    expect(unstated[0]?.severity.floor).toBe("high");
    const outsider = fs.find((f) => f.facts.principal_h !== OPERATOR_H);
    expect(outsider?.facts).toMatchObject({ destination: "unstated", outside_org: true });
    expect(outsider?.severity.floor).toBe("critical");
    expect(outsider?.exposure.external_principal).toBe(true);
  });

  it("replication: unknown when the organization was not read, HIGH for an allowlisted party, nothing in the org", () => {
    const failedOrgs = [
      ...healthyReceipts().filter((r) => r.collector !== "orgs"),
      receipt("orgs", { status: "FAILED", reason: "AccessDenied" }),
    ];
    const unknown = run({ events: [replicate(minutesAgo(5), OTHER_ACCOUNT)], receipts: failedOrgs });
    expect(unknown[0]?.facts.destination).toBe("unknown");
    expect(unknown[0]?.severity.floor).toBe("high");
    const known = run({
      events: [replicate(minutesAgo(5), OTHER_ACCOUNT)],
      policy: {
        ...POLICY,
        allowlists: { known_external_accounts: [{ id: OTHER_ACCOUNT, reason: "backup copy", expires: "2027-01-01" }] },
      },
    });
    expect(known[0]?.facts.destination).toBe("known_external");
    expect(known[0]?.severity.floor).toBe("high");
    expect(run({ events: [replicate(minutesAgo(5), ACCOUNT)] })).toEqual([]);
  });

  it("replication: external only when the shared reader saw the whole directory, unknown when the list was refused", () => {
    const orgs = receipt("orgs");
    const withOrgs = () => [...healthyReceipts().filter((r) => r.collector !== "orgs"), orgs];
    const destination = () =>
      run({ events: [replicate(minutesAgo(5), OTHER_ACCOUNT)], receipts: withOrgs() })[0]?.facts.destination;
    expect(destination()).toBe("external");
    orgs.errors = [{ api: "organizations:ListAccounts", code: "AccessDeniedException", count: 1 }];
    expect(destination()).toBe("unknown");
  });

  it("replication: classifies a non-hub event against its own account's organization read, not the hub's", () => {
    const outside = "999999999999";
    const ev = replicate(minutesAgo(5), outside, DATA_H, { account: OTHER_ACCOUNT });
    const fs = run({
      events: [ev],
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "orgs"),
        receipt("orgs", { status: "FAILED", reason: "AccessDenied", account: ACCOUNT, region: "global" }),
        receipt("orgs", { status: "OK", account: OTHER_ACCOUNT, region: "global" }),
        receipt("cloudtrail-events", { account: OTHER_ACCOUNT }),
      ],
    });
    expect(fs[0]?.facts.destination).toBe("external");
    expect(fs[0]?.severity.floor).toBe("critical");
  });

  it("lifecycle: a group past the citation cap still cites its latest call, the one that dates it", () => {
    const earlier = Array.from({ length: 30 }, (_, i) => expireObjects(minutesAgo(100 - i)));
    const latest = expireObjects(minutesAgo(5));
    const [f] = byCode(run({ events: [...earlier, latest] }), "LIFECYCLE_EXPIRY");
    expect(f?.facts.last_call_at).toBe(latest.time);
    expect(f?.evidence).toHaveLength(25);
    expect(f?.evidence.at(-1)?.ref).toBe(latest.tid);
    expect(f?.evidence[0]?.ref).toBe(earlier[0]?.tid);
  });

  it("lifecycle: the trail bucket is V-002's, a transition-only rule expires nothing, noncurrent expiry counts", () => {
    const trail = [plainTrail()];
    expect(
      byCode(run({ events: [expireObjects(minutesAgo(5), TRAIL_BUCKET_H)], evidence: trail }), "LIFECYCLE_EXPIRY"),
    ).toEqual([]);
    expect(
      run({ events: [s3Call("PutBucketLifecycle", minutesAgo(5), DATA_H, { request: { "lifecycle.rules": 2 } })] }),
    ).toEqual([]);
    const noncurrent = s3Call("PutBucketLifecycleConfiguration", minutesAgo(5), SENSITIVE_H, {
      request: { "lifecycle.rules": 1, "lifecycle.noncurrentExpirations": 1 },
    });
    const [f] = run({ events: [noncurrent] });
    expect(f?.facts.code).toBe("LIFECYCLE_EXPIRY");
    expect(f?.severity.floor).toBe("critical");
  });

  it("the deployer, AWS services acting for themselves, refused calls and versioning turned on are not judged", () => {
    expect(
      run({ events: [suspendVersioning(minutesAgo(5), DATA_H, { principal_h: DEPLOYER_H, is_deployer: true })] }),
    ).toEqual([]);
    expect(run({ events: [dropEncryption(minutesAgo(5), DATA_H, { type: "AWSService" })] })).toEqual([]);
    const linked = dropEncryption(minutesAgo(5));
    expect(run({ events: [{ ...linked, principal: { ...linked.principal, slr: true } }] })).toEqual([]);
    expect(run({ events: [dropEncryption(minutesAgo(5), DATA_H, { error_code: "AccessDenied" })] })).toEqual([]);
    const enabled = s3Call("PutBucketVersioning", minutesAgo(5), DATA_H, {
      request: { "versioning.status": "Enabled" },
    });
    expect(run({ events: [enabled] })).toEqual([]);
  });

  it("the root user is CRITICAL", () => {
    const [f] = run({ events: [suspendVersioning(minutesAgo(5), DATA_H, { type: "Root" })] });
    expect(f?.facts.by_root).toBe(true);
    expect(f?.severity.floor).toBe("critical");
  });
});

describe("V-027 object activity, read only where data events were read", () => {
  it("SSE-C writes, a delete burst and a read burst of a sensitive bucket", () => {
    const fs = read([...objectsHit(), ...getObjects(60, 1000)]);
    expect(fs.map((f) => f.facts.code).sort()).toEqual(["DELETE_BURST", "READ_BURST", "SSE_C_WRITE"]);
    expect(byCode(fs, "SSE_C_WRITE")[0]?.facts).toMatchObject({ objects: 2, calls: 2 });
    expect(byCode(fs, "DELETE_BURST")[0]?.facts).toMatchObject({ objects: 1300, calls: 2 });
    expect(byCode(fs, "READ_BURST")[0]?.facts).toMatchObject({ objects: 1000, sensitive_bucket: true });
    for (const f of fs) expect(f.severity.floor).toBe("high");
    expect(byCode(fs, "READ_BURST")[0]?.evidence).toHaveLength(25);
  });

  it("grades by the bucket and the count: sensitive buckets lower the delete threshold and raise the floor", () => {
    expect(read([deleteObjects(minutesAgo(5), 999)])).toEqual([]);
    expect(read([deleteObjects(minutesAgo(5), 99, SENSITIVE_H)])).toEqual([]);
    expect(read([deleteObjects(minutesAgo(5), 100, SENSITIVE_H)])[0]?.severity.floor).toBe("high");
    expect(read([deleteObjects(minutesAgo(5), 1000, SENSITIVE_H)])[0]?.severity.floor).toBe("critical");
    // Single-object deletes count one each; a DeleteObjects with no key count counts one.
    const singles = Array.from({ length: 100 }, (_, i) => s3Call("DeleteObject", minutesAgo(50 - i / 10), SENSITIVE_H));
    expect(read(singles)[0]?.facts.objects).toBe(100);
    expect(read([sseCWrite(minutesAgo(5), SENSITIVE_H)])[0]?.severity.floor).toBe("critical");
    expect(read([s3Call("PutObject", minutesAgo(5), DATA_H)])).toEqual([]);
    expect(read(getObjects(30, 1000, DATA_H))).toEqual([]);
    expect(read(getObjects(30, 1000, SENSITIVE_H, { in_org: false }))[0]?.severity.floor).toBe("critical");
  });

  it("holds the object checks UNOBSERVED, once per account, where no trail selects data events", () => {
    const fs = run({ events: objectsHit(), evidence: [plainTrail()], receipts: streamReceipts() });
    expect(fs).toHaveLength(1);
    const [u] = fs;
    expect(u?.state).toBe("UNOBSERVED");
    expect(u?.title).toBe(TITLES.DATA_UNREAD);
    expect(u?.facts).toMatchObject({ code: "DATA_UNREAD", reason: "no_data_events", trails: 1 });
    expect(u?.coverage_note).toContain("V-002");
    expect(u?.evidence).toHaveLength(1);
    expect(u?.facts.sensitive_buckets).toBe(1);
    // With no sensitive bucket named there is no V-002 row to point at and no standing row here.
    expect(run({ events: objectsHit(), evidence: [plainTrail()], receipts: streamReceipts(), policy: {} })).toEqual([]);
  });

  it("and where a trail selects them but no stream or lake read answered OK", () => {
    const noReader = run({ events: objectsHit(), evidence: [dataTrail()] });
    expect(noReader.map((f) => [f.facts.code, f.facts.reason, f.state])).toEqual([
      ["DATA_UNREAD", "not_read", "UNOBSERVED"],
    ]);
    const failed = [...healthyReceipts(), receipt("trail-stream", { status: "PARTIAL", reason: "Throttled" })];
    expect(run({ events: objectsHit(), evidence: [dataTrail()], receipts: failed })[0]?.facts.reason).toBe("not_read");
    // No trail at all: V-002 reports that; nothing here to cite.
    expect(run({ events: objectsHit() })).toEqual([]);
  });

  it("an OK reader proves nothing for an account its per-account view does not cover (review v1-14b)", () => {
    // A hub-scope lane receipt is OK, but the judged account's object_data was never drained: DATA_UNREAD holds.
    const hub = [
      ...healthyReceipts(),
      receipt("trail-stream", { account: OTHER_ACCOUNT }),
      receipt("cloudtrail-events", { account: OTHER_ACCOUNT }),
    ];
    const hubRun = { ...baseInput().run, hub_account: OTHER_ACCOUNT };
    const otherOnly = run({
      run: hubRun,
      events: objectsHit(),
      evidence: [dataTrail()],
      receipts: hub,
      event_families: objectDataRead([OTHER_ACCOUNT]),
    });
    expect(otherOnly.map((f) => f.facts.code)).toEqual(["DATA_UNREAD"]);
    // The same OK receipt counts once the judged account's own view says object_data drained.
    const covered = run({
      run: hubRun,
      events: objectsHit(),
      evidence: [dataTrail()],
      receipts: hub,
      event_families: objectDataRead([ACCOUNT]),
    });
    expect(covered.filter((f) => f.account === ACCOUNT).map((f) => f.facts.code)).not.toContain("DATA_UNREAD");
    expect(covered.find((f) => f.account === OTHER_ACCOUNT)?.facts.code).toBe("DATA_UNREAD");
    // No per-family view at all: nothing was proven read, and the check fails closed.
    const ctx = buildRuleCtx(
      RuleCtxInput.parse(
        baseInput({ policy: POLICY, events: objectsHit(), evidence: [dataTrail()], receipts: streamReceipts() }),
      ),
    );
    expect(ctx.coverage.eventFamilies).toBeUndefined();
    expect(runEngine([V027], ctx, "detect").findings.map((f) => f.facts.code)).toEqual(["DATA_UNREAD"]);
  });

  it("a reader whose per-family view did not drain object_data vouches for nothing", () => {
    const ctx = buildRuleCtx(
      RuleCtxInput.parse(
        baseInput({ policy: POLICY, events: objectsHit(), evidence: [dataTrail()], receipts: streamReceipts() }),
      ),
    );
    const coverage: RuleCtx["coverage"] = { ...ctx.coverage, eventFamilies: () => [] };
    const out = runEngine([V027], { ...ctx, coverage }, "detect");
    expect(out.findings.map((f) => f.facts.code)).toEqual(["DATA_UNREAD"]);
  });
});

describe("V-027 egress volume", () => {
  const egress = (evidence: Input["evidence"]): Finding[] => run({ evidence, receipts: streamReceipts() });

  it("an interface sending 1 GiB or more to unknown hosts; CRITICAL at 16 GiB", () => {
    const fs = egress([
      flowEgressRecord("batch", "unknown", { peers_count: 3, flows: 40, bytes: 2 ** 30 }),
      flowEgressRecord("etl", "unknown", { bytes: 16 * 2 ** 30 }),
    ]);
    expect(fs.map((f) => [f.facts.bytes_bucket, f.severity.floor]).sort()).toEqual([
      [30, "high"],
      [34, "critical"],
    ]);
    expect(fs.find((f) => f.facts.bytes_bucket === 30)?.facts).toMatchObject({
      code: "EGRESS_VOLUME",
      peer_class: "unknown",
      peers: 3,
      flows: 40,
    });
    expect(fs[0]?.title).toBe(TITLES.EGRESS_VOLUME);
  });

  it("never fires below 1 GiB or for the estate's own egress, AWS or a listed peer (V-017's)", () => {
    expect(
      egress([
        flowEgressRecord("web", "unknown", { bytes: 2 ** 30 - 1 }),
        flowEgressRecord("web", "aws_cloud", { bytes: 2 ** 36 }),
        flowEgressRecord("web", "org_egress", { bytes: 2 ** 36 }),
        flowEgressRecord("web", "known_bad", { bytes: 2 ** 36 }),
      ]),
    ).toEqual([]);
  });
});

describe("V-027 identity of a finding", () => {
  it("keys the fingerprint on check, identity, scope and bucket, never on the calls", () => {
    const a = run({ events: [suspendVersioning(minutesAgo(30))] });
    const b = run({ events: [suspendVersioning(minutesAgo(30)), suspendVersioning(minutesAgo(20))] });
    expect(a[0]?.fingerprint).toBe(b[0]?.fingerprint);
    expect(V027.fingerprint(b[0] as Finding)).toBe(b[0]?.fingerprint);
    const two = run({ events: [suspendVersioning(minutesAgo(30)), suspendVersioning(minutesAgo(20), SENSITIVE_H)] });
    expect(new Set(two.map((f) => f.fingerprint)).size).toBe(2);
    for (const f of [...read(objectsHit()), ...run({ events: [], evidence: [plainTrail()] })]) {
      expect(V027.fingerprint(f)).toBe(f.fingerprint);
    }
    const [e] = run({ evidence: [flowEgressRecord("etl", "unknown", { bytes: 2 ** 31 })], receipts: streamReceipts() });
    expect(V027.fingerprint(e as Finding)).toBe(e?.fingerprint);
  });

  it("never carries the bucket as a value: only its keyed hash and a display handle (I5)", () => {
    for (const f of [...run({ events: bucketReadied() }), ...read(objectsHit())]) {
      expect(JSON.stringify(f.facts)).not.toContain("res-4");
    }
  });
});

describe("V-027 contract", () => {
  it("is registered, matches its catalog row and declares a need for every check", () => {
    expect(RULES.map((r) => r.id)).toContain("V-027");
    expect(ruleContractViolations(V027)).toEqual([]);
    expect(catalogMismatches(V027, catalogEntry(loadCatalog(), "V-027"))).toEqual([]);
    expect(V027.needs).toEqual(
      expect.arrayContaining(["ev:bucket_impact", "ev:object_data", "flow.egress_peer", "cloudtrail.trail"]),
    );
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V027.fixtures.positive, ...V027.fixtures.negative, ...V027.fixtures.empty].sort();
    expect(V027_FIXTURES.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of V027_FIXTURES) {
      const loaded = loadRuleFixture(path);
      expect(loaded.name).toBe(fixture.name);
      expect(runFixture(V027, loaded).failures).toEqual([]);
    }
  });
});

describe("V-027 ordinary clean-up and ordinary traffic", () => {
  const batch = (m: number, bucket = DATA_H, over: Parameters<typeof s3Call>[3] = {}) =>
    s3Call("DeleteObjects", minutesAgo(m), bucket, over);

  it("adds a role's uncounted batch deletes up across its sessions, and needs only one where it matters", () => {
    const role = h32("role/worker");
    const session = (m: number) =>
      batch(m, DATA_H, { principal_h: h32(`session/${m}`), type: "AssumedRole", session_issuer_h: role });
    expect(read([session(30), session(20)])).toEqual([]);
    const [burst, ...rest] = read([session(30), session(20), session(10)]);
    expect(rest).toEqual([]);
    expect(burst?.facts).toMatchObject({ code: "DELETE_BURST", principal_h: role, bulk_delete_calls: 3 });
    expect(burst?.severity.floor).toBe("high");
    expect(V027.fingerprint(burst as Finding)).toBe(burst?.fingerprint);
    expect(read([batch(5, SENSITIVE_H)])[0]?.severity.floor).toBe("high");
    expect(read([batch(5, DATA_H, { ip_class: "tor_exit" })])[0]?.severity.floor).toBe("high");
    expect(read([batch(5, DATA_H, { type: "Root" })])[0]?.severity.floor).toBe("critical");
    const { bucketName_h: _, ...unnamed } = batch(5).request;
    expect(read([{ ...batch(5), request: unnamed }])[0]?.severity.floor).toBe("high");
  });

  it("files nothing for one expiration past thirty days, and the row for a short or uncounted one", () => {
    const expiry = (days: number, over: Parameters<typeof expireObjects>[3] = {}, bucket = DATA_H) =>
      byCode(run({ events: [expireObjects(minutesAgo(5), bucket, days, over)] }), "LIFECYCLE_EXPIRY")[0]?.severity
        .floor;
    expect(expiry(90)).toBeUndefined();
    expect(expiry(31)).toBeUndefined();
    for (const days of [1, 14, 30]) expect(expiry(days), String(days)).toBe("high");
    expect(expiry(90, { request: { "lifecycle.noncurrentExpirations": 1 } })).toBe("high");
    expect(expiry(90, { request: { "lifecycle.expirations": 2 } })).toBe("high");
    // A date in place of a day count.
    const dated = s3Call("PutBucketLifecycle", minutesAgo(5), DATA_H, {
      request: { "lifecycle.rules": 1, "lifecycle.expirations": 1 },
    });
    expect(byCode(run({ events: [dated] }), "LIFECYCLE_EXPIRY")[0]?.severity.floor).toBe("high");
    expect(expiry(90, {}, SENSITIVE_H)).toBe("critical");
    expect(expiry(90, { ip_class: "known_bad" })).toBe("high");
    expect(expiry(90, { type: "Root" })).toBe("critical");
  });

  it("adds a session's single and uncounted deletes together, and a role's batches up over buckets", () => {
    const by = { principal_h: h32("session/a"), type: "AssumedRole" as const, session_issuer_h: h32("role/worker") };
    const singles = Array.from({ length: 999 }, (_, i) => s3Call("DeleteObject", minutesAgo(50 - i / 100), DATA_H, by));
    // 999 single deletes and two batches of at least one object are over a thousand.
    expect(read([...singles, batch(5, DATA_H, by), batch(4, DATA_H, by)])[0]?.severity.floor).toBe("high");
    expect(read([...singles.slice(1), batch(5, DATA_H, by)])).toEqual([]);
    const buckets = ["one", "two", "three"].map((b) => h32(`bucket/${b}`));
    expect(read(buckets.slice(0, 2).map((b) => batch(5, b, by)))).toEqual([]);
    expect(
      read(buckets.map((b) => batch(5, b, by)))
        .map((f) => f.facts.bucket_h)
        .sort(),
    ).toEqual([...buckets].sort());
  });

  it("adds up the federated sessions one user names, and names each session of a row", () => {
    const user = h32("user/ci");
    const named = (n: number) => {
      const e = batch(10 + n, DATA_H, { type: "FederatedUser", principal_h: h32(`fed/${n}`), session_issuer_h: user });
      return { ...e, principal: { ...e.principal, handle: `user-${70 + n}` } };
    };
    const [row, ...rest] = read([named(1), named(2), named(3)]);
    expect(rest).toEqual([]);
    expect(row?.facts.principal_h).toBe(user);
    expect(row?.resources.map((r) => r.handle)).toEqual(expect.arrayContaining(["user-71", "user-72", "user-73"]));
  });

  it("excuses nothing for a caller whose organization was not read", () => {
    const unread = (e: ReturnType<typeof batch>) => ({
      ...e,
      principal: { ...e.principal, account: OTHER_ACCOUNT, in_org: false, org_membership_unknown: true as const },
    });
    expect(read([unread(batch(5))])[0]?.severity.floor).toBe("high");
    const [expiry] = run({ events: [unread(expireObjects(minutesAgo(5), DATA_H, 90))] });
    expect(expiry?.severity.floor).toBe("high");
  });
});
