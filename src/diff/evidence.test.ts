import { describe, expect, it } from "vitest";
import { ACCOUNT, event } from "../model/__fixtures__/samples.js";
import { ChangeRecord, CollectorReceipt, ControlResult, type EventRecord, type JsonValue } from "../model/index.js";
import { keyedHasher } from "../normalise/__fixtures__/ctx.js";
import { withRekey } from "../normalise/handles.js";
import { fnd, rcpt, rec } from "./__fixtures__/records.js";
import { applyMassGone, type C4Result, changedPaths, diffEvidence } from "./evidence.js";

const iamOk = rcpt({ collector: "iam", region: "global", status: "OK" });
const ec2Ok = rcpt({ collector: "ec2", region: "us-west-2", status: "OK" });

describe("diffEvidence", () => {
  it("classifies NEW, GONE, CHANGED and unchanged by eid and material ahash", () => {
    const a = rec("iam.user", "A", { PasswordEnabled: true });
    const b = rec("iam.user", "B", { PasswordEnabled: true, Keys: 1 });
    const c = rec("iam.user", "C", { PasswordEnabled: false });
    const b2 = rec("iam.user", "B", { PasswordEnabled: false, Keys: 1 });
    const d = rec("iam.user", "D", { PasswordEnabled: true });
    const diff = diffEvidence({ current: [a, b2, d], baseline: [a, b, c], receipts: [iamOk] });
    expect(diff.counts).toEqual({ new: 1, gone: 1, changed: 1, rotated: 0, unchanged: 1, unobserved: 0 });
    expect(diff.byEid.get(d.eid)).toEqual({ eid: d.eid, kind: "NEW", changed_paths: [] });
    expect(diff.byEid.get(c.eid)).toEqual({ eid: c.eid, kind: "GONE", changed_paths: [] });
    const changed = diff.byEid.get(b.eid);
    expect(changed?.kind).toBe("CHANGED");
    expect(changed?.changed_paths.map((p) => p.path)).toEqual(["material.PasswordEnabled"]);
    expect(changed?.reason).toBeUndefined();
    for (const ch of diff.changes) expect(ChangeRecord.safeParse(ch).success).toBe(true);
    expect(diff.byEid.has(a.eid)).toBe(false);
    expect(Object.keys(diff.index).sort()).toEqual([a.eid, b2.eid, d.eid].sort());
    expect(diff.unobserved.size).toBe(0);
  });

  it("a last-used tick (volatile) is not a change; a rename (untrusted) is not a change", () => {
    const before = rec(
      "iam.user",
      "A",
      { PasswordEnabled: true },
      { volatile: { PasswordLastUsed: "2026-09-07T00:00:00Z" } },
    );
    const after = rec(
      "iam.user",
      "A",
      { PasswordEnabled: true },
      { volatile: { PasswordLastUsed: "2026-09-08T05:00:00Z" } },
    );
    const renamed = { ...after, untrusted: { "material.UserName": "STR#0042" } };
    const diff = diffEvidence({ current: [renamed], baseline: [before], receipts: [iamOk] });
    expect(diff.counts.changed).toBe(0);
    expect(diff.counts.unchanged).toBe(1);
    expect(diff.changes).toEqual([]);
    expect(diff.index[after.eid]?.vhash).not.toBe(before.vhash);
  });

  it("an added, removed or moved fingerprint is a material change with path-level hashes", () => {
    const fp = { "material.Env[0].value": { detector: "aws_access_key_id" as const, hmac: "a".repeat(32) } };
    const fp2 = { "material.Env[0].value": { detector: "aws_access_key_id" as const, hmac: "b".repeat(32) } };
    const before = rec(
      "k8s.pod",
      "prod/api",
      { Env: [{ name_h: "c".repeat(32) }] },
      { fingerprints: fp, region: "us-west-2", cluster: "ref" },
    );
    const after = rec(
      "k8s.pod",
      "prod/api",
      { Env: [{ name_h: "c".repeat(32) }] },
      { fingerprints: fp2, region: "us-west-2", cluster: "ref" },
    );
    const { real, rotated } = changedPaths(before, after);
    expect(rotated).toEqual([]);
    expect(real.map((p) => p.path)).toEqual(["fingerprints.material.Env[0].value.hmac"]);
    expect(real[0]?.from_hash).not.toBe(real[0]?.to_hash);
    const gone = changedPaths(after, { ...after, fingerprints: {}, ahash: "0".repeat(64) });
    expect(gone.real.map((p) => p.path)).toEqual([
      "fingerprints",
      "fingerprints.material.Env[0].value.detector",
      "fingerprints.material.Env[0].value.hmac",
    ]);
  });

  it("a record past the leaf-diff byte floor is compared as one leaf", () => {
    const big = (fill: string) => ({
      Versions: Array.from({ length: 2000 }, (_, i) => ({ Id: `v${i}`, Doc: fill.repeat(700) })),
    });
    const before = rec("iam.policy", "p-big", big("a"), { region: "global" });
    const after = rec("iam.policy", "p-big", big("b"), { region: "global" });
    const { real, rotated } = changedPaths(before, after);
    expect(rotated).toEqual([]);
    expect(real.map((p) => p.path)).toEqual(["material"]);
    expect(real[0]?.from_hash).not.toBe(real[0]?.to_hash);
    // Fingerprints are still compared leaf by leaf, and an unchanged material past the floor is no material path.
    const fp = { "material.Doc": { detector: "aws_secret_key" as const, hmac: "a".repeat(64) } };
    const fp2 = { "material.Doc": { detector: "aws_secret_key" as const, hmac: "b".repeat(64) } };
    const same = rec("iam.policy", "p-big", big("a"), { region: "global", fingerprints: fp });
    const sameFp2 = rec("iam.policy", "p-big", big("a"), { region: "global", fingerprints: fp2 });
    const onlyFp = changedPaths(same, sameFp2);
    expect(onlyFp.real.map((p) => p.path)).toEqual(["fingerprints.material.Doc.hmac"]);
  });

  it("a missing or non-OK receipt makes a vanished record unobserved, never GONE (I1)", () => {
    const c = rec("iam.user", "C", { PasswordEnabled: false });
    const partial = rcpt({
      collector: "iam",
      region: "global",
      status: "PARTIAL",
      reason: "Throttled",
      next_token_exhausted: false,
    });
    for (const receipts of [[], [partial], [ec2Ok]]) {
      const diff = diffEvidence({ current: [], baseline: [c], receipts });
      expect(diff.changes).toEqual([]);
      expect(diff.unobserved.has(c.eid)).toBe(true);
      expect(diff.counts).toMatchObject({ gone: 0, unobserved: 1 });
    }
  });

  // A key whose policy refuses the read is declared on an OK receipt. Its record is not GONE — nothing was
  // deleted, nothing was seen — and its grants go with it; the key beside it that really went away is GONE.
  it("a declared gap's members are unobserved, never GONE, on an OK receipt; their neighbours still go GONE", () => {
    const region = "us-west-2";
    const k1 = rec("kms.key", "K1", { KeyState: "Enabled" }, { region });
    const k2 = rec("kms.key", "K2", { KeyState: "Enabled" }, { region });
    const k3 = rec("kms.key", "K3", { KeyState: "Enabled" }, { region });
    const grant = rec("kms.grant", "G2", { KeyId_h: k2.resource.stable_id_h }, { region });
    const alias = rec("kms.alias", "alias/two", { TargetKeyId_h: k2.resource.stable_id_h }, { region });
    const gap = {
      code: "KeyPolicyRefusedRead",
      subject: "keys",
      counted: 1,
      total: 3,
      members_hash: "c".repeat(64),
      members: [k2.resource.stable_id_h],
    };
    const kmsOk = rcpt({ collector: "kms", region, status: "OK", declared: [gap] });
    // refused this run, deleted, the alias still listed (ListAliases is region-wide, not per key).
    const diff = diffEvidence({ current: [k1, alias], baseline: [k1, k2, k3, grant, alias], receipts: [kmsOk] });
    expect(diff.unobserved).toEqual(new Set([k2.eid, grant.eid]));
    expect(diff.byEid.get(k3.eid)?.kind).toBe("GONE");
    expect(diff.counts).toMatchObject({ gone: 1, unobserved: 2, unchanged: 2 });
    // The unread key is not a disappearance for to weigh.
    expect(diff.c4.find((c) => c.kind === "kms.key")?.result.observed).toMatchObject({ gone_items: 1 });
    expect(diff.c4.find((c) => c.kind === "kms.grant")?.result.observed).toMatchObject({ gone_items: 0 });

    // No members and the whole subject unread: every key and grant in the scope is held (fail closed).
    const { members: _dropped, ...byCount } = gap;
    const held = diffEvidence({
      current: [k1, alias],
      baseline: [k1, k2, k3, grant, alias],
      receipts: [rcpt({ ...kmsOk, declared: [{ ...byCount, counted: 3, total: 3 }] })],
    });
    expect(held.unobserved).toEqual(new Set([k2.eid, k3.eid, grant.eid]));
    expect(held.counts).toMatchObject({ gone: 0, unobserved: 3 });
    // No members and only part of the subject unread is a shape the builder refuses; read back from an older
    // manifest it holds nothing rather than freezing the kind by count alone.
    const partial = diffEvidence({
      current: [k1, alias],
      baseline: [k1, k2, k3, grant, alias],
      receipts: [rcpt({ ...kmsOk, declared: [byCount] })],
    });
    expect(partial.unobserved).toEqual(new Set());
    expect(partial.counts).toMatchObject({ gone: 3, unobserved: 0 });

    // An unmapped subject holds every kind of the collector in the scope; a gap in another scope holds nothing.
    // The mapping is keyed by collector too: `keys` on another collector's receipt is unmapped there, and holds
    // that collector's kinds, never kms's.
    const unmapped = diffEvidence({
      current: [k1],
      baseline: [k1, k3, alias],
      receipts: [rcpt({ ...kmsOk, declared: [{ ...gap, subject: "unknown_subject" }] })],
    });
    expect(unmapped.unobserved).toEqual(new Set([k3.eid, alias.eid]));
    const bucket = rec("s3.bucket", "logs", { Name: "logs" }, { region });
    const foreign = diffEvidence({
      current: [k1],
      baseline: [k1, k3, bucket],
      receipts: [
        rcpt({ collector: "kms", region, status: "OK" }),
        rcpt({ collector: "s3", region, status: "OK", declared: [gap] }),
      ],
    });
    expect(foreign.unobserved).toEqual(new Set([bucket.eid]));
    expect(foreign.byEid.get(k3.eid)?.kind).toBe("GONE");
    const elsewhere = diffEvidence({
      current: [k1],
      baseline: [k1, k2],
      receipts: [rcpt({ collector: "kms", region, status: "OK" }), rcpt({ ...kmsOk, region: "eu-west-1" })],
    });
    expect(elsewhere.byEid.get(k2.eid)?.kind).toBe("GONE");
  });

  it("C4: a mass disappearance with no deletion events fails the control and holds the records", () => {
    const baseline = Array.from({ length: 10 }, (_, i) =>
      rec("ec2.instance", `i-${i}`, { State: "running" }, { region: "us-west-2" }),
    );
    const current = baseline.slice(0, 2);
    const held = diffEvidence({ current, baseline, receipts: [ec2Ok] });
    expect(held.c4).toHaveLength(1);
    const c4 = held.c4[0]?.result as ControlResult;
    expect(ControlResult.safeParse(c4).success).toBe(true);
    expect(c4).toMatchObject({
      control_id: "C4",
      scope: { account: ACCOUNT, region: "us-west-2" },
      status: "FAIL",
      observed: {
        kind: "ec2.instance",
        baseline_items: 10,
        gone_items: 8,
        threshold: 3,
        deletion_events: 0,
        agreed_with_baseline: false,
      },
    });
    expect(held.massGone).toEqual([{ kind: "ec2.instance", collector: "ec2", account: ACCOUNT, region: "us-west-2" }]);
    expect(held.counts).toMatchObject({ gone: 0, unobserved: 8 });
    expect(held.unobserved.size).toBe(8);

    // Matching deletion events explain it: PASS and GONE.
    const terminate: EventRecord = {
      ...event(),
      event_source: "ec2.amazonaws.com",
      event_name: "TerminateInstances",
      region: "us-west-2",
    };
    const explained = diffEvidence({ current, baseline, receipts: [ec2Ok], events: [terminate] });
    expect(explained.c4[0]?.result.status).toBe("PASS");
    expect(explained.counts).toMatchObject({ gone: 8, unobserved: 0 });
    // A denied deletion explains nothing.
    const denied = diffEvidence({
      current,
      baseline,
      receipts: [ec2Ok],
      events: [{ ...terminate, error_code: "AccessDenied" }],
    });
    expect(denied.c4[0]?.result.status).toBe("FAIL");
    // A deletion in another service explains nothing.
    const other = diffEvidence({
      current,
      baseline,
      receipts: [ec2Ok],
      events: [{ ...terminate, event_source: "rds.amazonaws.com", event_name: "DeleteDBInstance" }],
    });
    expect(other.c4[0]?.result.status).toBe("FAIL");
  });

  it("C4: a second run that agrees releases the hold; under the threshold nothing is held; NA without a receipt", () => {
    const baseline = Array.from({ length: 10 }, (_, i) =>
      rec("ec2.instance", `i-${i}`, { State: "running" }, { region: "us-west-2" }),
    );
    const priorFail: ControlResult = {
      control_id: "C4",
      scope: { account: ACCOUNT, region: "us-west-2" },
      status: "FAIL",
      observed: { kind: "ec2.instance", baseline_items: 10, gone_items: 8 },
      expected: {},
    };
    const agreed = diffEvidence({
      current: baseline.slice(0, 2),
      baseline,
      receipts: [ec2Ok],
      baselineReceipts: [rcpt({ ...ec2Ok, controls: [priorFail] })],
    });
    expect(agreed.c4[0]?.result).toMatchObject({ status: "PASS", observed: { agreed_with_baseline: true } });
    expect(agreed.counts).toMatchObject({ gone: 8, unobserved: 0 });

    const under = diffEvidence({ current: baseline.slice(3), baseline, receipts: [ec2Ok] });
    expect(under.c4[0]?.result).toMatchObject({ status: "PASS", observed: { gone_items: 3, threshold: 3 } });
    expect(under.counts.gone).toBe(3);

    const na = diffEvidence({ current: [], baseline, receipts: [] });
    expect(na.c4[0]?.result).toMatchObject({ status: "NA", observed: { reason: "receipt_not_ok" } });
    expect(na.counts.unobserved).toBe(10);
    // A scope the baseline never held, unread today: the same reason token on its NA verdict.
    const elsewhere = rec("ec2.instance", "i-new", { State: "running" }, { region: "eu-west-1" });
    const fresh = diffEvidence({ current: [...baseline, elsewhere], baseline, receipts: [ec2Ok] });
    expect(fresh.c4.find((c) => c.region === "eu-west-1")?.result).toMatchObject({
      status: "NA",
      observed: { reason: "receipt_not_ok" },
    });
    // In-cluster kinds have no CloudTrail deletion trace: the fraction test alone decides.
    const pods = Array.from({ length: 10 }, (_, i) =>
      rec("k8s.pod", `ns/p-${i}`, { phase: "Running" }, { region: "us-west-2", cluster: "ref" }),
    );
    const k8s = diffEvidence({
      current: [],
      baseline: pods,
      receipts: [rcpt({ collector: "k8s", cluster: "ref", status: "OK" })],
    });
    expect(k8s.c4[0]?.result).toMatchObject({ status: "FAIL", scope: { account: ACCOUNT, cluster: "ref" } });
    // The audit stream is the deletion trace: completed deletes of the kind's resources, or of a namespace, in
    // that cluster explain the disappearance; the same rows in another cluster explain nothing.
    const deleted = (cluster: string, resource: string) =>
      rec(
        "eksaudit.delete",
        `admin|delete||${resource}|||allow|200`,
        { verb: "delete", resource, decision: "allow", code: 200 },
        { region: "us-west-2", cluster, volatile: { count: 3 } },
      );
    const explained = diffEvidence({
      current: [deleted("ref", "namespaces")],
      baseline: pods,
      receipts: [rcpt({ collector: "k8s", cluster: "ref", status: "OK" })],
    });
    expect(explained.c4.find((c) => c.kind === "k8s.pod")?.result).toMatchObject({
      status: "PASS",
      observed: { gone_items: 10, deletion_events: 3 },
    });
    const elsewhereDeleted = diffEvidence({
      current: [deleted("other", "pods")],
      baseline: pods,
      receipts: [rcpt({ collector: "k8s", cluster: "ref", status: "OK" })],
    });
    expect(elsewhereDeleted.c4.find((c) => c.kind === "k8s.pod")?.result).toMatchObject({
      status: "FAIL",
      observed: { deletion_events: 0 },
    });
  });

  // The eks-audit aggregates are what happened in a window: yesterday's tuples missing today are a quiet day. They are
  // GONE like anything else, and neither weighs nor holds them.
  it("C4 does not weigh activity kinds: a day's churn in the audit rows is never a mass disappearance", () => {
    const rows = Array.from({ length: 40 }, (_, i) =>
      rec(
        "eksaudit.sensitive_verb",
        `sa-${i}|get||secrets|||allow|200`,
        { verb: "get", resource: "secrets" },
        {
          region: "us-west-2",
          cluster: "ref",
          volatile: { count: 1 },
        },
      ),
    );
    const diff = diffEvidence({
      current: rows.slice(0, 2),
      baseline: rows,
      receipts: [rcpt({ collector: "eks-audit", cluster: "ref", status: "OK" })],
    });
    expect(diff.c4.filter((c) => c.kind === "eksaudit.sensitive_verb")).toEqual([]);
    expect(diff.massGone).toEqual([]);
    expect(diff.counts.gone).toBe(38);
    expect(diff.unobserved.size).toBe(0);
  });

  it("a PARTIAL baseline contributes only scopes whose receipts were OK", () => {
    const a = rec("iam.user", "A", { PasswordEnabled: true });
    const x = rec("ec2.instance", "i-1", { State: "running" }, { region: "us-west-2" });
    const diff = diffEvidence({
      current: [a, x],
      baseline: [a, x],
      receipts: [iamOk, ec2Ok],
      baselineReceipts: [
        iamOk,
        rcpt({ ...ec2Ok, status: "PARTIAL", reason: "PaginationIncomplete", next_token_exhausted: false }),
      ],
    });
    expect(diff.counts).toMatchObject({ new: 1, unchanged: 1 });
    expect(diff.byEid.get(x.eid)?.kind).toBe("NEW");
  });

  it("holds the Inspector status against the run before with no collector receipt, and never calls it gone", () => {
    const region = { region: "us-west-2" };
    const before = rec("insp.status", "status", { ec2: "ENABLED" }, region);
    const after = rec("insp.status", "status", { ec2: "DISABLED" }, region);
    const receipts = [iamOk, ec2Ok];
    const changed = diffEvidence({ current: [after], baseline: [before], receipts, baselineReceipts: receipts });
    expect(changed.byEid.get(after.eid)).toMatchObject({
      kind: "CHANGED",
      changed_paths: [expect.objectContaining({ path: "material.ec2" })],
    });
    const missing = diffEvidence({ current: [], baseline: [before], receipts, baselineReceipts: receipts });
    expect(missing.counts.gone).toBe(0);
  });

  it("a fingerprint-key rotation is churn, not change: reason fingerprint_key_rotated; a real change alongside wins", () => {
    const oldKey = keyedHasher("old");
    const newKey = keyedHasher("new");
    const { keyed, rekey } = withRekey(newKey, oldKey);
    const arn = `arn:aws:iam::${ACCOUNT}:policy/custom`;
    const before = rec("iam.user", "A", {
      PolicyArn_h: oldKey(arn),
      Resource: [`wild:${oldKey("arn:aws:s3:::b/*")}`],
      Enabled: true,
    });
    const after = rec("iam.user", "A", {
      PolicyArn_h: keyed(arn),
      Resource: [`wild:${keyed("arn:aws:s3:::b/*")}`],
      Enabled: true,
    });
    const rotatedOnly = diffEvidence({ current: [after], baseline: [before], receipts: [iamOk], rekey });
    expect(rotatedOnly.counts).toMatchObject({ rotated: 1, changed: 0 });
    expect(rotatedOnly.byEid.get(after.eid)).toMatchObject({ kind: "CHANGED", reason: "fingerprint_key_rotated" });
    expect(rotatedOnly.byEid.get(after.eid)?.changed_paths.map((p) => p.path)).toEqual([
      "material.PolicyArn_h",
      "material.Resource[0]",
    ]);
    // Without the map the same diff is a real change.
    const unmapped = diffEvidence({ current: [after], baseline: [before], receipts: [iamOk] });
    expect(unmapped.counts).toMatchObject({ rotated: 0, changed: 1 });
    // A genuine change during the rotation run keeps only the genuine paths and no reason.
    const mixed = rec("iam.user", "A", {
      PolicyArn_h: keyed(arn),
      Resource: [`wild:${keyed("arn:aws:s3:::b/*")}`],
      Enabled: false,
    });
    const both = diffEvidence({ current: [mixed], baseline: [before], receipts: [iamOk], rekey });
    expect(both.byEid.get(mixed.eid)).toEqual({
      eid: mixed.eid,
      kind: "CHANGED",
      changed_paths: [expect.objectContaining({ path: "material.Enabled" })],
    });
  });

  it("ignores canary records and duplicate eids", () => {
    const canary = rec("canary", "canary-1", { seeded: true });
    const a = rec("iam.user", "A", { PasswordEnabled: true });
    const diff = diffEvidence({ current: [canary, a, a], baseline: [canary], receipts: [iamOk] });
    expect(diff.counts).toMatchObject({ new: 1, gone: 0 });
    // No baseline record at all: the vacuous BOOTSTRAP PASS and nothing else.
    expect(diff.c4).toHaveLength(1);
    expect(diff.c4[0]?.result).toMatchObject({ control_id: "C4", status: "PASS", observed: { reason: "bootstrap" } });
  });

  it("C4 counts only the records this run could have seen: a mostly-unread kind cannot hide a mass disappearance", () => {
    const region = "us-west-2";
    const keys = Array.from({ length: 100 }, (_, i) => rec("kms.key", `K${i}`, { KeyState: "Enabled" }, { region }));
    const unread = keys.slice(0, 95);
    const gap = {
      code: "KeyPolicyRefusedRead",
      subject: "keys",
      counted: 95,
      total: 100,
      members_hash: "c".repeat(64),
      members: unread.map((k) => k.resource.stable_id_h),
    };
    const kmsOk = rcpt({ collector: "kms", region, status: "OK", declared: [gap] });
    // 95 keys held unread, the 5 readable ones all gone: on the full count the threshold is 5 and 5 > 5 fails to
    // trip; on the 5 observable it is the floor of 3.
    const diff = diffEvidence({ current: [], baseline: keys, receipts: [kmsOk] });
    const c4 = diff.c4.find((c) => c.kind === "kms.key")?.result;
    expect(c4).toMatchObject({
      status: "FAIL",
      observed: { baseline_items: 5, unread_items: 95, gone_items: 5, threshold: 3 },
      expected: { max_gone_items: 3 },
    });
    expect(diff.counts).toMatchObject({ gone: 0, unobserved: 100 });
  });

  // GuardDuty lists only findings updated in the last 24 h (LISTING_WINDOWS): one last updated before that left
  // the listing by construction. Dev read 7 of 34 such findings as SUSPECT_ZERO(MassGone).
  describe("C4 over a windowed listing", () => {
    const region = "us-west-2";
    const NOW = Date.parse("2026-10-01T06:00:00.000Z");
    const gdOk = rcpt({ collector: "guardduty", region, status: "OK" });
    const hoursAgo = (h: number): string => new Date(NOW - h * 3_600_000).toISOString();
    const findings = (absentUpdated: string) =>
      Array.from({ length: 26 }, (_, i) =>
        rec(
          "guardduty.finding",
          `finding-${i}`,
          { CreatedAt: hoursAgo(30) },
          { region, volatile: { Service: { Count: 1 }, UpdatedAt: i < 7 ? absentUpdated : hoursAgo(1) } },
        ),
      );

    it("a finding last updated before the window is expired: GONE, and never weighed", () => {
      const baseline = findings(hoursAgo(26));
      const diff = diffEvidence({ current: baseline.slice(7), baseline, receipts: [gdOk], now: NOW });
      expect(diff.c4[0]?.result).toMatchObject({
        status: "PASS",
        observed: { kind: "guardduty.finding", baseline_items: 19, gone_items: 0, expired_items: 7 },
      });
      expect(diff.massGone).toEqual([]);
      expect(diff.counts).toMatchObject({ gone: 7, unobserved: 0 });
      for (const r of baseline.slice(0, 7)) expect(diff.byEid.get(r.eid)?.kind).toBe("GONE");
      expect(applyMassGone([gdOk], diff)[0]?.status).toBe("OK");
    });

    it("a finding updated inside the window that vanished is gone, and a mass of them still fails", () => {
      const baseline = findings(hoursAgo(2));
      const diff = diffEvidence({ current: baseline.slice(7), baseline, receipts: [gdOk], now: NOW });
      expect(diff.c4[0]?.result).toMatchObject({
        status: "FAIL",
        observed: { baseline_items: 26, gone_items: 7, expired_items: 0 },
      });
      expect(diff.counts).toMatchObject({ gone: 0, unobserved: 7 });
      expect(applyMassGone([gdOk], diff)[0]).toMatchObject({ status: "SUSPECT_ZERO", reason: "MassGone" });
    });

    it("does not age open severe findings out of C4, even when their last update was 14 days ago", () => {
      const baseline = findings(hoursAgo(14 * 24)).map((r) => ({
        ...r,
        material: { ...r.material, Severity: 9, Service: { Archived: false } },
      }));
      const diff = diffEvidence({ current: baseline.slice(7), baseline, receipts: [gdOk], now: NOW });
      expect(diff.c4[0]?.result).toMatchObject({
        status: "FAIL",
        observed: { baseline_items: 26, gone_items: 7, expired_items: 0 },
      });
      expect(diff.counts).toMatchObject({ gone: 0, unobserved: 7 });
      expect(applyMassGone([gdOk], diff)[0]).toMatchObject({ status: "SUSPECT_ZERO", reason: "MassGone" });
    });

    it.each(["PARTIAL", "FAILED"] as const)(
      "holds absent old open severe findings unobserved after a %s read",
      (status) => {
        const baseline = findings(hoursAgo(14 * 24)).map((r) => ({
          ...r,
          material: { ...r.material, Severity: 8, Service: { Archived: false } },
        }));
        const receipt = rcpt({ collector: "guardduty", region, status, reason: "ReadFailed" });
        const diff = diffEvidence({ current: [], baseline, receipts: [receipt], now: NOW });
        expect(diff.c4[0]?.result).toMatchObject({
          status: "NA",
          observed: { gone_items: 26, expired_items: 0 },
        });
        expect(diff.counts).toMatchObject({ gone: 0, unobserved: 26 });
        expect(diff.changes).toEqual([]);
        for (const r of baseline) expect(diff.unobserved.has(r.eid)).toBe(true);
      },
    );

    it("without the run's clock nothing expires", () => {
      const baseline = findings(hoursAgo(26));
      const diff = diffEvidence({ current: baseline.slice(7), baseline, receipts: [gdOk] });
      expect(diff.c4[0]?.result).toMatchObject({ status: "FAIL", observed: { gone_items: 7, expired_items: 0 } });
    });

    it("a finding with no readable UpdatedAt is never expired: C4 weighs it", () => {
      // The collector's schema makes UpdatedAt optional. Unknown age fails safe: the record is gone and weighed.
      for (const updated of [undefined, "not-a-date"]) {
        const baseline = Array.from({ length: 26 }, (_, i) =>
          rec(
            "guardduty.finding",
            `finding-${i}`,
            { CreatedAt: hoursAgo(30) },
            {
              region,
              volatile: {
                Service: { Count: 1 },
                ...(i >= 7 ? { UpdatedAt: hoursAgo(1) } : updated === undefined ? {} : { UpdatedAt: updated }),
              },
            },
          ),
        );
        const diff = diffEvidence({ current: baseline.slice(7), baseline, receipts: [gdOk], now: NOW });
        expect(diff.c4[0]?.result, String(updated)).toMatchObject({
          status: "FAIL",
          observed: { baseline_items: 26, gone_items: 7, expired_items: 0 },
        });
        expect(applyMassGone([gdOk], diff)[0]).toMatchObject({ status: "SUSPECT_ZERO", reason: "MassGone" });
      }
    });

    it("a kind with no window is unaffected by the clock", () => {
      const baseline = Array.from({ length: 10 }, (_, i) =>
        rec("ec2.instance", `i-${i}`, { State: "running" }, { region, volatile: { UpdatedAt: hoursAgo(48) } }),
      );
      const diff = diffEvidence({ current: baseline.slice(0, 2), baseline, receipts: [ec2Ok], now: NOW });
      expect(diff.c4[0]?.result).toMatchObject({ status: "FAIL", observed: { gone_items: 8, expired_items: 0 } });
    });
  });

  it("C4 on BOOTSTRAP is exactly one vacuous hub/global PASS; later runs carry a verdict for every observed scope", () => {
    const a = rec("iam.user", "A", { PasswordEnabled: true });
    const boot = diffEvidence({ current: [a], baseline: [], receipts: [iamOk], hubAccount: ACCOUNT });
    expect(boot.c4).toHaveLength(1);
    expect(boot.c4[0]).toMatchObject({
      collector: null,
      account: ACCOUNT,
      region: "global",
      result: { control_id: "C4", scope: { account: ACCOUNT, region: "global" }, status: "PASS" },
    });
    // A current (kind, scope) the baseline never held still carries a verdict (PASS when its receipt is OK).
    const instance = rec("ec2.instance", "i-1", { State: "running" }, { region: "us-west-2" });
    const later = diffEvidence({ current: [a, instance], baseline: [a], receipts: [iamOk, ec2Ok] });
    expect(later.c4.map((c) => [c.kind, c.result.status])).toEqual([
      ["iam.user", "PASS"],
      ["ec2.instance", "PASS"],
    ]);
    const unobserved = diffEvidence({ current: [a, instance], baseline: [a], receipts: [iamOk] });
    expect(unobserved.c4.find((c) => c.kind === "ec2.instance")?.result.status).toBe("NA");
  });
});

describe("derived leaves", () => {
  // A trust document as the normaliser leaves it, with one federated OIDC principal.
  const trust = (federated: Record<string, JsonValue>): Record<string, JsonValue> => ({
    AssumeRolePolicyDocument: { Statement: [{ Effect: "Allow", Principal: { Federated: [federated] } }] },
  });
  const principal = { h: "a".repeat(32), kind: "oidc", host_h: "b".repeat(32) };

  it("a leaf derived from a sibling is no change on its own, and is never named beside a real one", () => {
    const before = rec("iam.role", "R", trust(principal));
    const upgraded = rec("iam.role", "R", trust({ ...principal, host_kind: "eks" }));
    expect(upgraded.ahash).not.toBe(before.ahash);
    const diff = diffEvidence({ current: [upgraded], baseline: [before], receipts: [iamOk] });
    expect(diff.changes).toEqual([]);
    expect(diff.counts).toMatchObject({ changed: 0, unchanged: 1 });
    expect(changedPaths(before, upgraded).real).toEqual([]);

    // The provider itself moved: a real change, naming the estate's paths and not the derived one.
    const repointed = rec(
      "iam.role",
      "R",
      trust({ h: "c".repeat(32), kind: "oidc", host_h: "d".repeat(32), host_kind: "other" }),
    );
    const moved = diffEvidence({ current: [repointed], baseline: [upgraded], receipts: [iamOk] });
    expect(moved.byEid.get(before.eid)?.changed_paths.map((p) => p.path)).toEqual([
      "material.AssumeRolePolicyDocument.Statement[0].Principal.Federated[0].h",
      "material.AssumeRolePolicyDocument.Statement[0].Principal.Federated[0].host_h",
    ]);
  });

  it("a policy that gains what its entries name is no change, even where that is nothing", () => {
    const held = (beside: Record<string, JsonValue>): Record<string, JsonValue> => ({
      RolePolicyList: [
        { PolicyDocument: { Statement: [{ Effect: "Allow", Resource: [`wild:${"a".repeat(32)}`], ...beside }] } },
      ],
    });
    const before = rec("iam.role", "R", held({}));
    const key = { some_kind: "kms:key", some_partition: "aws", some_region: "eu-west-3" };
    const gains: Record<string, JsonValue>[] = [
      { ResourceSome: [] },
      { ResourceSome: [key] },
      { NotResourceEvery: [] },
    ];
    for (const beside of gains)
      expect(changedPaths(before, rec("iam.role", "R", held(beside))).real, JSON.stringify(beside)).toEqual([]);
  });

  it("a role principal that gains its keyed role name is no change in a bucket policy or a role trust policy", () => {
    const rolePrincipal = { h: "a".repeat(32), kind: "role", account: ACCOUNT };
    const named = { ...rolePrincipal, role_name_h: "b".repeat(32) };
    const bucket = (aws: Record<string, JsonValue>): Record<string, JsonValue> => ({
      Policy: { Statement: [{ Effect: "Allow", Principal: { AWS: [aws] } }] },
    });
    const roleTrust = (aws: Record<string, JsonValue>): Record<string, JsonValue> => ({
      AssumeRolePolicyDocument: { Statement: [{ Effect: "Allow", Principal: { AWS: [aws] } }] },
    });
    const s3Ok = rcpt({ collector: "s3", region: "global", status: "OK" });
    const cases = [
      {
        before: rec("s3.bucket", "site", bucket(rolePrincipal)),
        receipts: [s3Ok],
        material: bucket(named),
        kind: "s3.bucket" as const,
        id: "site",
      },
      {
        before: rec("iam.role", "R", roleTrust(rolePrincipal)),
        receipts: [iamOk],
        material: roleTrust(named),
        kind: "iam.role" as const,
        id: "R",
      },
    ];
    for (const { before, receipts, material, kind, id } of cases) {
      const upgraded = rec(kind, id, material);
      expect(upgraded.ahash).not.toBe(before.ahash);
      const diff = diffEvidence({ current: [upgraded], baseline: [before], receipts });
      expect(diff.changes).toEqual([]);
      expect(diff.counts).toMatchObject({ changed: 0, unchanged: 1 });
      expect(changedPaths(before, upgraded).real).toEqual([]);
    }
  });

  it("a trail that gains its owning account, read from its ARN, is no change", () => {
    const region = "us-east-1";
    const ctOk = rcpt({ collector: "cloudtrail-posture", region, status: "OK" });
    const trail = { IsMultiRegionTrail: true, IsOrganizationTrail: true, HomeRegion: region };
    const before = rec("cloudtrail.trail", "T", trail, { region });
    const upgraded = rec("cloudtrail.trail", "T", { ...trail, trail_owner_account: "999988887777" }, { region });
    expect(upgraded.ahash).not.toBe(before.ahash);
    const diff = diffEvidence({ current: [upgraded], baseline: [before], receipts: [ctOk] });
    expect(diff.changes).toEqual([]);
    expect(changedPaths(before, upgraded).real).toEqual([]);
  });
});

describe("applyMassGone", () => {
  it("attaches C4 verdicts to the matching receipt and flips an OK receipt to SUSPECT_ZERO(MassGone) on FAIL", () => {
    const baseline = Array.from({ length: 10 }, (_, i) =>
      rec("ec2.instance", `i-${i}`, { State: "running" }, { region: "us-west-2" }),
    );
    const diff = diffEvidence({ current: [], baseline, receipts: [ec2Ok, iamOk] });
    const [ec2, iam] = applyMassGone([ec2Ok, iamOk], diff);
    expect(ec2).toMatchObject({ status: "SUSPECT_ZERO", reason: "MassGone" });
    expect(ec2?.controls.map((c) => c.control_id)).toEqual(["C3", "C4"]);
    expect(CollectorReceipt.safeParse(ec2).success).toBe(true);
    expect(iam).toEqual(iamOk);
    // A PASS verdict is attached without touching the status.
    const fine = diffEvidence({ current: baseline, baseline, receipts: [ec2Ok] });
    expect(applyMassGone([ec2Ok], fine)[0]).toMatchObject({
      status: "OK",
      controls: [expect.anything(), expect.objectContaining({ control_id: "C4", status: "PASS" })],
    });
  });

  // The rule itself, one receipt against every verdict: what the index must agree with.
  function byScan(receipts: readonly CollectorReceipt[], c4: readonly C4Result[]): CollectorReceipt[] {
    return receipts.map((r) => {
      const mine = c4.filter(
        (c) =>
          c.collector === r.collector && c.account === r.account && (c.cluster ?? c.region) === (r.cluster ?? r.region),
      );
      if (mine.length === 0) return r;
      const controls = [...r.controls, ...mine.map((c) => c.result)];
      if (r.status !== "OK" || !mine.some((c) => c.result.status === "FAIL")) return { ...r, controls };
      return { ...r, status: "SUSPECT_ZERO", reason: "MassGone", controls };
    });
  }
  const diffOf = (c4: C4Result[]) => ({ ...diffEvidence({ current: [], baseline: [], receipts: [] }), c4 });
  const verdict = (status: "PASS" | "FAIL" | "NA", n: number): C4Result["result"] => ({
    control_id: "C4",
    scope: { account: "111111111111", region: "global" },
    status,
    observed: { n },
    expected: null,
  });

  it("matches a verdict to a receipt on collector, account and scope exactly, absent fields included", () => {
    const collectors = ["ec2", "iam", null] as const;
    const accounts = ["111111111111", "222222222222"];
    const scopes: { region?: string; cluster?: string }[] = [
      {},
      { region: "global" },
      { region: "us-west-2" },
      { region: "us-west-2", cluster: "prod" },
      { cluster: "prod" },
      // A region that reads as a cluster's name is the same scope, as it always was.
      { region: "prod" },
    ];
    const statuses = ["PASS", "FAIL", "NA"] as const;
    const all = collectors.flatMap((collector) =>
      accounts.flatMap((account) => scopes.map((scope) => ({ collector, account, ...scope }))),
    );
    const c4 = [0, 1].flatMap((round) =>
      all
        .filter((_, i) => i % 5 !== 0 && (i + round) % 3 !== 0)
        .map((s, i): C4Result => ({ ...s, result: verdict(statuses[(i + round) % 3] ?? "NA", i) })),
    );
    const receipts = all.flatMap((s) =>
      (["OK", "PARTIAL"] as const).map((status) => ({ ...ec2Ok, region: undefined, ...s, status })),
    ) as unknown as CollectorReceipt[];
    const got = applyMassGone(receipts, diffOf(c4));
    expect(got).toEqual(byScan(receipts, c4));
    expect(new Set(got.map((r) => r.status))).toEqual(new Set(["OK", "PARTIAL", "SUSPECT_ZERO"]));
    // A receipt no verdict is about is returned as it was.
    expect(got.some((r, i) => r === receipts[i])).toBe(true);
  });

  it("reads each verdict once, not once per receipt, over thousands of scopes", () => {
    let reads = 0;
    const accounts = Array.from({ length: 400 }, (_, i) => String(100_000_000_000 + i));
    const regions = Array.from({ length: 15 }, (_, i) => `r-${i}`);
    const scopes = accounts.flatMap((account) => regions.map((region) => ({ account, region })));
    const receipts = scopes.map((s) => ({ ...ec2Ok, ...s })) as CollectorReceipt[];
    const c4 = scopes.flatMap((s, i) =>
      [0, 1].map((k): C4Result => {
        const result = verdict(i % 50 === 0 && k === 1 ? "FAIL" : "PASS", k);
        return {
          ...s,
          get collector() {
            reads++;
            return "ec2" as const;
          },
          result,
        };
      }),
    );
    const got = applyMassGone(receipts, diffOf(c4));
    expect(receipts).toHaveLength(6_000);
    expect(c4).toHaveLength(12_000);
    expect(reads).toBeLessThanOrEqual(c4.length * 3);
    expect(got.filter((r) => r.status === "SUSPECT_ZERO")).toHaveLength(120);
    expect(got.every((r) => r.controls.length === ec2Ok.controls.length + 2)).toBe(true);
  });

  it("evidence fixture helper produces fingerprints the lifecycle can cite", () => {
    const f = fnd("V-010", [{ ref: rec("iam.user", "A", {}).eid, fields: ["material.X"] }]);
    expect(f.finding_id.startsWith("f/")).toBe(true);
  });
});
