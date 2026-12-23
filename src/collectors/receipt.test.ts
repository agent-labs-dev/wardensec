import { describe, expect, it } from "vitest";
import { CollectorReceipt } from "../model/receipt.js";
import { FakeClock } from "./aws/__fixtures__/clock.js";
import { ACCOUNT } from "./aws/__fixtures__/context.js";
import { PARTIAL_REASON_PRECEDENCE, ReceiptBuilder, skippedReceipt } from "./receipt.js";

const pass = {
  control_id: "C3" as const,
  scope: { account: ACCOUNT },
  status: "PASS" as const,
  observed: 1,
  expected: 1,
};
const fail = { ...pass, status: "FAIL" as const };

describe("ReceiptBuilder", () => {
  it("finishes OK with counts, duration and a passing control", () => {
    const clock = new FakeClock();
    const b = new ReceiptBuilder("iam", { account: ACCOUNT, region: "global" }, clock);
    b.call();
    b.page(120, 3);
    b.call();
    b.page(80, 2);
    b.control(pass);
    clock.advance(1500);
    const r = b.finish();
    expect(CollectorReceipt.parse(r)).toEqual(r);
    expect(r).toMatchObject({
      collector: "iam",
      account: ACCOUNT,
      region: "global",
      status: "OK",
      pages: 2,
      items: 5,
      bytes: 200,
      api_calls: 2,
      duration_ms: 1500,
      next_token_exhausted: true,
      errors: [],
      controls: [pass],
      expected_actions_denied: [],
    });
    expect(r.reason).toBeUndefined();
  });

  it("names the most actionable partial reason and counts errors by (api, code)", () => {
    const b = new ReceiptBuilder("iam", { account: ACCOUNT, region: "global" });
    b.error("iam:ListAccessKeys", "ThrottlingException");
    b.error("iam:ListAccessKeys", "ThrottlingException");
    b.error("iam:GetAccountSummary", "AccessDeniedException");
    b.partial("Throttled");
    b.partial("AccessDenied");
    b.deniedAction("iam:GetAccountSummary");
    const r = b.finish();
    expect(r.status).toBe("PARTIAL");
    expect(r.reason).toBe("AccessDenied");
    expect(r.errors).toEqual([
      { api: "iam:GetAccountSummary", code: "AccessDeniedException", count: 1 },
      { api: "iam:ListAccessKeys", code: "ThrottlingException", count: 2 },
    ]);
    expect(r.expected_actions_denied).toEqual(["iam:GetAccountSummary"]);
    expect(PARTIAL_REASON_PRECEDENCE[0]).toBe("AccessDenied");
  });

  it("carries a denial's cause only while every denial under that (api, code) named the same layer", () => {
    const b = new ReceiptBuilder("kms", { account: ACCOUNT, region: "us-east-1" });
    b.error("kms:ListKeys", "AccessDeniedException", "ScpDeny");
    b.error("kms:ListKeys", "AccessDeniedException", "ScpDeny");
    // One key's policy beside a role that lacks the action: two fixes, so the entry prescribes neither.
    b.error("kms:DescribeKey", "AccessDeniedException", "ResourcePolicy");
    b.error("kms:DescribeKey", "AccessDeniedException", "IdentityPolicy");
    b.error("kms:DescribeKey", "AccessDeniedException", "ResourcePolicy");
    // A message AWS named no layer in carries none, and drops the one a neighbour named.
    b.error("kms:GetKeyPolicy", "AccessDeniedException");
    b.error("kms:ListGrants", "AccessDeniedException", "VpceDeny");
    b.error("kms:ListGrants", "AccessDeniedException");
    b.fail("AccessDenied");
    const r = b.finish();
    expect(r.errors).toEqual([
      { api: "kms:DescribeKey", code: "AccessDeniedException", count: 3 },
      { api: "kms:GetKeyPolicy", code: "AccessDeniedException", count: 1 },
      { api: "kms:ListGrants", code: "AccessDeniedException", count: 2 },
      { api: "kms:ListKeys", code: "AccessDeniedException", count: 2, cause: "ScpDeny" },
    ]);
    expect(CollectorReceipt.safeParse(r).success).toBe(true);
    // A manifest written before the field existed parses unchanged.
    expect(CollectorReceipt.safeParse({ ...r, errors: [{ api: "kms:ListKeys", code: "X", count: 1 }] }).success).toBe(
      true,
    );
  });

  it("an undrained pagination without a named cause is PARTIAL(PaginationIncomplete)", () => {
    const b = new ReceiptBuilder("iam", { account: ACCOUNT, region: "global" });
    b.page(10, 1);
    b.undrained();
    const r = b.finish();
    expect(r.status).toBe("PARTIAL");
    expect(r.reason).toBe("PaginationIncomplete");
    expect(r.next_token_exhausted).toBe(false);
  });

  it("FAILED and SKIPPED carry their reason and never claim exhaustion", () => {
    const b = new ReceiptBuilder("cloudtrail-events", { account: ACCOUNT, region: "us-east-1" });
    b.partial("Throttled");
    b.fail("AccessDenied");
    const failed = b.finish();
    expect(failed).toMatchObject({ status: "FAILED", reason: "AccessDenied", next_token_exhausted: false });
    const skipped = skippedReceipt("k8s", { account: ACCOUNT, cluster: "reference" }, "NoInClusterReader");
    expect(skipped).toMatchObject({ status: "SKIPPED", reason: "NoInClusterReader", cluster: "reference" });
    expect(skipped.region).toBeUndefined();
    // Retired: the reason still parses on an old snapshot, and no producer may write it again.
    expect(() => skippedReceipt("k8s", { account: ACCOUNT, cluster: "reference" }, "NotResident")).toThrow(RangeError);
  });

  it("a failed control is SUSPECT_ZERO by default and the named softer effect when given", () => {
    const strict = new ReceiptBuilder("iam", { account: ACCOUNT, region: "global" });
    strict.control(fail);
    expect(strict.finish()).toMatchObject({ status: "SUSPECT_ZERO", reason: "ControlFailed", controls: [fail] });

    const lag = new ReceiptBuilder("cloudtrail-posture", { account: ACCOUNT, region: "us-east-1" });
    lag.control({ ...fail, control_id: "C9", scope: { account: ACCOUNT, region: "us-east-1" } }, "DeliveryLag");
    expect(lag.finish()).toMatchObject({ status: "PARTIAL", reason: "DeliveryLag" });
  });

  it("HighVolumeSkipped is a PARTIAL reason, never a skip; skipped pages are counted when known", () => {
    const b = new ReceiptBuilder("cloudtrail-events", { account: ACCOUNT, region: "us-east-1" });
    expect(() => b.skip("HighVolumeSkipped")).toThrow(/not a SKIPPED reason/);
    b.partial("HighVolumeSkipped");
    b.pagesSkipped(14);
    const r = b.finish();
    expect(r).toMatchObject({ status: "PARTIAL", reason: "HighVolumeSkipped", pages_skipped: 14 });
    expect(CollectorReceipt.parse(r)).toEqual(r);
    const none = new ReceiptBuilder("iam", { account: ACCOUNT, region: "global" }).finish();
    expect(none.pages_skipped).toBeUndefined();
  });

  it("a declared gap rides an OK receipt, carries its keyed members, and must name exactly the counted set", () => {
    const b = new ReceiptBuilder("kms", { account: ACCOUNT, region: "us-east-1" });
    b.page(10, 3);
    b.error("kms:DescribeKey", "AccessDeniedException");
    const gap = {
      code: "KeyPolicyRefusedRead",
      subject: "keys",
      counted: 1,
      total: 3,
      members_hash: "a".repeat(64),
      members: ["b".repeat(32)],
    };
    b.declared(gap);
    const r = b.finish();
    expect(CollectorReceipt.parse(r)).toEqual(r);
    expect(r).toMatchObject({ status: "OK", next_token_exhausted: true, declared: [gap] });
    expect(r.reason).toBeUndefined();
    // By count alone declares only a wholly unread subject; a partial gap says which part, and a member list of
    // the wrong size is not a declaration at all.
    const unkeyed = new ReceiptBuilder("kms", { account: ACCOUNT, region: "us-east-1" });
    const { members: _dropped, ...byCount } = gap;
    expect(() => unkeyed.declared(byCount)).toThrow(/names its members/);
    unkeyed.declared({ ...byCount, counted: 3, total: 3 });
    expect(unkeyed.finish().declared?.[0]?.members).toBeUndefined();
    expect(() => unkeyed.declared({ ...gap, members: [] })).toThrow(/exactly the counted set/);
    expect(() => unkeyed.declared({ ...gap, counted: 4 })).toThrow(/no more than its denominator/);
    // A collector that cannot count the refused set still names the reason on a PARTIAL receipt.
    const uncounted = new ReceiptBuilder("kms", { account: ACCOUNT, region: "us-east-1" });
    uncounted.partial("ResourcePolicy");
    uncounted.partial("Throttled");
    expect(uncounted.finish()).toMatchObject({ status: "PARTIAL", reason: "ResourcePolicy" });
  });

  it("SUSPECT_ZERO outranks PARTIAL, MassGone outranks ControlFailed, reached_from keeps the latest point", () => {
    const b = new ReceiptBuilder("ec2", { account: ACCOUNT, region: "us-east-1" });
    b.partial("Throttled");
    b.suspectZero("ControlFailed");
    b.suspectZero("MassGone");
    b.reachedFrom("2026-09-08T04:00:00.000Z");
    b.reachedFrom("2026-09-08T05:00:00.000Z");
    b.reachedFrom("2026-09-08T03:00:00.000Z");
    const r = b.finish();
    expect(r).toMatchObject({ status: "SUSPECT_ZERO", reason: "MassGone", reached_from: "2026-09-08T05:00:00.000Z" });
  });
});
