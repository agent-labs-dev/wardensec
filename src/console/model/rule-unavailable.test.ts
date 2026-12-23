import { describe, expect, it } from "vitest";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { collectorForNeed } from "../../rules/ctx.js";
import { RULE_UNAVAILABLE_WORDS } from "../words/rules.js";
import { gapActionFor } from "../words/run-gaps.js";
import { reasonWords, sourceWords } from "../words/unread.js";
import { unavailableCause } from "./rule-unavailable.js";

const ROLE = "iam.role";
const GROUP = "ec2.security_group";
const ACCOUNT = "123456789012";

const boardWith = (receipts: readonly Record<string, unknown>[]) =>
  ({ coverage: { receipts } }) as unknown as DashboardInput;

const row = (skippedChecks: readonly { id: string; missing: readonly string[] }[]) => ({
  id: "V-999",
  source: "warden",
  collectors: [collectorForNeed(ROLE), collectorForNeed(GROUP)].filter((c): c is NonNullable<typeof c> => c !== null),
  checks: [
    { id: "role_check", needs: [ROLE] },
    { id: "group_check", needs: [GROUP] },
  ],
  last: { skippedChecks },
});

describe("the cause of a rule that could not run", () => {
  // The role read failed, but the run skipped only the group check: the group read is what blocked it.
  const receipts = [
    { collector: collectorForNeed(ROLE), account: ACCOUNT, status: "FAILED", reason: "AccessDenied" },
    {
      collector: collectorForNeed(GROUP),
      account: ACCOUNT,
      region: "eu-west-1",
      status: "PARTIAL",
      reason: "Throttled",
    },
  ];

  it("names the input the skipped check was recorded missing, not another check's failed read", () => {
    const cause = unavailableCause(row([{ id: "group_check", missing: [GROUP] }]), boardWith(receipts), false);
    expect(cause.input).toBe(sourceWords(collectorForNeed(GROUP) as string));
    expect(cause.input).not.toBe(sourceWords(collectorForNeed(ROLE) as string));
  });

  it("falls back to the skipped check's declared needs when the run recorded none", () => {
    const cause = unavailableCause(row([{ id: "group_check", missing: [] }]), boardWith(receipts), false);
    expect(cause.input).toBe(sourceWords(collectorForNeed(GROUP) as string));
  });

  it("names the blocked input and a rerun when no receipt for it says why", () => {
    const cause = unavailableCause(
      row([{ id: "group_check", missing: [GROUP] }]),
      boardWith(receipts.slice(0, 1)),
      false,
    );
    expect(cause.input).toBe(sourceWords(collectorForNeed(GROUP) as string));
    expect(cause.hosting).toBe(false);
  });
});

describe("the cause binds to the run's own reads of the input it recorded missing", () => {
  const ec2 = collectorForNeed(GROUP) as string;
  const iam = collectorForNeed(ROLE) as string;
  const skipped = (run_id: string | null = "run-a") => ({
    ...row([]),
    last: { run_id, skippedChecks: [{ id: "group_check", missing: [GROUP] }] },
  });
  // The same run's reads: the role read refused (another input's source), the group read cut short in eu-west-1.
  const role = { collector: iam, account: ACCOUNT, status: "FAILED", reason: "AccessDenied" };
  const group = { collector: ec2, account: ACCOUNT, region: "eu-west-1", status: "FAILED", reason: "Timeout" };
  const run = (id: string, receipts: readonly Record<string, unknown>[]) =>
    ({ ...boardWith(receipts), run: { run_id: id } }) as unknown as DashboardInput;

  it("names the read of the missing input, at its scope, never another input's read", () => {
    const cause = unavailableCause(skipped() as never, run("run-a", [role, group]), false);
    expect(cause.why).toBe(reasonWords(group));
    expect(cause.next).toEqual(gapActionFor("Timeout", { collector: ec2, region: "eu-west-1", cluster: undefined }));
    expect(cause.why).not.toBe(reasonWords(role));
  });

  it("prefers canonical collector receipts over earlier lower-case operation observations", () => {
    const observation = {
      collector: ec2,
      account: ACCOUNT,
      region: "eu-west-1",
      status: "unread",
      detail: "ec2:DescribeSecurityGroups",
      reason: "UnauthorizedOperation",
    };
    const denied = { collector: ec2, account: ACCOUNT, region: "eu-west-1", status: "FAILED", reason: "AccessDenied" };
    const cause = unavailableCause(skipped() as never, run("run-a", [observation, denied]), false);
    expect(cause.why).toBe(reasonWords(denied));
    expect(cause.next).toEqual(
      gapActionFor("AccessDenied", { collector: ec2, region: "eu-west-1", cluster: undefined }),
    );
    expect(cause.why).not.toBe(reasonWords(observation));
  });

  it("reads the board's receipts only when the board is the same run's", () => {
    expect(unavailableCause(skipped() as never, run("run-b", [group]), false).why).toBe(RULE_UNAVAILABLE_WORDS.no_read);
    expect(unavailableCause(skipped(null) as never, run("run-a", [group]), false).why).toBe(
      RULE_UNAVAILABLE_WORDS.no_read,
    );
    expect(unavailableCause(skipped() as never, run("run-a", [group]), false).why).toBe(reasonWords(group));
  });

  it("names an input no collector reads by itself: V-046's advisory knowledge", () => {
    const v046 = {
      id: "V-046",
      source: "warden",
      collectors: ["inspector"],
      last: { run_id: "run-a", skippedChecks: [{ id: "V-046", missing: ["advisory knowledge"] }] },
    };
    const cause = unavailableCause(v046, run("run-a", [role, group]), false);
    expect(cause).toEqual({
      input: RULE_UNAVAILABLE_WORDS.advisory_input,
      why: RULE_UNAVAILABLE_WORDS.advisory_why,
      next: RULE_UNAVAILABLE_WORDS.advisory_next,
      hosting: false,
    });
  });
});
