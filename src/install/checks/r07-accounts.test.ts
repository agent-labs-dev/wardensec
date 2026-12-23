import { describe, expect, it } from "vitest";
import {
  ACCOUNT,
  awsError,
  type EstateOptions,
  estate,
  MEMBER_ACCOUNT,
  REGION,
  shapeIssues,
} from "../__fixtures__/estate.js";
import { EXECUTION_ROLE_TEMPLATE_URL } from "../links.js";
import { r07Accounts } from "./r07-accounts.js";

async function r7(opts: EstateOptions = {}) {
  const e = estate(opts);
  const result = await r07Accounts(e.deps).run(e.ctx);
  expect(shapeIssues(result)).toEqual([]);
  return { e, result };
}

const instances = (...summaries: Record<string, unknown>[]) => ({
  "cloudformation:ListStackInstances": () => ({ Summaries: summaries }),
});
const hubInstance = { Account: ACCOUNT, Region: REGION, Status: "CURRENT" };

describe("R7 Accounts to read", () => {
  it("is done when the hub and every member account have a current watched account", async () => {
    const { result } = await r7();
    expect(result.status).toBe("done");
    expect(result.summary).toBe("2 accounts have a current watched account role.");
    expect(result.evidence).toEqual([
      { label: "Watched account instances", value: "example-hub (111111111111), example-member (222222222222)" },
    ]);
  });

  it("points a member account missing the execution role at AWS's own template", async () => {
    const { result } = await r7({
      routes: instances(hubInstance, {
        Account: MEMBER_ACCOUNT,
        Region: REGION,
        Status: "OUTDATED",
        StatusReason: "Account 222222222222 should have AWSCloudFormationStackSetExecutionRole",
        StackInstanceStatus: { DetailedStatus: "FAILED" },
      }),
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "example-member (222222222222): the StackSet instance is OUTDATED with 'Account 222222222222 should have AWSCloudFormationStackSetExecutionRole'. Switch into that account and launch the execution-role link below.",
    );
    expect(result.fix?.link).toContain(`templateURL=${encodeURIComponent(EXECUTION_ROLE_TEMPLATE_URL)}`);
    expect(result.fix?.link).toContain(`param_AdministratorAccountId=${ACCOUNT}`);
  });

  it("needs the StackSet when there is none, and refuses a hub account without a watched account", async () => {
    const none = await r7({
      routes: {
        "cloudformation:DescribeStackSet": () => {
          throw awsError("cloudformation", "DescribeStackSet", "StackSetNotFoundException");
        },
      },
    });
    expect(none.result.status).toBe("needs_you");
    expect(none.result.summary).toBe("There is no wardensec-spoke StackSet, so Warden reads this account only.");
    expect(none.result.fix?.link).toBe("https://wardensec.ai/docs/install-checks#step-11--the-spoke-stackset");
    const noHub = await r7({ routes: instances({ Account: MEMBER_ACCOUNT, Status: "CURRENT" }) });
    expect(noHub.result.summary).toBe(
      "The hub account example-hub (111111111111) has no watched account instance. The hub's own scan and the CloudTrail volume read need one.",
    );
  });

  it("waits while a StackSet operation runs, and reports any other state", async () => {
    const running = await r7({
      routes: instances(hubInstance, {
        Account: MEMBER_ACCOUNT,
        Status: "OUTDATED",
        StackInstanceStatus: { DetailedStatus: "RUNNING" },
      }),
    });
    expect(running.result.status).toBe("waiting");
    const broken = await r7({ routes: instances(hubInstance, { Account: MEMBER_ACCOUNT, Status: "INOPERABLE" }) });
    expect(broken.result.summary).toBe("example-member (222222222222): the StackSet instance is INOPERABLE.");
  });

  it("stays done with bare account ids when this account may not list the organization", async () => {
    const { result } = await r7({
      routes: {
        "organizations:ListAccounts": () => {
          throw awsError("organizations", "ListAccounts", "AccessDeniedException");
        },
      },
    });
    expect(result.status).toBe("done");
    expect(result.evidence[0]?.value).toBe("111111111111, 222222222222");
  });

  // A StackSet of more than a hundred instances, and an organization of more than twenty accounts, answer in pages.
  it("reads every page of the StackSet's instances: the hub's own is on the second", async () => {
    const asked: unknown[] = [];
    const { result } = await r7({
      routes: {
        "cloudformation:ListStackInstances": (input: Record<string, unknown>) => {
          asked.push(input.NextToken);
          return input.NextToken === undefined
            ? {
                Summaries: [{ Account: MEMBER_ACCOUNT, Region: REGION, Status: "CURRENT" }],
                NextToken: "page-2",
              }
            : { Summaries: [hubInstance] };
        },
      },
    });
    expect(asked).toEqual([undefined, "page-2"]);
    expect(result.status).toBe("done");
    expect(result.summary).toBe("2 accounts have a current watched account role.");
  });

  it("reads every page of the organization's accounts, so a member past the twentieth is still named", async () => {
    const { result } = await r7({
      routes: {
        "organizations:ListAccounts": (input: Record<string, unknown>) =>
          input.NextToken === undefined
            ? { Accounts: [{ Id: ACCOUNT, Name: "example-hub" }], NextToken: "page-2" }
            : { Accounts: [{ Id: MEMBER_ACCOUNT, Name: "example-member" }] },
      },
    });
    expect(result.evidence[0]?.value).toBe("example-hub (111111111111), example-member (222222222222)");
  });
});
