import { describe, expect, it, vi } from "vitest";
import {
  ACCOUNT,
  ACCOUNT_ROLES,
  ACCOUNT_USERS,
  awsError,
  CLUSTER,
  type EstateOptions,
  estate,
  INSTALL_ID,
  MANAGEMENT_ACCOUNT,
  MEMBER_ACCOUNT,
  REGION,
  TRAIL_BUCKET,
  TRAIL_NAME,
  vpcEndpoints,
  WATCHED_CLUSTER,
} from "./__fixtures__/estate.js";
import { INTERFACE_SERVICES } from "./checks/r05-endpoints.js";
import {
  CHECKS_NEEDING_AN_INSIDE_READER,
  type CostLine,
  ESTATE_BUDGET_MS,
  ESTATE_READ_BUDGET_MS,
  type EstateView,
  NOT_A_WARDEN_DUPLICATE,
  PRICES,
  readEstate,
  TIMED_OUT,
} from "./estate.js";

// The estate screen's one rule: nothing here claims a state it has not verified. Most of what follows is that rule
// stated as an assertion — a read that fails produces a named gap and never a zero, a count and never an estimate, and
// no dollar figure at all where the count could not be measured.

function found(opts: EstateOptions = {}): Promise<EstateView> {
  const e = estate(opts);
  return readEstate(e.ctx, e.deps.settings);
}

function lineOf(view: EstateView, id: string): CostLine {
  const line = view.cost.lines.find((l) => l.id === id);
  if (line === undefined) throw new Error(`no cost line ${id}`);
  return line;
}

describe("the environment screen: your clusters", () => {
  it("counts every cluster in the region it read, in that region, and says which one runs Warden", async () => {
    const view = await found();
    expect(view.clusters.clusters).toEqual([
      { name: CLUSTER, region: REGION, home: true },
      { name: WATCHED_CLUSTER, region: REGION, home: false },
    ]);
    expect(view.clusters.homeFound).toBe(true);
    expect(view.clusters.regionsRead).toEqual([REGION]);
    expect(view.clusters.accountRead).toBe(ACCOUNT);
    expect(view.clusters.failures).toEqual([]);
  });

  it("counts the other accounts it did not read, rather than implying the environment is one account", async () => {
    // The fixture's organization holds this account and one other.
    expect((await found()).clusters.otherAccounts).toBe(1);
  });

  // Every list below answers a part and a next: a region of more than a hundred clusters, an organization of more
  // accounts than one page holds. Read from the first page alone, the second page's clusters are missing from the
  // screen, the home cluster is "not found", and the other accounts are undercounted.
  it("reads every page of the clusters and the accounts", async () => {
    const view = await found({
      routes: {
        "eks:ListClusters": (input: Record<string, unknown>) =>
          input.nextToken === undefined
            ? { clusters: [WATCHED_CLUSTER], nextToken: "page-2" }
            : { clusters: [CLUSTER, "example-third"] },
        "organizations:ListAccounts": (input: Record<string, unknown>) =>
          input.NextToken === undefined
            ? { Accounts: [{ Id: ACCOUNT }], NextToken: "page-2" }
            : { Accounts: [{ Id: MEMBER_ACCOUNT }, { Id: MANAGEMENT_ACCOUNT }] },
      },
    });
    expect(view.clusters.clusters.map((c) => c.name)).toEqual([CLUSTER, WATCHED_CLUSTER, "example-third"]);
    expect(view.clusters.homeFound).toBe(true);
    expect(view.clusters.otherAccounts).toBe(2);
    expect(view.clusters.failures).toEqual([]);
  });

  it("names the checks that do not run for a cluster read from AWS only", () => {
    expect(CHECKS_NEEDING_AN_INSIDE_READER).toContain("inline credentials in workloads and ConfigMaps");
    expect(CHECKS_NEEDING_AN_INSIDE_READER.length).toBeGreaterThan(3);
  });

  it("says the home cluster was not found rather than reporting it silently absent", async () => {
    const view = await found({ routes: { "eks:ListClusters": () => ({ clusters: [WATCHED_CLUSTER] }) } });
    expect(view.clusters.homeFound).toBe(false);
    expect(view.clusters.homeName).toBe(CLUSTER);
  });

  it("reports a failed read as a failed read, and never as an environment with no clusters", async () => {
    const view = await found({
      routes: {
        "eks:ListClusters": () => {
          throw awsError("eks", "ListClusters", "AccessDeniedException");
        },
      },
    });
    expect(view.clusters.clusters).toEqual([]);
    expect(view.clusters.failures).toEqual([{ what: "the clusters in this region", code: "AccessDeniedException" }]);
  });

  it("leaves the account count null when the organization cannot be read", async () => {
    const view = await found({
      routes: {
        "organizations:ListAccounts": () => {
          throw awsError("organizations", "ListAccounts", "AWSOrganizationsNotInUseException");
        },
      },
    });
    expect(view.clusters.otherAccounts).toBeNull();
    expect(view.clusters.failures.map((f) => f.code)).toContain("AWSOrganizationsNotInUseException");
  });
});

describe("the environment screen: what this will cost", () => {
  it("is arithmetic, line by line: every figure is its unit price times a count you can see", async () => {
    const view = await found();
    for (const l of view.cost.lines) {
      if (l.monthlyCents === null) {
        expect(l.count, l.id).toBeNull();
        continue;
      }
      expect(l.count, l.id).not.toBeNull();
      expect(l.monthlyCents, l.id).toBe(l.unitCents * (l.count ?? 0));
    }
  });

  it("totals only the lines that carry a figure, and says how many it left out", async () => {
    const view = await found();
    const withFigure = view.cost.lines.filter((l) => l.monthlyCents !== null);
    expect(view.cost.totalCents).toBe(withFigure.reduce((sum, l) => sum + (l.monthlyCents ?? 0), 0));
    expect(view.cost.withoutFigure).toBe(view.cost.lines.length - withFigure.length);
    expect(view.cost.withoutFigure).toBeGreaterThan(0);
  });

  it("measures the endpoint line from the endpoints the VPC already has", async () => {
    // Every interface endpoint already exists in the fixture's VPC, so the install would add none of them.
    const all = await found();
    expect(all.cost.endpoints.count).toBe(0);
    expect(all.cost.endpoints.note).toContain(
      `for ${INTERFACE_SERVICES.length} of ${INTERFACE_SERVICES.length} services`,
    );

    const none = await found({ routes: { "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: [] }) } });
    expect(none.cost.endpoints.count).toBe(0);

    const half = await found({
      routes: {
        "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: vpcEndpoints({ kms: null, logs: null }) }),
      },
    });
    expect(half.cost.endpoints.count).toBe(0);
    expect(half.cost.endpoints.note).toContain(`for 11 of ${INTERFACE_SERVICES.length} services`);
  });

  it("counts the hub's own endpoints, tagged with this install, as this install's bill, not as ones it must reuse", async () => {
    const tagged = Object.fromEntries(
      INTERFACE_SERVICES.map((svc) => [svc, { Tags: [{ Key: "wardensec:install", Value: INSTALL_ID }] }]),
    );
    const own = await found({ routes: { "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: vpcEndpoints(tagged) }) } });
    expect(own.cost.endpoints.count).toBe(INTERFACE_SERVICES.length);
    expect(own.cost.endpoints.note).toBe(
      `vpc-0123456789abcdef0 has ${INTERFACE_SERVICES.length} interface endpoints billed to this install.`,
    );
  });

  it("does not quote private DNS changes for endpoints with private DNS off", async () => {
    const off = Object.fromEntries(["sts", "kms", "logs"].map((svc) => [svc, { PrivateDnsEnabled: false }]));
    const keep = await found({
      routes: { "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: vpcEndpoints(off).slice(0, 3) }) },
    });
    expect(keep.cost.endpoints.count).toBe(0);
    expect(keep.cost.endpoints.note).toContain(`for 0 of ${INTERFACE_SERVICES.length} services`);
  });

  it("measures the unused-access line from this account's own role and user counts", async () => {
    const view = await found();
    const l = lineOf(view, "unused_access");
    expect(l.count).toBe(ACCOUNT_ROLES + ACCOUNT_USERS);
    expect(l.monthlyCents).toBe((ACCOUNT_ROLES + ACCOUNT_USERS) * PRICES.unusedAccessPerPrincipal);
    expect(l.measured).toBe(true);
    expect(l.note).toContain(`${ACCOUNT_ROLES} IAM roles and ${ACCOUNT_USERS} users`);
  });

  it("charges nothing for unused access when the account already has a working analyzer, and says so", async () => {
    const view = await found({
      routes: {
        "accessanalyzer:ListAnalyzers": () => ({
          analyzers: [{ name: "existing-unused", type: "ACCOUNT_UNUSED_ACCESS", status: "ACTIVE" }],
        }),
      },
    });
    const l = lineOf(view, "unused_access");
    expect(l.monthlyCents).toBe(0);
    expect(l.note).toContain("existing-unused");
  });

  // An analyzer that is DISABLED or FAILED finds nothing. Reading its existence and not its status turned the largest
  // figure on the page into a measured, confident $0.
  it("prices unused access as if there were no analyzer when the one there is is not working", async () => {
    for (const status of ["DISABLED", "FAILED", undefined]) {
      const view = await found({
        routes: {
          "accessanalyzer:ListAnalyzers": () => ({
            analyzers: [
              { name: "stale-unused", type: "ACCOUNT_UNUSED_ACCESS", ...(status === undefined ? {} : { status }) },
            ],
          }),
        },
      });
      const l = lineOf(view, "unused_access");
      expect(l.count, String(status)).toBe(ACCOUNT_ROLES + ACCOUNT_USERS);
      expect(l.monthlyCents, String(status)).toBe((ACCOUNT_ROLES + ACCOUNT_USERS) * PRICES.unusedAccessPerPrincipal);
      expect(l.note, String(status)).toContain("stale-unused");
      expect(l.note, String(status)).toContain(status ?? "not given");
    }
  });

  it("reads every page of the analyzers: a working unused-access analyzer on the second page is found", async () => {
    const view = await found({
      routes: {
        "accessanalyzer:ListAnalyzers": (input: Record<string, unknown>) =>
          input.nextToken === undefined
            ? { analyzers: [{ name: "external", type: "ACCOUNT", status: "ACTIVE" }], nextToken: "page-2" }
            : { analyzers: [{ name: "second-page-unused", type: "ACCOUNT_UNUSED_ACCESS", status: "ACTIVE" }] },
      },
    });
    const l = lineOf(view, "unused_access");
    expect(l.monthlyCents).toBe(0);
    expect(l.note).toContain("second-page-unused");
  });

  it("takes a CREATING analyzer as one that will find things, and charges nothing", async () => {
    const view = await found({
      routes: {
        "accessanalyzer:ListAnalyzers": () => ({
          analyzers: [{ name: "new-unused", type: "ACCOUNT_UNUSED_ACCESS", status: "CREATING" }],
        }),
      },
    });
    expect(lineOf(view, "unused_access").monthlyCents).toBe(0);
  });

  // A read that failed answers with nothing, and nothing is not "there is none". This is the largest figure on the
  // page, and the note beside it must not state an absence the screen never observed.
  it("names the failed ListAnalyzers read rather than pricing it as 'no analyzer exists'", async () => {
    const view = await found({
      routes: {
        "accessanalyzer:ListAnalyzers": () => {
          throw awsError("accessanalyzer", "ListAnalyzers", "AccessDeniedException");
        },
      },
    });
    const l = lineOf(view, "unused_access");
    expect(l.note).not.toContain("No unused-access analyzer exists yet");
    expect(l.note).toContain("could not read whether you already have an unused-access analyzer");
    expect(l.note).toContain("AccessDeniedException");
    expect(view.cost.failures).toContainEqual({
      what: "whether you already have an access analyzer",
      code: "AccessDeniedException",
    });
  });

  it("carries no figure at all when a count could not be measured, and names the code", async () => {
    const view = await found({
      routes: {
        "iam:GetAccountSummary": () => {
          throw awsError("iam", "GetAccountSummary", "AccessDenied");
        },
      },
    });
    const l = lineOf(view, "unused_access");
    expect(l.count).toBeNull();
    expect(l.monthlyCents).toBeNull();
    expect(l.note).toContain("AccessDenied");
    expect(view.cost.failures.map((f) => f.code)).toContain("AccessDenied");
  });

  it("measures the CloudTrail line from the trail bucket's growth, names the bucket, and says it is an upper bound", async () => {
    const view = await found();
    const l = lineOf(view, "trail_to_logs");
    expect(l.measured).toBe(true);
    expect(l.count).toBe(87); // 2.9 GiB a day x 30
    expect(l.monthlyCents).toBe(87 * PRICES.logsIngestPerGb);
    expect(l.note).toContain(TRAIL_BUCKET);
    expect(l.note).toContain(TRAIL_NAME);
    expect(l.note).toContain("data events");
    expect(l.note).toContain("upper bound");
  });

  it("says a trail carries management events only when that is what the selectors say", async () => {
    const view = await found({ routes: { "cloudtrail:GetEventSelectors": () => ({ EventSelectors: [] }) } });
    expect(lineOf(view, "trail_to_logs").note).toContain("management events only");
  });

  it("measures nothing rather than zero when there is one day of bucket size", async () => {
    const view = await found({
      routes: {
        "cloudwatch:GetMetricData": () => ({
          MetricDataResults: [{ Id: "trailbucket", Timestamps: [], Values: [1] }],
        }),
      },
    });
    const l = lineOf(view, "trail_to_logs");
    expect(l.monthlyCents).toBeNull();
    expect(l.note).toContain("fewer than two days");
  });

  it("reserves the checklist subtotal for usage and names the unmeasured storage charge", async () => {
    const view = await found();
    expect(view.cost.lines.map((l) => l.id).sort()).toEqual([
      "run_logs",
      "state_storage",
      "trail_to_logs",
      "unused_access",
    ]);
    expect(lineOf(view, "state_storage").monthlyCents).toBeNull();
    expect(lineOf(view, "state_storage").note).toContain("COMPLIANCE");
  });
});

describe("the environment screen: who you will need", () => {
  it("names seven authorities, each against the rows that need it", async () => {
    const view = await found();
    expect(view.authority.length).toBe(7);
    for (const a of view.authority) expect(a.rows.length).toBeGreaterThan(0);
  });

  it("observes that the organization admin is somebody else when the management account is another account", async () => {
    const view = await found();
    const org = view.authority[0];
    expect(org?.yours).toBe(false);
    expect(org?.note).toContain(MANAGEMENT_ACCOUNT);
  });

  it("says plainly when the hub is the management account, because the SCP does not restrain it there", async () => {
    const view = await found({
      routes: {
        "organizations:DescribeOrganization": () => ({ Organization: { Id: "o-x", MasterAccountId: ACCOUNT } }),
      },
    });
    expect(view.authority[0]?.yours).toBe(true);
    // posture, not a finding, in the amendment's words.
    expect(view.authority[0]?.note).toBe(
      `Account ${ACCOUNT} is the management account, so this is you. This account manages your organization. No service control policy can ever bind it.`,
    );
  });

  it("needs nobody for the organization's authorities when the account is in no organization", async () => {
    const notInUse = (action: string) => () => {
      throw awsError("organizations", action, "AWSOrganizationsNotInUseException");
    };
    const view = await found({
      routes: {
        "organizations:DescribeOrganization": notInUse("DescribeOrganization"),
        "organizations:ListAccounts": notInUse("ListAccounts"),
      },
    });
    const [guards, spokes] = view.authority;
    expect(guards?.yours).toBe(true);
    expect(guards?.note).toBe(
      "This account is in no organization, so there are no organization policies and nobody else is needed for them. A single account is a complete install.",
    );
    expect(spokes?.yours).toBe(true);
    expect(spokes?.note).toBe(
      "This account is in no organization, so there are no other accounts to read and nobody else is needed here.",
    );
    expect(view.authority.map((a) => a.note).join(" ")).not.toContain("AWSOrganizationsNotInUseException");
  });

  it("answers 'cannot tell' rather than 'yours' for the authorities it cannot observe", async () => {
    const view = await found();
    const unknown = view.authority.filter((a) => a.yours === null);
    expect(unknown.length).toBeGreaterThanOrEqual(4);
    for (const a of unknown) expect(a.note.length).toBeGreaterThan(20);
  });

  it("cannot tell whose the organization is when the organization cannot be read", async () => {
    const view = await found({
      routes: {
        "organizations:DescribeOrganization": () => {
          throw awsError("organizations", "DescribeOrganization", "AccessDeniedException");
        },
      },
    });
    expect(view.authority[0]?.yours).toBeNull();
    expect(view.authority[0]?.note).toContain("AccessDeniedException");
  });
});

// Every read here has its own budget and the assembly has one backstop budget over all of them. Two reads that each
// take nearly their own and run one after the other outlast the backstop, and the page then renders no estate at all -
// no clusters, no cost, no residue - for two lines that did answer.
describe("the environment screen: the reads share one budget", () => {
  it("starts both organization reads at once, so two slow ones still fit the screen's budget", async () => {
    vi.useFakeTimers();
    try {
      const slowly =
        <T>(answer: T) =>
        (): Promise<T> =>
          new Promise((resolve) => setTimeout(() => resolve(answer), ESTATE_READ_BUDGET_MS - 1));
      const e = estate({
        routes: {
          "organizations:DescribeOrganization": slowly({
            Organization: { Id: "o-example", MasterAccountId: MANAGEMENT_ACCOUNT },
          }),
          "organizations:ListAccounts": slowly({ Accounts: [{ Id: ACCOUNT }, { Id: MEMBER_ACCOUNT }] }),
        },
      });
      let view: EstateView | undefined;
      const reading = readEstate(e.ctx, e.deps.settings).then((v) => {
        view = v;
        return v;
      });
      await vi.advanceTimersByTimeAsync(ESTATE_BUDGET_MS);
      expect(view, "the environment screen did not assemble inside ESTATE_BUDGET_MS").toBeDefined();
      const assembled = await reading;
      // And both reads answered: neither was paid for with the other's budget.
      expect(assembled.authority[0]?.yours).toBe(false);
      expect(assembled.authority[0]?.note).toContain(MANAGEMENT_ACCOUNT);
      expect(assembled.authority[1]?.note).toContain("1 other account");
      for (const a of assembled.authority) expect(a.note).not.toContain(TIMED_OUT);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("the environment screen: already half-done", () => {
  it("finds nothing when nothing is half-done, and still says where it looked", async () => {
    const view = await found();
    expect(view.residue.items).toEqual([]);
    expect(view.residue.looked).toEqual([
      "wardensec-address",
      "wardensec-edge",
      "wardensec-hub",
      "wardensec-hub-global",
    ]);
    expect(view.residue.listCommand).toContain("aws cloudformation list-stacks");
  });

  it("names a failed stack, what its delete leaves behind, and the command the operator runs", async () => {
    const view = await found({ hub: { status: "ROLLBACK_COMPLETE" } });
    const item = view.residue.items.find((i) => i.what === "wardensec-hub");
    expect(item?.state).toBe("ROLLBACK_COMPLETE");
    expect(item?.command).toBe(`aws cloudformation delete-stack --stack-name wardensec-hub --region ${REGION}`);
    expect(item?.leaves.join(" ")).toContain(`wardensec-state-${ACCOUNT}-abcdefgh`);
    expect(item?.leaves.join(" ")).toContain("KMS");
  });

  it("never names a delete for a stack whose update was put back, and finishes a stuck rollback instead", async () => {
    const back = await found({ hub: { status: "UPDATE_ROLLBACK_COMPLETE" } });
    expect(back.residue.items.find((i) => i.what === "wardensec-hub")).toBeUndefined();
    const stuck = await found({ hub: { status: "UPDATE_ROLLBACK_FAILED" } });
    expect(stuck.residue.items.filter((i) => i.what === "wardensec-hub").map((i) => i.command)).toEqual([
      `aws cloudformation continue-update-rollback --stack-name wardensec-hub --region ${REGION}`,
    ]);
  });

  it("finds a service with two endpoints in one VPC, which nothing else ever notices", async () => {
    const view = await found({
      routes: {
        "ec2:DescribeVpcEndpoints": () => ({
          VpcEndpoints: [
            ...vpcEndpoints(),
            {
              VpcEndpointId: "vpce-0dddddddddddddddd",
              VpcEndpointType: "Interface",
              ServiceName: `com.amazonaws.${REGION}.kms`,
              State: "available",
            },
          ],
        }),
      },
    });
    const dup = view.residue.items.find((i) => i.what.includes("kms"));
    expect(dup?.state).toBe("duplicate");
    expect(dup?.command).toContain("vpce-0dddddddddddddddd");
    expect(dup?.command).toContain("delete-vpc-endpoints");
  });

  it("finds a second endpoint for the global iam service in one VPC", async () => {
    const iam = (id: string) => ({
      VpcEndpointId: id,
      VpcEndpointType: "Interface",
      ServiceName: "com.amazonaws.iam",
      State: "available",
    });
    const view = await found({
      routes: {
        "ec2:DescribeVpcEndpoints": () => ({
          VpcEndpoints: [...vpcEndpoints(), iam("vpce-0dddddddddddddddd"), iam("vpce-0eeeeeeeeeeeeeeee")],
        }),
      },
    });
    const dup = view.residue.items.find((i) => i.what.includes("com.amazonaws.iam"));
    expect(dup?.state).toBe("duplicate");
    expect(dup?.command).toContain("delete-vpc-endpoints");
  });

  // Three gateway endpoints for S3 in one VPC is a supported, common configuration — one per route-table group — and a
  // delete command for two of them tells a non-expert to blackhole S3 for those subnets.
  it("offers no command for endpoints Warden did not install, whatever their service or type", async () => {
    const view = await found({
      routes: {
        "ec2:DescribeVpcEndpoints": () => ({
          VpcEndpoints: [
            ...vpcEndpoints(),
            {
              VpcEndpointId: "vpce-0route2",
              VpcEndpointType: "Gateway",
              ServiceName: `com.amazonaws.${REGION}.s3`,
              State: "available",
            },
            {
              VpcEndpointId: "vpce-0route3",
              VpcEndpointType: "Gateway",
              ServiceName: `com.amazonaws.${REGION}.s3`,
              State: "available",
            },
            {
              VpcEndpointId: "vpce-0theirs1",
              VpcEndpointType: "Interface",
              ServiceName: `com.amazonaws.${REGION}.athena`,
              State: "available",
            },
            {
              VpcEndpointId: "vpce-0theirs2",
              VpcEndpointType: "Interface",
              ServiceName: `com.amazonaws.${REGION}.athena`,
              State: "available",
            },
          ],
        }),
      },
    });
    for (const service of ["s3", "athena"]) {
      const item = view.residue.items.find((i) => i.what.includes(`.${service}`));
      expect(item?.state, service).toBe(NOT_A_WARDEN_DUPLICATE);
      expect(item?.command, service).toBe("");
    }
    expect(view.residue.items.every((i) => !i.command.includes("vpce-0route"))).toBe(true);
  });

  // A failed endpoint is not billed, so grouping it under "both available and both billed" would assert a state that
  // was never read. The block's own rule is that nothing here may.
  it("does not call an endpoint a billed duplicate on the strength of it merely not being deleted", async () => {
    const view = await found({
      routes: {
        "ec2:DescribeVpcEndpoints": () => ({
          VpcEndpoints: [
            ...vpcEndpoints(),
            {
              VpcEndpointId: "vpce-0fffffffffffffff0",
              VpcEndpointType: "Interface",
              ServiceName: `com.amazonaws.${REGION}.kms`,
              State: "failed",
            },
          ],
        }),
      },
    });
    const item = view.residue.items.find((i) => i.what.includes("kms"));
    expect(item?.state).toBe(NOT_A_WARDEN_DUPLICATE);
    expect(item?.command).toBe("");
  });

  // AWS does not specify the order DescribeVpcEndpoints answers in, and the hub pins endpoint ids: keeping whichever
  // came back first could delete the pinned one and keep the stray.
  it("keeps the oldest duplicate and names it, whatever order AWS answered in", async () => {
    const older = {
      VpcEndpointId: "vpce-0zzzzzzzzzzzzzzzz",
      VpcEndpointType: "Interface",
      ServiceName: `com.amazonaws.${REGION}.kms`,
      State: "available",
      CreationTimestamp: new Date("2026-01-01T00:00:00Z"),
    };
    const newer = {
      VpcEndpointId: "vpce-0aaaaaaaaaaaaaaa1",
      VpcEndpointType: "Interface",
      ServiceName: `com.amazonaws.${REGION}.kms`,
      State: "available",
      CreationTimestamp: new Date("2026-06-01T00:00:00Z"),
    };
    for (const order of [
      [newer, older],
      [older, newer],
    ]) {
      const view = await found({
        routes: {
          "ec2:DescribeVpcEndpoints": () => ({
            VpcEndpoints: [...vpcEndpoints({ kms: null }), ...order],
          }),
        },
      });
      const dup = view.residue.items.find((i) => i.what.includes("kms"));
      expect(dup?.keeps).toBe(older.VpcEndpointId);
      expect(dup?.command).toContain(newer.VpcEndpointId);
      expect(dup?.command).not.toContain(older.VpcEndpointId);
    }
  });

  it("does not report a stack that simply does not exist as residue", async () => {
    const view = await found({ hub: null, hubGlobal: null });
    expect(view.residue.items).toEqual([]);
    expect(view.residue.failures).toEqual([]);
  });
});
