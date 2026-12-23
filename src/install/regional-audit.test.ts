import { describe, expect, it } from "vitest";
import { parseGateRequest } from "../gate/api.js";
import { parseRetireRequest, RETIRE_STACK_ORDER } from "../gate/retire/index.js";
import {
  classifyRegionForwarding,
  memberAuditName,
  REGION_REPAIR_COMMAND,
  REGIONAL_AUDIT_CAUSES,
  type RegionalAuditReceipt,
  type RegionalForwardingState,
  readRegionalAuditReceipt,
  regionalAuditParametersMatch,
  regionalAuditRepairChangesMatch,
  regionalForwardingStatus,
  regionRebuildAction,
  summarizeRegionalCoverage,
  WATCH_RULES,
  withAuditStacks,
} from "./regional-audit.js";
import { readRemovalTargets } from "./removal-target.js";

const region = "us-west-2";
const account = "111122223333";
const scope = { partition: "aws", account, region: "eu-west-1", install: "abcd2345" };
const stack = memberAuditName(region) as string;
const id = `arn:aws:cloudformation:${region}:${account}:stack/${stack}/11111111-2222-3333-4444-555555555555`;

describe("regional audit trust bindings", () => {
  it("allows the exact Region request and refuses caller-supplied stack parameters", () => {
    const request = {
      op: "plan",
      release_sha256: "a".repeat(64),
      index_chain: [],
      stack: "wardensec-member-audit",
      region,
      keeper_params: {},
    };
    expect(parseGateRequest(request)).toMatchObject({ ok: true, request: { region } });
    expect(parseGateRequest({ ...request, region: "us-west-2/other" }).ok).toBe(false);
    expect(parseGateRequest({ ...request, stack: "wardensec-hub" }).ok).toBe(false);
    expect(parseGateRequest({ ...request, keeper_params: { HubRegion: "us-east-1" } }).ok).toBe(false);
  });

  it("binds removal to the exact member ARN in the approved Region", () => {
    const targets = Object.fromEntries([...RETIRE_STACK_ORDER.map((name) => [name, null]), [stack, id]]);
    const names = withAuditStacks(RETIRE_STACK_ORDER, targets);
    expect(names[0]).toBe(stack);
    expect(readRemovalTargets(JSON.stringify(targets), scope, names)).toEqual(targets);
    expect(
      readRemovalTargets(JSON.stringify({ ...targets, [stack]: id.replace(region, scope.region) }), scope, names),
    ).toBeNull();
    expect(
      parseRetireRequest({ step: "stacks", decommission_ref: "b".repeat(64), targets }, ["stacks"]),
    ).not.toBeNull();
  });
});

describe("per-Region forwarding truth model", () => {
  const at = "2026-12-05T18:52:00.000Z";
  const receipt = (
    over: Partial<RegionalAuditReceipt> & Pick<RegionalAuditReceipt, "region" | "state">,
  ): RegionalAuditReceipt => ({
    at,
    stack_id:
      over.state === "deployed"
        ? `arn:aws:cloudformation:${over.region}:${account}:stack/wardensec-member-audit-${over.region}/1`
        : null,
    cause: over.state === "failed" ? REGIONAL_AUDIT_CAUSES.absent : null,
    next_step: over.state === "failed" ? "inspect_stack_events" : "wait_for_event",
    ...over,
  });

  const cases: readonly {
    name: string;
    input: Parameters<typeof classifyRegionForwarding>[0];
    wantState: RegionalForwardingState;
    wantLabel: string;
    wantKind?: string;
    hasAction: boolean;
    wantAction?: string;
  }[] = [
    {
      name: "home Region with live receipts is receiving (never Not yet receiving)",
      input: { region: "us-east-1", isHome: true, optedOut: false, lastReceiptAt: "2026-12-05T18:33:00.000Z" },
      wantState: "receiving",
      wantLabel: "Receiving",
      hasAction: false,
    },
    {
      name: "deployed remote Region with live receipts is receiving",
      input: {
        region: "eu-west-1",
        isHome: false,
        optedOut: false,
        lastReceiptAt: "2026-12-05T18:50:00.000Z",
        deployment: receipt({ region: "eu-west-1", state: "deployed" }),
      },
      wantState: "receiving",
      wantLabel: "Receiving",
      hasAction: false,
    },
    {
      name: "deployed remote Region with no events yet is deployed_quiet",
      input: {
        region: "ap-northeast-1",
        isHome: false,
        optedOut: false,
        lastReceiptAt: null,
        deployment: receipt({ region: "ap-northeast-1", state: "deployed" }),
      },
      wantState: "deployed_quiet",
      wantLabel: "Forwarder on, no events yet",
      hasAction: false,
    },
    {
      name: "absent remote Region is not_deployed with repair action",
      input: {
        region: "ap-south-1",
        isHome: false,
        optedOut: false,
        lastReceiptAt: null,
        deployment: receipt({ region: "ap-south-1", state: "failed", cause: REGIONAL_AUDIT_CAUSES.absent }),
      },
      wantState: "not_deployed",
      wantLabel: "No forwarder",
      wantKind: "absent",
      hasAction: true,
    },
    {
      name: "half-made REVIEW_IN_PROGRESS stack is not_deployed with distinct half_made label",
      input: {
        region: "ap-northeast-2",
        isHome: false,
        optedOut: false,
        lastReceiptAt: null,
        deployment: receipt({
          region: "ap-northeast-2",
          state: "failed",
          cause: REGIONAL_AUDIT_CAUSES.reviewInProgress,
          stack_id: `arn:aws:cloudformation:ap-northeast-2:${account}:stack/wardensec-member-audit-ap-northeast-2/2`,
        }),
      },
      wantState: "not_deployed",
      wantLabel: "Half-made: change set not executed",
      wantKind: "half_made",
      hasAction: true,
    },
    {
      name: "existing stack missing EventBridge rules is not_deployed (rules_missing)",
      input: {
        region: "eu-central-1",
        isHome: false,
        optedOut: false,
        lastReceiptAt: null,
        deployment: receipt({ region: "eu-central-1", state: "deployed" }),
        rulesVerified: false,
      },
      wantState: "not_deployed",
      wantLabel: "Forwarding rules missing",
      wantKind: "rules_missing",
      hasAction: true,
      wantAction: regionRebuildAction("eu-central-1"),
    },
    {
      name: "refused forwarder repair recommends rebuilding the Region stack, never refresh",
      input: {
        region: "eu-west-2",
        isHome: false,
        optedOut: false,
        lastReceiptAt: null,
        deployment: receipt({
          region: "eu-west-2",
          state: "failed",
          cause: REGIONAL_AUDIT_CAUSES.repairRefused,
          stack_id: `arn:aws:cloudformation:eu-west-2:${account}:stack/wardensec-member-audit-eu-west-2/9`,
        }),
      },
      wantState: "not_deployed",
      wantLabel: "Forwarder repair refused",
      wantKind: "drifted",
      hasAction: true,
      wantAction: regionRebuildAction("eu-west-2"),
    },
    {
      name: "opted-out Region is opted_out",
      input: { region: "sa-east-1", isHome: false, optedOut: true, lastReceiptAt: null },
      wantState: "opted_out",
      wantLabel: "Opted out of forwarding",
      hasAction: false,
    },
    {
      name: "stack read failure is unread (distinct from not_deployed and deployed_quiet)",
      input: {
        region: "ca-central-1",
        isHome: false,
        optedOut: false,
        lastReceiptAt: null,
        deployment: receipt({ region: "ca-central-1", state: "failed", cause: REGIONAL_AUDIT_CAUSES.readFailed }),
      },
      wantState: "unread",
      wantLabel: "Could not read forwarding status",
      hasAction: false,
    },
    {
      name: "receipt read failure on home Region is unread",
      input: { region: "us-east-1", isHome: true, optedOut: false, lastReceiptAt: null, readFailed: true },
      wantState: "unread",
      wantLabel: "Could not read forwarding status",
      hasAction: false,
    },
  ];

  it.each(cases)("classifies $name", (c) => {
    const out = regionalForwardingStatus(c.input);
    expect(out.state).toBe(c.wantState);
    expect(out.label).toBe(c.wantLabel);
    expect(out.label).not.toContain("Not yet receiving");
    if (c.wantKind !== undefined) expect(out.notDeployedKind).toBe(c.wantKind);
    expect(out.action).toBe(c.hasAction ? (c.wantAction ?? REGION_REPAIR_COMMAND) : null);
  });

  it("omits the summary refresh trigger when every missing Region needs a stack rebuild", () => {
    const missingRules = classifyRegionForwarding({
      region: "eu-central-1",
      isHome: false,
      optedOut: false,
      lastReceiptAt: null,
      deployment: receipt({ region: "eu-central-1", state: "failed", cause: REGIONAL_AUDIT_CAUSES.rulesMissing }),
    });
    const summary = summarizeRegionalCoverage([
      classifyRegionForwarding({ region: "us-east-1", isHome: true, optedOut: false, lastReceiptAt: at }),
      missingRules,
    ]);
    expect(summary.not_deployed).toEqual(["eu-central-1"]);
    expect(summary.repairCommand).toBeNull();
  });

  it("never collapses not_deployed and unread into the same label or bucket", () => {
    const missing = classifyRegionForwarding({
      region: "us-west-1",
      isHome: false,
      optedOut: false,
      lastReceiptAt: null,
    });
    const unread = classifyRegionForwarding({
      region: "us-west-2",
      isHome: false,
      optedOut: false,
      lastReceiptAt: null,
      readFailed: true,
    });
    expect(missing.state).toBe("not_deployed");
    expect(unread.state).toBe("unread");
    expect(missing.label).not.toBe(unread.label);
    const summary = summarizeRegionalCoverage([
      classifyRegionForwarding({ region: "us-east-1", isHome: true, optedOut: false, lastReceiptAt: at }),
      missing,
      unread,
      classifyRegionForwarding({ region: "sa-east-1", isHome: false, optedOut: true, lastReceiptAt: null }),
    ]);
    expect(summary).toMatchObject({
      total: 3,
      covered: 1,
      receiving: ["us-east-1"],
      not_deployed: ["us-west-1"],
      unread: ["us-west-2"],
      opted_out: ["sa-east-1"],
      repairCommand: REGION_REPAIR_COMMAND,
    });
    expect(summary.summaryLine).toBe("1 of 3 Regions covered; missing: us-west-1; unread: us-west-2.");
  });

  it("classifies a drifted stack receipt as not_deployed with a repair action, never covered", () => {
    const out = classifyRegionForwarding({
      region: "eu-west-1",
      isHome: false,
      optedOut: false,
      lastReceiptAt: at,
      deployment: receipt({
        region: "eu-west-1",
        state: "failed",
        cause: REGIONAL_AUDIT_CAUSES.drifted,
        stack_id: `arn:aws:cloudformation:eu-west-1:${account}:stack/wardensec-member-audit-eu-west-1/3`,
      }),
    });
    expect(out.state).toBe("not_deployed");
    expect(out.notDeployedKind).toBe("drifted");
    expect(out.action).toBe(REGION_REPAIR_COMMAND);
  });

  it("keeps RegionalAuditReceipt wire format 6-field compatible for all cause codes", () => {
    for (const cause of Object.values(REGIONAL_AUDIT_CAUSES)) {
      const encoded = new TextEncoder().encode(
        JSON.stringify({
          region: "ap-northeast-2",
          at,
          state: "failed",
          stack_id: null,
          cause,
          next_step: "inspect_stack_events",
        } satisfies RegionalAuditReceipt),
      );
      expect(readRegionalAuditReceipt(encoded)).toEqual({
        region: "ap-northeast-2",
        at,
        state: "failed",
        stack_id: null,
        cause,
        next_step: "inspect_stack_events",
      });
    }
  });
});

describe("approved-configuration comparison", () => {
  const approved: Readonly<Record<string, string>> = {
    InstallId: "abcd2345",
    HubAccountId: account,
    HubRegion: "us-east-1",
    GlobalRegion: "us-east-1",
    HubClusterName: "",
    TrailLogGroupName: "/wardensec/trail",
    StateBucketName: `wardensec-state-${account}-abcd2345`,
    VpceIds: "",
    NatEgressCidrs: "",
    ReconEnabled: "no",
    RegionalAuditOnly: "yes",
  };
  const live = (over: Record<string, string | null> = {}) =>
    Object.entries({ ...approved, ...over }).map(([key, value]) => ({ key, value }));

  it("matches only the exact approved set; empty, wrong, extra or masked parameters never match", () => {
    expect(regionalAuditParametersMatch(live(), approved)).toBe(true);
    expect(regionalAuditParametersMatch([], approved)).toBe(false);
    expect(regionalAuditParametersMatch(live({ RegionalAuditOnly: "no" }), approved)).toBe(false);
    expect(regionalAuditParametersMatch(live({ TrailLogGroupName: "/other" }), approved)).toBe(false);
    expect(regionalAuditParametersMatch(live({ TrailLogGroupName: null }), approved)).toBe(false);
    expect(regionalAuditParametersMatch(live({ ReconEnabled: "yes" }), approved)).toBe(false);
    // Template-defaulted extras at their defaults are the same configuration; off-default is not.
    expect(regionalAuditParametersMatch(live({ ManagedBy: "cloudformation" }), approved)).toBe(true);
    expect(regionalAuditParametersMatch(live({ ManagedBy: "someone-else" }), approved)).toBe(false);
    expect(regionalAuditParametersMatch(live({ SbomExportAccount: "other-account" }), approved)).toBe(false);
    expect(regionalAuditParametersMatch([...live(), { key: "InstallId", value: "abcd2345" }], approved)).toBe(false);
    expect(regionalAuditParametersMatch(live({ UnknownParameter: "x" }), approved)).toBe(false);
  });

  it("repair change sets touch only the three forwarding rules, by Add or Modify", () => {
    const row = (logical_id: string, action = "Modify", resource_type = "AWS::Events::Rule") => ({
      logical_id,
      action,
      resource_type,
    });
    expect(regionalAuditRepairChangesMatch([row("TrailForwarder")])).toBe(true);
    expect(regionalAuditRepairChangesMatch(Object.keys(WATCH_RULES).map((id) => row(id, "Add")))).toBe(true);
    expect(regionalAuditRepairChangesMatch([])).toBe(false);
    expect(regionalAuditRepairChangesMatch([row("TrailForwarder", "Remove")])).toBe(false);
    expect(regionalAuditRepairChangesMatch([row("TrailForwarder"), row("TrailForwarder")])).toBe(false);
    expect(regionalAuditRepairChangesMatch([row("SpokeRole", "Modify", "AWS::IAM::Role")])).toBe(false);
    expect(regionalAuditRepairChangesMatch([row("TrailRecon", "Add")])).toBe(false);
  });
});
