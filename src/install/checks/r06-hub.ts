import { z } from "zod";
import { vpcCidrs } from "../../launch/address.js";
import { INSTALL_ID_PATTERN } from "../../model/install-id.js";
import { subscriptionCounts } from "../../notify/subscription-counts.js";
import { isNotFound } from "../aws.js";
import { callAllListed } from "../aws-call.js";
import { ENDPOINT_INGRESS_CIDRS } from "../cidr-patterns.js";
import {
  type Evidence,
  edgeParameter,
  evidenceOf,
  fixOf,
  githubRepository,
  hubStack,
  needsOf,
  type OperatorRoleKey,
  operatorRoleName,
  principalShort,
  type RowDeps,
  readRole,
  readStack,
  releaseTemplate,
  rowResult,
  type StackRecord,
  trailEvents,
  tryLink,
} from "../context.js";
import {
  HUB_GLOBAL_PARAMETERS_ADDED,
  HUB_LAUNCH_PARAMETERS,
  HUB_LAUNCH_SPEC,
  HUB_PARAMETERS_ADDED,
  HUB_REQUIRED_PARAMETERS,
  type HubLaunchParameter,
  STACK_NAMES,
} from "../contract.js";
import { INSTALL_SECTIONS, R6, utcDay } from "../copy.js";
import { installDocUrl, snsTopicUrl } from "../links.js";
import { quickCreateUrl, switchRoleUrl, updateStackUrl } from "../urls.js";
import type { CheckResult, InstallCheck, InstallContext } from "./types.js";

// R6.

const TemplateSummary = z.object({ Parameters: z.array(z.object({ ParameterKey: z.string().optional() })).optional() });
const StackEvents = z.object({
  StackEvents: z
    .array(
      z.object({
        Timestamp: z.date().optional(),
        ResourceStatus: z.string().optional(),
        ResourceStatusReason: z.string().optional(),
      }),
    )
    .optional(),
});
const PodIdentityAssociations = z.object({
  associations: z.array(z.object({ associationId: z.string().optional() })).optional(),
});
const Subscriptions = z.object({
  Subscriptions: z.array(z.object({ SubscriptionArn: z.string().optional() })).optional(),
});

const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;
const ORG_ID = /^o-[a-z0-9]{10,32}$/;
const VPC_ID = /^vpc-[0-9a-f]{8,17}$/;
const CLUSTER_NAME = /^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const OIDC_HOST = /^oidc\.eks\.[a-z0-9-]+\.amazonaws\.com\/id\/[A-Z0-9]{8,64}$/;

const topicName = (arn: string): string => arn.split(":").pop() ?? arn;

export const HUB_TEMPLATE_PARAMETERS = ["ConsoleEnabled", ...HUB_PARAMETERS_ADDED.map((p) => p.name)] as const;
export const CONSOLE_SERVICE_ACCOUNT = { namespace: "wardensec", serviceAccount: "wardensec-console" } as const;

export function r06Hub(deps: RowDeps): InstallCheck {
  return { id: "R6", needs: needsOf("R6"), phase: 1, run: (ctx) => checkHub(deps, ctx) };
}

// ---- the hub's launch link ----

const DescribeClusterOidc = z.object({
  cluster: z
    .object({ identity: z.object({ oidc: z.object({ issuer: z.string().optional() }).optional() }).optional() })
    .optional(),
});
const OidcProvider = z.object({ Url: z.string().optional() });
const OrganizationId = z.object({
  Organization: z
    .object({
      Id: z.string().optional(),
      MasterAccountId: z.string().optional(),
    })
    .optional(),
});

// The optional roles INSTALL Step 6 creates, whose hub parameters carry their names.
const OPERATOR_ROLE_KEYS = ["AnalystRoleName", "OperatorRoleName"] as const satisfies readonly (OperatorRoleKey &
  HubLaunchParameter)[];

// A read whose failure costs one prefilled box and nothing else: a denied or missing answer leaves that box for the
// operator, and the fix sentence then names it among the ones they must answer.
async function orNull<T>(read: () => Promise<T>): Promise<T | null> {
  try {
    return await read();
  } catch {
    return null;
  }
}

// What the responder already knows about the hub it is asking the operator to launch.
export async function hubLaunchParameters(
  deps: RowDeps,
  ctx: InstallContext,
): Promise<Partial<Record<HubLaunchParameter, string>>> {
  const s = deps.settings;
  const found: Partial<Record<HubLaunchParameter, string>> = {};
  const set = (name: HubLaunchParameter, value: string | null | undefined) => {
    if (value !== null && value !== undefined && value !== "") found[name] = value;
  };
  const keep = (value: string, ok: (v: string) => boolean): string | null => {
    const trimmed = value.trim();
    return trimmed !== "" && ok(trimmed) ? trimmed : null;
  };

  set(
    "InstallId",
    keep(edgeParameter(ctx, "InstallId"), (v) => INSTALL_ID_PATTERN.test(v)),
  );
  set(
    "ClusterName",
    keep(s.clusterName, (v) => CLUSTER_NAME.test(v)),
  );
  set(
    "VpcId",
    keep(edgeParameter(ctx, "VpcId"), (v) => VPC_ID.test(v)),
  );
  // NatEgressCidrs, EndpointSubnetIds and RouteTableIds were the edge's setup-page network, which the edge does not
  // takes.
  set(
    "ReviewedCapabilities",
    keep(edgeParameter(ctx, "ReviewedCapabilities"), (v) => SHA256.test(v)),
  );
  // R6 itself refuses a hub without the console, so the link that creates the hub says it once.
  set("ConsoleEnabled", "true");

  const [organization, cluster, vpcs, base, roles] = await Promise.all([
    ctx.aws.call("organizations", "DescribeOrganization", {}, OrganizationId).then(
      (value) => ({ value, notInUse: false }),
      (e: unknown) => ({ value: null, notInUse: isNotFound(e, "AWSOrganizationsNotInUseException") }),
    ),
    orNull(() => ctx.aws.call("eks", "DescribeCluster", { name: s.clusterName }, DescribeClusterOidc)),
    orNull(() => vpcCidrs(ctx.aws, edgeParameter(ctx, "VpcId"))),
    orNull(() => readStack(ctx.aws, STACK_NAMES.base)),
    Promise.all([
      // Optional: IAM answering that the role does not exist is the answer "none", linked empty; a read that failed is
      // not that answer and leaves the box for a person.
      ...OPERATOR_ROLE_KEYS.map(async (key) => {
        const name = operatorRoleName(null, key);
        const role = await readRole(ctx, name).then(
          (r) => (r === null ? "" : r.name),
          () => null,
        );
        return [key, role] as const;
      }),
    ]),
  ]);

  // An account in no organization is a complete install: empty is the value read, and it goes in the link as read. Any
  // other failed read leaves the box blank for a person, never to the template's default.
  const management = organization.value?.Organization?.MasterAccountId;
  if (organization.notInUse) found.ManagementAccount = "false";
  else if (management && /^[0-9]{12}$/.test(management)) found.ManagementAccount = String(management === s.account);
  if (organization.notInUse) found.OrgId = "";
  else
    set(
      "OrgId",
      keep(organization.value?.Organization?.Id ?? "", (v) => ORG_ID.test(v)),
    );
  set(
    "EndpointIngressCidr",
    keep((vpcs ?? []).join(","), (v) => ENDPOINT_INGRESS_CIDRS.test(v)),
  );
  for (const name of ["LedgerKeyArn", "SecretsKeyArn"] as const)
    set(
      name,
      keep(
        base?.outputs[name] ?? "",
        (v) =>
          v.startsWith(`arn:aws:kms:${s.region}:${s.account}:key/`) &&
          /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(v.split("/")[1] ?? ""),
      ),
    );
  for (const [key, value] of roles) {
    if (value === "") found[key] = "";
    else if (value !== null) set(key, value);
  }

  const issuerHost = keep((cluster?.cluster?.identity?.oidc?.issuer ?? "").replace(/^https:\/\//, ""), (v) =>
    OIDC_HOST.test(v),
  );
  set("OidcIssuerHost", issuerHost);
  if (issuerHost !== null) {
    // The ARN is only offered once IAM confirms the provider exists: INSTALL Step 5 creates it, and a link that fills
    // in an ARN for a provider that is not there would fail the launch at the last screen.
    const arn = `arn:aws:iam::${s.account}:oidc-provider/${issuerHost}`;
    const provider = await orNull(() =>
      ctx.aws.call("iam", "GetOpenIDConnectProvider", { OpenIDConnectProviderArn: arn }, OidcProvider),
    );
    if (provider !== null) set("OidcProviderArn", arn);
  }
  return found;
}

// The boxes still waiting on a person, in the template's own order.
export function hubBlanks(filled: Partial<Record<HubLaunchParameter, string>>): string[] {
  const out: string[] = [];
  for (const name of HUB_REQUIRED_PARAMETERS) {
    if (name === "OidcProviderArn" && filled.OrgId === undefined) out.push("OrgId");
    if (name === "OidcProviderArn") for (const key of OPERATOR_ROLE_KEYS) if (filled[key] === undefined) out.push(key);
    if (filled[name as HubLaunchParameter] === undefined) out.push(name);
  }
  return out;
}

async function declaredParameters(ctx: InstallContext, stackName: string, region?: string): Promise<Set<string>> {
  const summary = await ctx.aws.call(
    "cloudformation",
    "GetTemplateSummary",
    { StackName: stackName },
    TemplateSummary,
    region === undefined ? undefined : { region },
  );
  return new Set((summary.Parameters ?? []).map((p) => p.ParameterKey ?? ""));
}

async function lastFailure(ctx: InstallContext, hub: StackRecord): Promise<string> {
  const events = await ctx.aws.call("cloudformation", "DescribeStackEvents", { StackName: hub.name }, StackEvents);
  return (
    (events.StackEvents ?? []).find(
      (e) => (e.ResourceStatus ?? "").endsWith("_FAILED") && (e.ResourceStatusReason ?? "") !== "",
    )?.ResourceStatusReason ?? ""
  );
}

async function checkHub(deps: RowDeps, ctx: InstallContext): Promise<CheckResult> {
  const s = deps.settings;
  const hub = await hubStack(ctx);
  const iac = operatorRoleName(hub, "IacDeployRoleName");
  const asIac = (redirect: string | undefined) =>
    tryLink(() => switchRoleUrl({ account: s.account, roleName: iac, redirectUri: redirect }));
  const hubTemplate = releaseTemplate(ctx, deps, "hub");

  if (hub === null) {
    const filled = await hubLaunchParameters(deps, ctx);
    const parameters: Record<string, string> = {};
    for (const name of HUB_LAUNCH_PARAMETERS) {
      const value = filled[name];
      if (value !== undefined) parameters[name] = value;
    }
    const launch =
      hubTemplate === undefined
        ? undefined
        : tryLink(() =>
            quickCreateUrl({
              region: s.region,
              templateUrl: hubTemplate,
              stackName: STACK_NAMES.hub,
              parameters,
              spec: HUB_LAUNCH_SPEC,
            }),
          );
    const blanks = hubBlanks(filled);
    // What each blank is, as evidence rather than in the fix: a fix is capped at 400 characters, and three parameter
    // names with no definitions is how a NoEcho value gets typed wrong.
    const help: Evidence[] = [...blanks, "StateRetentionDays"].map((name) => {
      const h = R6.blankHelp[name];
      return evidenceOf(name, typeof h === "function" ? h(s.clusterName) : (h ?? name));
    });
    const repo = await githubRepository(ctx);
    if (repo !== null) {
      help.push(evidenceOf(R6.stepLabel, R6.stepValue, installDocUrl(INSTALL_SECTIONS.hub)));
    }
    return rowResult(
      ctx,
      "R6",
      "needs_you",
      R6.noHub(iac),
      help,
      fixOf(R6.noHubFix("INSTALL Step 9", Object.keys(parameters).length, blanks), asIac(launch)),
    );
  }
  const updateLink = asIac(
    tryLink(() => updateStackUrl({ region: s.region, stackId: hub.id, templateUrl: hubTemplate })),
  );
  if (/_IN_PROGRESS$/.test(hub.status)) {
    return rowResult(ctx, "R6", "waiting", R6.inProgress(hub.name, hub.status), [], fixOf(R6.inProgressFix));
  }
  if (
    hub.status === "UPDATE_ROLLBACK_COMPLETE" ||
    hub.status === "ROLLBACK_COMPLETE" ||
    hub.status.endsWith("_FAILED")
  ) {
    const reason = await lastFailure(ctx, hub);
    if (/AccessDenied/i.test(reason) && reason.includes("s3:PutBucketPolicy")) {
      const since = new Date((hub.lastUpdatedAt ?? hub.createdAt).getTime() - 3600_000);
      const updates = await trailEvents(ctx, { key: "EventName", value: "UpdateStack" }, since);
      const attempt = [...updates]
        .reverse()
        .find((e) => e.principal !== null && (e.request.stackName === hub.name || e.request.stackName === hub.id));
      const who =
        attempt?.principal === null || attempt === undefined
          ? "a principal CloudTrail did not name"
          : principalShort(attempt.principal);
      return rowResult(
        ctx,
        "R6",
        "problem",
        R6.lastUpdateDenied(who, iac),
        [],
        fixOf(R6.changeSetFix(iac), updateLink),
      );
    }
    return rowResult(
      ctx,
      "R6",
      "problem",
      R6.lastUpdateFailed(hub.status, reason || hub.status),
      [],
      fixOf(R6.changeSetFix(iac), updateLink),
    );
  }

  const declared = await declaredParameters(ctx, hub.name);
  const absent = HUB_TEMPLATE_PARAMETERS.find((p) => !declared.has(p));
  if (absent !== undefined) {
    const day = utcDay(hub.lastUpdatedAt ?? hub.createdAt);
    return rowResult(
      ctx,
      "R6",
      "needs_you",
      R6.oldTemplate(day, absent, iac),
      [],
      fixOf(R6.changeSetFix(iac), updateLink),
    );
  }
  if (hub.parameters.ConsoleEnabled !== "true") {
    return rowResult(ctx, "R6", "needs_you", R6.consoleOff(iac), [], fixOf(R6.changeSetFix(iac), updateLink));
  }
  const evidence: Evidence[] = [
    { label: R6.hubLabel, value: R6.hubDone(hub.status, hub.lastUpdatedAt ?? hub.createdAt) },
  ];

  const topic = hub.outputs.PagerTopicArn ?? "";
  const [associations, subscriptions] = await Promise.all([
    deps.hosting === "ecs"
      ? null
      : ctx.aws.call(
          "eks",
          "ListPodIdentityAssociations",
          { clusterName: s.clusterName, ...CONSOLE_SERVICE_ACCOUNT },
          PodIdentityAssociations,
        ),
    topic === ""
      ? Promise.resolve(null)
      : callAllListed(ctx.aws, "sns", "ListSubscriptionsByTopic", { TopicArn: topic }, Subscriptions, "Subscriptions"),
  ]);
  if (associations !== null && (associations.associations ?? []).length === 0) {
    return rowResult(
      ctx,
      "R6",
      "problem",
      R6.noAssociation(s.clusterName),
      evidence,
      fixOf(R6.noAssociationFix, updateLink),
    );
  }
  evidence.push({ label: R6.consoleLabel, value: associations === null ? R6.consoleEcs : R6.consoleDone });
  if (subscriptions === null) {
    return rowResult(ctx, "R6", "problem", R6.noPagerTopic, evidence, fixOf(R6.changeSetFix(iac), updateLink));
  }
  const counts = subscriptionCounts(
    (subscriptions.Subscriptions ?? []).map(({ SubscriptionArn: arn }) => {
      if (arn === "PendingConfirmation") return "pending";
      return arn?.startsWith(`${topic}:`) ? "confirmed" : "gone";
    }),
  );
  evidence.push({ label: R6.pagerLabel, value: R6.pagerDone(counts.confirmed, counts.pending) });
  if (counts.confirmed === 0) {
    const name = topicName(topic);
    return rowResult(
      ctx,
      "R6",
      "needs_you",
      R6.pagerUnconfirmed(name),
      evidence,
      fixOf(
        R6.pagerUnconfirmedFix,
        tryLink(() => snsTopicUrl(topic)),
      ),
    );
  }

  // Where this edge's own six watchers publish.
  const edgeTopic = ctx.stack.outputs.AlertTopicArn ?? "";
  if (edgeTopic !== "" && edgeTopic !== topic) {
    let live = 0;
    try {
      const own = await callAllListed(
        ctx.aws,
        "sns",
        "ListSubscriptionsByTopic",
        { TopicArn: edgeTopic },
        Subscriptions,
        "Subscriptions",
      );
      live = (own.Subscriptions ?? []).filter((x) => (x.SubscriptionArn ?? "").startsWith("arn:")).length;
    } catch (e) {
      if (!isNotFound(e, "NotFound", "NotFoundException", "InvalidParameter")) throw e;
    }
    evidence.push({ label: R6.edgeAlertsLabel, value: R6.edgeAlertsOwn(topicName(edgeTopic), live) });
    return rowResult(
      ctx,
      "R6",
      "needs_you",
      R6.edgeAlertsElsewhere(topicName(edgeTopic), topicName(topic)),
      evidence,
      // As the deploy role, not as the admin user: flipping PagerTopicArn rewrites AlarmActions on the edge's five
      // alarms, and the org guard denies cloudwatch:PutMetricAlarm on wardensec-* alarms to every principal but
      // <IAC_DEPLOY_ROLE> and the StackSet roles.
      fixOf(
        R6.edgeAlertsFix(iac, ctx.stack.stackName, topic),
        asIac(tryLink(() => updateStackUrl({ region: s.region, stackId: ctx.stack.stackId }))),
        `PagerTopicArn=${topic}`,
      ),
    );
  }
  evidence.push({ label: R6.edgeAlertsLabel, value: R6.edgeAlertsShared(topicName(topic)) });

  const named = hub.parameters.GlobalRegion ?? "";
  const globalRegion = REGION.test(named) ? named : "us-east-1";
  const zoneId = edgeParameter(ctx, "ZoneId");
  const globalFix = fixOf(R6.globalFix(iac, zoneId), asIac(undefined));
  let global: StackRecord | null;
  try {
    global = await readStack(ctx.aws, STACK_NAMES.hubGlobal, globalRegion);
  } catch (e) {
    if (!isNotFound(e, "ValidationError")) throw e;
    global = null;
  }
  if (global === null) return rowResult(ctx, "R6", "needs_you", R6.noGlobal(globalRegion), evidence, globalFix);
  if (/_IN_PROGRESS$/.test(global.status))
    return rowResult(
      ctx,
      "R6",
      "waiting",
      R6.inProgress(global.name, global.status),
      evidence,
      fixOf(R6.inProgressFix),
    );
  if (global.status !== "CREATE_COMPLETE" && global.status !== "UPDATE_COMPLETE")
    return rowResult(ctx, "R6", "problem", R6.inProgress(global.name, global.status), evidence, globalFix);
  const globalDeclared = await declaredParameters(ctx, global.name, globalRegion);
  if (!HUB_GLOBAL_PARAMETERS_ADDED.every((p) => globalDeclared.has(p.name))) {
    return rowResult(ctx, "R6", "needs_you", R6.globalOld(globalRegion), evidence, globalFix);
  }
  const zones = (global.parameters.EdgeZoneIds ?? "").split(",").map((z) => z.trim());
  if (deps.watcherZones) {
    try {
      const inventory = await deps.watcherZones(zoneId);
      const [missing] = inventory.missing;
      if (missing)
        return rowResult(
          ctx,
          "R6",
          "needs_you",
          R6.globalZone(missing, globalRegion),
          evidence,
          fixOf(R6.globalFix(iac, missing), asIac(undefined)),
        );
    } catch (error) {
      return rowResult(
        ctx,
        "R6",
        "waiting",
        error instanceof Error ? error.message : "A07 watcher inventory unread. Resume setup.",
        evidence,
        fixOf("Resume setup to check the global watcher zones again."),
      );
    }
  }
  if (!zones.includes(zoneId)) {
    return rowResult(ctx, "R6", "needs_you", R6.globalZone(zoneId, globalRegion), evidence, globalFix);
  }
  evidence.push({ label: R6.globalLabel, value: R6.globalDone(global.status, globalRegion) });
  return rowResult(ctx, "R6", "done", R6.done, evidence);
}
