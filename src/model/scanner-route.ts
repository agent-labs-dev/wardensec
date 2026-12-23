import type { FoldState } from "../authority/kernel/fold.js";
import type { Enabled, Grant, Lane, ModelTargetV1 } from "../authority/kernel/policykeys/model-target.js";
import { isModelTarget, LANES } from "../authority/kernel/policykeys/model-target.js";
import { notRead, type Read, read } from "./estate-read.js";

/** Installed scanners never use the legacy shared model route. */
export const INSTALLED_SCANNER_WITHOUT_MODEL_ROUTE = true;

export const MODEL_GRANT_PARAMS = ["AgentModelArns", "AgentRoutedModelArns"] as const;

export function unavailableModelParameter(stack: string, name: string): boolean {
  return INSTALLED_SCANNER_WITHOUT_MODEL_ROUTE && stack === "hub" && MODEL_GRANT_PARAMS.some((p) => p === name);
}

export function signedModelRuleDeclared(fold: Pick<FoldState, "trust"> | null | undefined): boolean {
  return fold?.trust?.adopted?.fold_rules?.includes("model_target_v1") === true;
}

const STS_LIMIT = 2_048;
const IAM_ROLE_LIMIT = 10_240;
const ENDPOINT_LIMIT = 20_480;
const PARAMETER_LIMIT = 4_096;
const VERSION = "2012-10-17";
const ENDPOINT_DENY = {
  Effect: "Deny",
  Principal: "*",
  Action: "bedrock:InvokeModel",
  Resource: "*",
  Condition: { Null: { "aws:PrincipalArn": "true" } },
};

export type ModelRouteScope = {
  readonly partition: string;
  readonly account: string;
  readonly region: string;
  readonly installId: string;
};

export type SignedModelRoute = {
  readonly choice: ModelTargetV1 & { readonly target: Enabled };
  readonly roleName: string;
  readonly roleArn: string;
  readonly boundaryArn: string;
  readonly policy: string;
  readonly endpointStatements: string;
  readonly partition: string;
};

export const MODEL_LANE_BOUNDARY = "Wardensec-Boundary-ModelLane";

export function modelLaneBoundaryPolicy(partition: string): string {
  return JSON.stringify({
    Version: VERSION,
    Statement: [{ Effect: "Allow", Action: "bedrock:InvokeModel", Resource: `arn:${partition}:bedrock:*:*:*` }],
  });
}

export const SIGNED_MODEL_FIELDS = [
  "Revision",
  "Role",
  "DirectArn",
  "BackingArns",
  "GlobalArn",
  "EndpointBackingArns",
] as const;
const LANE_LABELS = { lead: "Lead", triage: "Triage", hunt: "Hunt", refuter: "Refuter" } as const;
type ModelField = (typeof SIGNED_MODEL_FIELDS)[number];
export type ModelLaneParam = `ModelLane${Capitalize<Lane>}${ModelField}`;

export function modelLaneParam(lane: Lane, field: ModelField): ModelLaneParam {
  return `ModelLane${LANE_LABELS[lane]}${field}`;
}

const modelParams: ReadonlySet<string> = new Set(
  LANES.flatMap((lane) => SIGNED_MODEL_FIELDS.map((field) => modelLaneParam(lane, field))),
);

export function isSignedModelParameter(stack: string, name: string): boolean {
  return stack === "hub" && modelParams.has(name);
}

export function modelLaneRoleName(lane: Lane, revision: string): string {
  return `Wardensec-Model-${lane}-${revision.slice(0, 39)}`;
}

/** The template owns the invocation action and conditions. These values only select signed resources. */
export function templateModelLaneRoleName(lane: Lane): string {
  return modelLaneRoleName(lane, "0".repeat(64));
}

export function modelLaneValues(route: SignedModelRoute): Record<string, string> {
  const { ref, target } = route.choice;
  const backing = target.grants.find((g) => g.profileArn !== null && g.requestedRegion === null);
  const global = target.grants.find((g) => g.requestedRegion === "unspecified");
  return {
    [modelLaneParam(ref.lane, "Revision")]: ref.revision,
    [modelLaneParam(ref.lane, "Role")]: route.roleName,
    [modelLaneParam(ref.lane, "DirectArn")]: target.directArn,
    [modelLaneParam(ref.lane, "BackingArns")]: backing?.resources.join(",") ?? "",
    [modelLaneParam(ref.lane, "GlobalArn")]: global?.resources[0] ?? "",
    [modelLaneParam(ref.lane, "EndpointBackingArns")]: target.grants
      .flatMap((g) => (g.profileArn === null ? [] : g.resources))
      .sort()
      .join(","),
  };
}

export function inactiveModelLaneValues(lane: Lane): Record<string, string> {
  return Object.fromEntries(
    SIGNED_MODEL_FIELDS.map((field) => [
      modelLaneParam(lane, field),
      field === "Role" ? templateModelLaneRoleName(lane) : "",
    ]),
  );
}

function statement(grant: Grant) {
  const condition = {
    ...(grant.profileArn === null ? {} : { ArnEquals: { "bedrock:InferenceProfileArn": grant.profileArn } }),
    ...(grant.requestedRegion === null ? {} : { StringEquals: { "aws:RequestedRegion": grant.requestedRegion } }),
  };
  return {
    Effect: "Allow",
    Action: grant.action,
    Resource: grant.resources,
    ...(Object.keys(condition).length === 0 ? {} : { Condition: condition }),
  };
}

/** Keep the role and session on the same exact grant relationships. */
export function renderSignedModelRoute(choice: ModelTargetV1, scope: ModelRouteScope): Read<SignedModelRoute> {
  if (
    !isModelTarget(choice) ||
    choice.target.kind === "off" ||
    choice.ref.installId !== scope.installId ||
    choice.ref.accountId !== scope.account ||
    choice.target.sourceRegion !== scope.region ||
    !choice.target.directArn.startsWith(`arn:${scope.partition}:`)
  ) {
    return notRead("signed model route");
  }
  const target = choice.target;
  if (target.kind === "marketplace") return notRead("marketplace endpoint scope has not been verified");
  const statements = [...target.grants]
    .sort(
      (a, b) =>
        Number(a.profileArn !== null) -
        Number(b.profileArn !== null) +
        Number(a.requestedRegion !== null) -
        Number(b.requestedRegion !== null),
    )
    .map(statement);
  const policy = JSON.stringify({ Version: VERSION, Statement: statements });
  for (const [layer, limit] of [
    ["role", IAM_ROLE_LIMIT],
    ["session", STS_LIMIT],
  ] as const) {
    if (policy.length > limit) return notRead(`${layer} policy uses ${policy.length} of ${limit} characters`);
  }

  const roleName = modelLaneRoleName(choice.ref.lane, choice.ref.revision);
  const iam = `arn:${scope.partition}:iam::${scope.account}`;
  const roleArn = `${iam}:role/${roleName}`;
  const backing = target.grants.flatMap((grant) => (grant.profileArn === null ? [] : grant.resources)).sort();
  // The endpoint's deny below binds regionless resources to the same region check as the role and session.
  const endpointGrants = [
    { ...statements[0], Principal: "*", Condition: { ArnEquals: { "aws:PrincipalArn": roleArn } } },
    ...(backing.length === 0
      ? []
      : [
          {
            Effect: "Allow",
            Action: "bedrock:InvokeModel",
            Resource: backing,
            Principal: "*",
            Condition: { ArnEquals: { "aws:PrincipalArn": roleArn, "bedrock:InferenceProfileArn": target.directArn } },
          },
        ]),
  ];
  const endpointStatements = endpointGrants.map((grant) => `,${JSON.stringify(grant)}`).join("");
  if (endpointStatements.length > PARAMETER_LIMIT)
    return notRead(`endpoint parameter uses ${endpointStatements.length} of ${PARAMETER_LIMIT} characters`);
  return read({
    choice: { ...choice, target },
    roleName,
    roleArn,
    boundaryArn: `${iam}:policy/${MODEL_LANE_BOUNDARY}`,
    policy,
    endpointStatements,
    partition: scope.partition,
  });
}

export function laneEndpointPolicy(routes: readonly SignedModelRoute[]): Read<string> {
  const partition = routes[0]?.partition ?? "aws";
  const regionlessDeny = {
    Effect: "Deny",
    Principal: "*",
    Action: "bedrock:InvokeModel",
    Resource: `arn:${partition}:bedrock:::foundation-model/*`,
    Condition: { StringNotEquals: { "aws:RequestedRegion": "unspecified" } },
  };
  const policy = `{"Version":"${VERSION}","Statement":[${JSON.stringify(ENDPOINT_DENY)},${JSON.stringify(regionlessDeny)}${routes.map((route) => route.endpointStatements).join("")}]}`;
  return policy.length > ENDPOINT_LIMIT
    ? notRead(`endpoint policy uses ${policy.length} of ${ENDPOINT_LIMIT} characters`)
    : read(policy);
}
