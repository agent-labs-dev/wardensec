import { existsSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { SETUP_DOOR } from "../src/setup/actions.js";
import { gateInvokeAsks } from "./adoption-asks.js";
import {
  ACCOUNT,
  type Ask,
  AUTHORITY,
  attached,
  INSTALL,
  identity,
  inline,
  P,
  REGION,
  RELEASE,
  role,
  SIGNED,
  STATE,
  s3,
  verdict,
} from "./installer-session-fixture.js";
import { aliasProofAsks } from "./lambda-requests.js";
import { ROOT } from "./policy-docs.js";

// Once A02 has sealed the base, every `warden setup` command of the installer tree (the walk, plan, show, do,
// upgrade, rollback, refresh) runs as a Wardensec-Installer session. Every AWS call that tree can make is derived here
// from its call sites, and each must be one the session may make: allowed by the role's grant, inside its boundary,
// past its denies, and past the policy of the bucket it reads. A call site nobody accounts for fails this file.

const STRANGER = "333333333333";
const HEX = "c".repeat(64);
const HUB_ROLE = role("Wardensec-Hub-ReadOnly");
const PROFILE = `arn:${P}:signer:${REGION}:${ACCOUNT}:/signing-profiles/CodeSigningProfileXyZ12`;
const READBACK_TAG = "wardensec:a17-readback";
const poolArn = `arn:${P}:cognito-idp:${REGION}:${ACCOUNT}:userpool/${REGION}_Example123`;
const zoneArn = `arn:${P}:route53:::hostedzone/Z0123456789ABCDEFGHIJ`;

// ---- the call sites ---------------------------------------------------------------------------------------------

const IMPORT_SPECIFIER = /(?:from\s*|import\s*\(\s*|require\(\s*|import\s+)["']([^"']+)["']/g;
const rel = (path: string): string => relative(ROOT, path).replaceAll("\\", "/");

function closure(entry: string, stopAt: (rel: string) => boolean = () => false): Set<string> {
  const files = new Set<string>();
  const pending = [resolve(ROOT, entry)];
  while (pending.length > 0) {
    const file = pending.pop();
    if (file === undefined || files.has(file)) continue;
    files.add(file);
    if (stopAt(rel(file))) continue;
    for (const m of readFileSync(file, "utf8").matchAll(IMPORT_SPECIFIER)) {
      const spec = m[1] ?? "";
      if (!spec.startsWith(".")) continue;
      let target = resolve(dirname(file), spec);
      if (target.endsWith(".js")) target = `${target.slice(0, -3)}.ts`;
      if (existsSync(target)) pending.push(target);
      else if (existsSync(join(target, "index.ts"))) pending.push(join(target, "index.ts"));
    }
  }
  return new Set([...files].map(rel));
}

// The setup image's files that never run as the installer once the base is sealed, each with why. The launcher runs
// `door`, `recover`, `embers`, `uninstall`, `footprint`, `handoff`, `org` and `defend` under the operator's own session
// (launcher/warden wd_exec own); the bootstrap tree is A02's, which runs as the administrator until the seal.
const NOT_INSTALLER: readonly (readonly [string, string])[] = [
  ["src/setup/bootstrap/", "A02's tree, before the seal"],
  [
    "src/setup/network/administrator.ts",
    "the administrator network session; exact stack writes are held by the deploy-window site guard",
  ],
  ["src/setup/network/reach.ts", "read-only network checks using the same administrator session"],
  ["src/setup/door.ts", "warden door, the operator's own session"],
  ["src/setup/artifact-retention.ts", "artifact versions are pruned using the approved administrator session"],
  ["src/setup/deployment-review.ts", "the approved upgrade session reads existing deployment targets"],
  [
    "src/setup/member-deployment.ts",
    "the approved upgrade session reads enrolled member overrides and their immutable StackSet",
  ],
  ["src/setup/doors.ts", "warden recover, the administrator's own door"],
  ["src/setup/defend.ts", "warden defend confirm, the operator's own session"],
  ["src/setup/footprint.ts", "warden footprint, the operator's own session"],
  ["src/footprint/", "warden footprint, the operator's own session"],
  ["src/setup/embers/", "warden embers create, the operator's own session"],
  ["src/install/embers.ts", "warden embers create, the operator's own session"],
  ["src/install/uninstall-ports.ts", "warden uninstall, the operator's own session"],
  [
    "src/setup/uninstall/stopped.ts",
    "warden uninstall of an install that stopped before genesis, the operator's own session",
  ],
  ["src/setup/uninstall/serial-removal.ts", "the administrator's exact stopped-stack repository and foundation reads"],
  ["src/setup/uninstall/remove-stack.ts", "the stopped uninstall's stack removal, the operator's own session"],
  ["src/setup/uninstall/leftovers.ts", "the stopped uninstall's leftovers, the operator's own session"],
  ["src/setup/uninstall/retire-release-store.ts", "the stopped uninstall's release update, the operator's own session"],
  ["src/setup/uninstall/release-exit.ts", "the uninstall's release store exit, the operator's own session"],
  ["src/setup/uninstall/private-dns.ts", "the uninstall's shared private DNS check, the operator's own session"],
  ["src/setup/uninstall/node-traffic.ts", "the uninstall's shared node traffic check, the operator's own session"],
  ["src/install/retained-identity.ts", "live resource identity reads in the uninstall administrator session"],
  ["src/install/version-delete.ts", "version-specific deletes in the uninstall administrator session"],
  [
    "src/setup/uninstall-gate.ts",
    "the administrator assumes the dedicated uninstall session, held to its authority reads and uninstall alias",
  ],
  ["src/install/retained.ts", "warden uninstall, the operator's own session"],
  ["src/install/tag-states.ts", "exact service reads for uninstall and footprint in the operator session"],
  ["src/install/ecs-teardown.ts", "warden uninstall of an ECS install, the operator's own session"],
  ["src/setup/org/", "warden org and handoff, the operator's own session"],
  ["src/setup/edge-door.ts", "warden edge, the operator's own session"],
  [
    "src/install/deploy-window-caller.ts",
    "the deploy window of the administrator's door, warden edge, A02 and the uninstall: the operator's own session",
  ],
];

// The installer has no CloudFormation writes. The temporary setup session and applier use their own roles.
const GATE_WRITES = new Set(["cloudformation:CreateChangeSet", "cloudformation:ExecuteChangeSet"]);

// Setup's own SDK caller refuses any pair outside its door before AWS sees it (src/install/aws-call.ts
// runtimeAwsCaller), so a call site in a shared module that only another tree runs never reaches the installer. Each
// such pair is named here.
const DOOR = new Set(SETUP_DOOR.map(([s, a]) => `${s}:${a}`));
const OUTSIDE_THE_DOOR: readonly (readonly [string, string])[] = [
  [
    "cloudformation:ListStackResources",
    "uninstall verifies the approved stack membership with administrator credentials",
  ],
  ["cloudtrail:GetTrailStatus", "the launch page's trail check (src/launch/edge-checks.ts); setup imports none of it"],
];

function isRequiredName(checker: ts.TypeChecker, type: ts.Type): boolean {
  return (
    !(type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Never)) &&
    checker.isTypeAssignableTo(type, checker.getStringType()) &&
    !(type.isStringLiteral() && type.value === "")
  );
}

// Each request field the call site's type shows: true when it is always a non-empty string, false when it may be absent.
function fieldsOf(checker: ts.TypeChecker, input: ts.Expression): ReadonlyMap<string, boolean> {
  return new Map(
    checker
      .getPropertiesOfType(checker.getTypeAtLocation(input))
      .map((p) => [
        p.name,
        !(p.flags & ts.SymbolFlags.Optional) && isRequiredName(checker, checker.getTypeOfSymbolAtLocation(p, input)),
      ]),
  );
}

function installerSites() {
  const administratorOnly = (file: string) => NOT_INSTALLER.some(([prefix]) => file.startsWith(prefix));
  const files = [...closure("src/setup/main.ts", administratorOnly)].filter((f) => !administratorOnly(f)).sort();
  const config = ts.readConfigFile(join(ROOT, "tsconfig.setup.json"), ts.sys.readFile);
  const { options } = ts.parseJsonConfigFileContent(config.config, ts.sys, ROOT);
  const program = ts.createProgram(
    files.map((f) => join(ROOT, f)),
    options,
  );
  const checker = program.getTypeChecker();
  const byAction = new Map<string, string[]>();
  const sites: { pair: string; file: string; location: string; fields: ReadonlyMap<string, boolean> }[] = [];
  for (const file of files) {
    const sf = program.getSourceFile(join(ROOT, file));
    if (!sf) throw new Error(file);
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const fn = node.expression;
        const paging = ts.isIdentifier(fn) && ["callAllPages", "callAllListed"].includes(fn.text);
        const record = (pair: string, fields: ReadonlyMap<string, boolean>) => {
          if (GATE_WRITES.has(pair)) return;
          byAction.set(pair, [...(byAction.get(pair) ?? []), file]);
          sites.push({
            pair,
            file,
            location: `${file}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}`,
            fields,
          });
        };
        if (ts.isPropertyAccessExpression(fn) && fn.name.text === "describeStacks") {
          const name = node.arguments[0];
          record(
            "cloudformation:DescribeStacks",
            new Map(name ? [["StackName", isRequiredName(checker, checker.getTypeAtLocation(name))]] : []),
          );
        } else if (paging || (ts.isPropertyAccessExpression(fn) && fn.name.text === "call")) {
          const [service, action, input] = node.arguments.slice(paging ? 1 : 0);
          if (service && action && input && ts.isStringLiteral(service) && ts.isStringLiteral(action))
            record(`${service.text}:${action.text}`, fieldsOf(checker, input));
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return { byAction, sites };
}

// Setup's own awslite clients (src/awslite/svc/) sign their requests themselves, outside runtimeAwsCaller's door, so the
// pattern above never sees their calls: each names its service once (clientOptions("<service>")) and each operation
// at `.call("<Operation>"`. Every such client the installer tree reaches without passing through an operator's own
// file is read here, and each of its operations must be one the installer may make: the ECS checklist rows' reads
// (R9, R11, R13 on ECS) were once a gap of exactly this kind.
const AWSLITE_SERVICE = /clientOptions\(\s*"([a-z0-9-]+)"/;
const AWSLITE_OPERATION = /\.call(?:<[^>]*>)?\(\s*"([A-Z][A-Za-z0-9]+)"/g;
// An operation IAM authorizes under another name.
const AWSLITE_IAM: Readonly<Record<string, string>> = { "lambda:Invoke": "lambda:InvokeFunction" };
// An operation a client the tree reaches defines, which no file of the tree calls, with why.
const AWSLITE_UNCALLED: readonly (readonly [string, string])[] = [
  [
    "lambda:GetPolicy",
    "setup reads the gate's aliases through this client (src/gate/code-pin.ts), never a function policy",
  ],
  [
    "lambda:GetFunctionConfiguration",
    "setup reads each alias's code from the versions list (src/awslite/svc/lambda-versions.ts), never a configuration",
  ],
];

function awsliteCalls(): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const tree = closure("src/setup/main.ts", (f) => NOT_INSTALLER.some(([p]) => f.startsWith(p)));
  for (const f of [...tree].filter((x) => x.startsWith("src/awslite/svc/")).sort()) {
    const text = readFileSync(join(ROOT, f), "utf8");
    const service = AWSLITE_SERVICE.exec(text)?.[1];
    if (service === undefined) continue;
    for (const m of text.matchAll(AWSLITE_OPERATION)) {
      const pair = `${service}:${m[1]}`;
      const action = AWSLITE_IAM[pair] ?? pair;
      out.set(action, [...new Set([...(out.get(action) ?? []), f])]);
    }
  }
  return out;
}

// ---- what each call asks IAM ------------------------------------------------------------------------------------

const any = (action: string): Ask => ({ action, resource: "*" });

// Each call site's pair, as IAM authorizes it and on the resource it names. An SDK operation that IAM authorizes
// under another name (HeadObject as s3:GetObject, GetObject with a VersionId as s3:GetObjectVersion, ListObjectVersions
// as s3:ListBucketVersions) is written as IAM's.
// The removed ECS side path's names: the installer holds no grant on any of them.
const reviewStack = `arn:${P}:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-ecs-network/12345678-abcd-abcd-abcd-123456789012`;
const ecsAlias = `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:wardensec-ecs-bootstrap:live`;
const reviewReceipt = s3(RELEASE, `gate/ecs-review/plans/${HEX}.json`);
const gateAlias = `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate:live`;
const imageRepository = `arn:${P}:ecr:${REGION}:${ACCOUNT}:repository/wardensec/${INSTALL}/wardensec`;
const imageActions = [
  "ecr:BatchCheckLayerAvailability",
  "ecr:BatchGetImage",
  "ecr:CompleteLayerUpload",
  "ecr:InitiateLayerUpload",
  "ecr:PutImage",
  "ecr:UploadLayerPart",
];
const ASKS: Readonly<Record<string, readonly Ask[]>> = {
  ...Object.fromEntries(
    ["cognito-idp:DescribeUserPool", "cognito-idp:AdminGetUser"].map((action) => [
      action,
      [{ action, resource: poolArn }],
    ]),
  ),
  ...Object.fromEntries(
    ["route53:GetHostedZone", "route53:ListResourceRecordSets"].map((action) => [
      action,
      [{ action, resource: zoneArn }],
    ]),
  ),
  "eks:ListPodIdentityAssociations": [
    { action: "eks:ListPodIdentityAssociations", resource: `arn:${P}:eks:${REGION}:${ACCOUNT}:cluster/prod-1` },
  ],
  "eks:DescribePodIdentityAssociation": [
    {
      action: "eks:DescribePodIdentityAssociation",
      resource: `arn:${P}:eks:${REGION}:${ACCOUNT}:podidentityassociation/prod-1/a-1234`,
    },
  ],
  ...Object.fromEntries(imageActions.map((action) => [action, [{ action, resource: imageRepository }]])),
  // the stock manifest, the content-addressed objects, the release manifest and the code record, then the zip the
  // signing job signs, by its version.
  "s3:GetObject": [
    { action: "s3:GetObject", resource: s3(RELEASE, `stock/${HEX}.txt`) },
    { action: "s3:GetObject", resource: s3(RELEASE, `stock/${HEX}.code.txt`) },
    { action: "s3:GetObject", resource: s3(RELEASE, `sha256/${HEX}`) },
    { action: "s3:GetObject", resource: s3(RELEASE, "releases/v1.2.3/release.json") },
    // R11: the gate's cluster record, what the cluster controllers answered (src/setup/release.ts readControllers).
    { action: "s3:GetObject", resource: s3(RELEASE, "gate/cluster.json") },
    // A03 reads the newest index the gate stored.
    { action: "s3:GetObject", resource: s3(RELEASE, "index/00000027.txt") },
    { action: "s3:GetObjectVersion", resource: s3(RELEASE, "releases/v1.2.3/wardensec-verifier.zip") },
    // position 0, then every record the A17 fold reads by version.
    { action: "s3:GetObject", resource: s3(AUTHORITY, "r/000000000000.json") },
    { action: "s3:GetObjectVersion", resource: s3(AUTHORITY, "r/000000000007.json") },
    // the signed zip, carried or new, by key and by its one version.
    { action: "s3:GetObject", resource: s3(SIGNED, `signed/wardensec-verifier/${HEX}/job.zip`) },
    { action: "s3:GetObjectVersion", resource: s3(SIGNED, `signed/wardensec-signer/${HEX}/job.zip`) },
  ],
  // A03 lists the gate's stored indexes by key name.
  "s3:ListObjectsV2": [{ action: "s3:ListBucket", resource: s3(RELEASE) }],
  "s3:HeadObject": [
    { action: "s3:GetObject", resource: s3(RELEASE, `sha256/${HEX}`) },
    { action: "s3:GetObject", resource: s3(RELEASE, `stock/${HEX}.txt`) },
    // a deployment archive by its pinned version.
    { action: "s3:GetObjectVersion", resource: s3(RELEASE, "releases/v1.2.3/wardensec-verifier.zip") },
  ],
  "s3:ListObjectVersions": [
    { action: "s3:ListBucketVersions", resource: s3(AUTHORITY) },
    {
      action: "s3:ListBucketVersions",
      resource: s3(SIGNED),
      context: { "s3:prefix": `signed/wardensec-verifier/${HEX}/job.zip` },
    },
  ],
  // stocking puts add-only (IfNoneMatch "*").
  "s3:PutObject": [
    { action: "s3:PutObject", resource: s3(RELEASE, `sha256/${HEX}`), context: { "s3:if-none-match": "*" } },
  ],
  // the job reads the zip's version and writes the signed object with the caller's own access: S3 admits no Signer
  // principal to either bucket. Signer first checks both buckets as the caller (StartSigningJob answered AccessDenied
  // "S3 bucket ... not accessible" while every object grant was in place): the source must be a
  // versioned bucket in the profile's region, so it reads the bucket's versioning and location, and it reaches the
  // bucket itself (HeadBucket, which IAM authorizes as s3:ListBucket); the destination's versioning, location and the
  // same reach (the source passed with these three and the destination, without ListBucket, answered "not accessible").
  "signer:StartSigningJob": [
    { action: "signer:StartSigningJob", resource: PROFILE, context: { "aws:ResourceTag/wardensec:install": INSTALL } },
    { action: "s3:GetObjectVersion", resource: s3(RELEASE, "releases/v1.2.3/wardensec-fence-writer.zip") },
    { action: "s3:GetBucketVersioning", resource: s3(RELEASE) },
    { action: "s3:GetBucketLocation", resource: s3(RELEASE) },
    { action: "s3:ListBucket", resource: s3(RELEASE) },
    { action: "s3:GetBucketVersioning", resource: s3(SIGNED) },
    { action: "s3:GetBucketLocation", resource: s3(SIGNED) },
    { action: "s3:ListBucket", resource: s3(SIGNED) },
    { action: "s3:PutObject", resource: s3(SIGNED, `signed/wardensec-fence-writer/${HEX}/job.zip`) },
  ],
  "signer:DescribeSigningJob": [
    {
      action: "signer:DescribeSigningJob",
      resource: `arn:${P}:signer:${REGION}:${ACCOUNT}:/signing-jobs/0123abcd-job`,
    },
  ],
  // R1's firewall read: the call itself, then the web ACL AWS returns, which it authorizes as wafv2:GetWebACL on the
  // ACL ("no identity-based policy allows wafv2:GetWebACL"), then the protected resources' own check.
  "wafv2:GetWebACLForResource": [
    any("wafv2:GetWebACLForResource"),
    {
      action: "wafv2:GetWebACL",
      resource: `arn:${P}:wafv2:${REGION}:${ACCOUNT}:regional/webacl/wardensec-edge/6bc3d0a4-1b7e-4c2f-9d5a-0e8f1a2b3c4d`,
    },
    {
      action: "cognito-idp:GetWebACLForResource",
      resource: poolArn,
    },
    {
      action: "elasticloadbalancing:GetLoadBalancerWebACL",
      resource: `arn:${P}:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/wardensec-${INSTALL}-e1/50dc6c495c0c9188`,
    },
  ],
  "iam:ListAttachedRolePolicies": [{ action: "iam:ListAttachedRolePolicies", resource: role("eks/worker") }],
  "iam:ListRolePolicies": [{ action: "iam:ListRolePolicies", resource: role("eks/worker") }],
  "iam:ListRoleTags": [{ action: "iam:ListRoleTags", resource: HUB_ROLE }],
  "iam:SimulatePrincipalPolicy": [
    { action: "iam:SimulatePrincipalPolicy", resource: role("Anyone") },
    { action: "iam:SimulatePrincipalPolicy", resource: `arn:${P}:iam::${ACCOUNT}:user/someone` },
    { action: "iam:SimulatePrincipalPolicy", resource: role("aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admins_1") },
  ],
  "iam:GetOpenIDConnectProvider": [
    {
      action: "iam:GetOpenIDConnectProvider",
      resource: `arn:${P}:iam::${ACCOUNT}:oidc-provider/oidc.eks.${REGION}.amazonaws.com/id/X`,
    },
  ],
};
const asksOf = (pair: string): readonly Ask[] => ASKS[pair] ?? [any(pair)];

// Every action the shipped grant admits only on named resources, with the request fields that name the resource. Each
// call site's request must carry them, so IAM decides on the resource modelled above.
const RESOURCE_FIELDS: Readonly<Record<string, readonly string[]>> = {
  "cognito-idp:AdminGetUser": ["UserPoolId"],
  "cognito-idp:DescribeUserPool": ["UserPoolId"],
  "route53:GetHostedZone": ["Id"],
  "route53:ListResourceRecordSets": ["HostedZoneId"],
  ...Object.fromEntries(imageActions.map((action) => [action, ["repositoryName"]])),
  "eks:DescribePodIdentityAssociation": ["clusterName", "associationId"],
  "eks:ListPodIdentityAssociations": ["clusterName"],
  "iam:GetOpenIDConnectProvider": ["OpenIDConnectProviderArn"],
  "iam:ListAttachedRolePolicies": ["RoleName"],
  "iam:ListRolePolicies": ["RoleName"],
  "iam:ListRoleTags": ["RoleName"],
  "iam:SimulatePrincipalPolicy": ["PolicySourceArn"],
  "s3:GetObject": ["Bucket", "Key"],
  "s3:HeadObject": ["Bucket", "Key"],
  "s3:ListObjectVersions": ["Bucket"],
  "s3:ListObjectsV2": ["Bucket"],
  "s3:PutObject": ["Bucket", "Key"],
  "signer:DescribeSigningJob": ["jobId"],
  "signer:StartSigningJob": ["profileName"],
  "wafv2:GetWebACLForResource": ["ResourceArn"],
};
// A call site whose request type does not show those fields, with where they are named.
const NAMED_ELSEWHERE: readonly (readonly [string, readonly string[], string])[] = [
  [
    "src/setup/uninstall/read-report.ts",
    ["s3:ListObjectsV2", "s3:ListObjectVersions", "s3:GetObject", "iam:ListRoleTags"],
    "it forwards its caller's request unchanged, and each caller's own call site is read here",
  ],
  ["src/defend/path-simulation.ts", ["iam:SimulatePrincipalPolicy"], "each caller names PolicySourceArn"],
  ["src/launch/address.ts", ["eks:ListPodIdentityAssociations"], "it names the verified cluster's name"],
  [
    "src/setup/pull-preflight.ts",
    ["iam:ListAttachedRolePolicies", "iam:ListRolePolicies"],
    "the role name is the last segment of a role ARN in this account, checked before the read",
  ],
];

// What a site's own request asks: S3 authorizes a read by version as s3:GetObjectVersion, and DescribeStacks without a
// stack name needs ListStacks.
function siteAsks(pair: string, fields: ReadonlyMap<string, boolean>): readonly Ask[] {
  if (pair === "cloudformation:DescribeStacks" && fields.get("StackName") !== true)
    return [...asksOf(pair), any("cloudformation:ListStacks")];
  if (pair !== "s3:GetObject" && pair !== "s3:HeadObject") return asksOf(pair);
  const version = fields.get("VersionId");
  const asks = asksOf(pair).filter(
    ({ action }) => version === false || (action === "s3:GetObjectVersion") === (version === true),
  );
  if (asks.length === 0) throw new Error(`no ${pair} request is modelled ${version ? "by" : "without a"} version`);
  return asks;
}

// ---- the installer, as AWS would evaluate it --------------------------------------------------------------------

describe("the installer session after the seal", () => {
  const { byAction, sites } = installerSites();
  const calls = new Map([...byAction].filter(([pair]) => DOOR.has(pair)));

  it("finds the installer tree's call sites, and every file it sets aside is part of the setup image", () => {
    const tree = closure("src/setup/main.ts");
    for (const [prefix] of NOT_INSTALLER)
      expect(
        [...tree].some((f) => f.startsWith(prefix)),
        prefix,
      ).toBe(true);
    expect(calls.size).toBeGreaterThan(40);
    expect(byAction.get("cloudformation:ListStackResources")).toEqual(["src/install/stack-removal.ts"]);
    const sealed = closure(
      "src/setup/main.ts",
      (file) => file === "src/setup/uninstall-entry.ts" || NOT_INSTALLER.some(([prefix]) => file.startsWith(prefix)),
    );
    expect(sealed.has("src/install/stack-removal.ts")).toBe(false);
    const installerOnly = closure("src/setup/main.ts", (file) =>
      NOT_INSTALLER.some(([prefix]) => file.startsWith(prefix)),
    );
    expect(installerOnly.has("src/install/aws-writer-freeze.ts")).toBe(false);
    for (const pair of [
      "lambda:PutFunctionConcurrency",
      "cloudwatch:DisableAlarmActions",
      "inspector2:GetSbomExport",
    ]) {
      expect(DOOR.has(pair)).toBe(false);
      expect(verdict(any(pair))).not.toBe("allow");
    }
    expect([...byAction.keys()].filter((p) => !DOOR.has(p)).sort()).toEqual(OUTSIDE_THE_DOOR.map(([p]) => p));
    expect(DOOR.has("lambda:GetFunctionConcurrency")).toBe(false);
    expect(
      verdict({
        action: "lambda:GetFunctionConcurrency",
        resource: `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:wardensec-applier`,
      }),
    ).not.toBe("allow");
    expect(verdict(any("cloudformation:ListStacks"))).not.toBe("allow");
    for (const pair of ["signer:StartSigningJob", "s3:ListObjectVersions", "iam:ListUsers"])
      expect(calls.has(pair), pair).toBe(true);
    // Every pinned ask answers a call site that exists, so none outlives the call it was written for.
    for (const pair of Object.keys(ASKS)) expect(calls.has(pair), pair).toBe(true);
  });

  it("grants only actions backed by installer calls or a named indirect dependency", () => {
    const used = new Set(
      [...calls.keys(), ...awsliteCalls().keys()]
        .filter((a) => !AWSLITE_UNCALLED.some(([ignored]) => ignored === a))
        .flatMap((a) => asksOf(a).map((ask) => ask.action)),
    );
    const grants = identity.Statement.filter((s) => s.Effect === "Allow").flatMap((s) => s.Action ?? []);
    expect([...new Set(grants.filter((action) => !used.has(action)))].sort()).toEqual([]);
  });

  it("cannot invoke the retire live alias", () => {
    expect(verdict({ action: "lambda:InvokeFunction", resource: gateAlias.replace("gate:", "gate-retire:") })).not.toBe(
      "allow",
    );
  });

  it("reaches the dedicated uninstall session only from the uninstall entry", () => {
    const rest = closure("src/setup/main.ts", (f) => f === "src/setup/uninstall-entry.ts");
    expect([...rest].some((f) => f === "src/setup/uninstall-gate.ts")).toBe(false);
  });
  it("admits every installer request form through the shipped role and boundary", async () => {
    // A Lambda request is asked as setup's own clients send it (tools/lambda-requests.ts): the live-alias proof's
    // reads and the invoke of the install service.
    const at = { partition: P, region: REGION, account: ACCOUNT };
    const sent = [...(await aliasProofAsks("eks", at)), ...(await gateInvokeAsks(at))];
    const lambdaAsks = (action: string) => {
      const asks = sent.filter((a) => a.action === action).map(({ action: a, resource }) => ({ action: a, resource }));
      // A Lambda operation the tree calls whose request no client here sends would be checked against nothing.
      if (asks.length === 0) throw new Error(`no request of setup's clients makes ${action}`);
      return asks;
    };
    const lite = awsliteCalls();
    for (const action of ["ecs:DescribeClusters", "ecs:DescribeServices", "ecs:ListTasks", "ecs:DescribeTasks"])
      expect(lite.get(action), action).toEqual(["src/awslite/svc/ecs-ready.ts"]);
    const refused: string[] = [];
    for (const [action] of AWSLITE_UNCALLED) expect(lite.has(action), action).toBe(true);
    const uncalled = new Set(AWSLITE_UNCALLED.map(([a]) => a));
    for (const [action, files] of [...lite].sort(([a], [b]) => (a < b ? -1 : 1)).filter(([a]) => !uncalled.has(a)))
      for (const ask of action.startsWith("lambda:") ? lambdaAsks(action) : asksOf(action)) {
        const v = verdict(ask);
        if (v !== "allow") refused.push(`${action} (${files.join(", ")}): on ${ask.resource}: ${v}`);
      }
    expect([...calls.keys()]).toEqual(
      expect.arrayContaining(["route53:ListHostedZones", "route53:ListHostedZonesByName"]),
    );
    const scoped = [...calls.keys()].filter((pair) => asksOf(pair).some((ask) => verdict(any(ask.action)) !== "allow"));
    expect(Object.keys(RESOURCE_FIELDS).sort()).toEqual(scoped.sort());
    const elsewhere = new Set(NAMED_ELSEWHERE.flatMap(([file, pairs]) => pairs.map((pair) => `${file} ${pair}`)));
    const leaned = new Set<string>();
    for (const { pair, file, location, fields } of sites) {
      if (!DOOR.has(pair)) continue;
      for (const field of RESOURCE_FIELDS[pair] ?? []) {
        if (fields.get(field) === true) continue;
        if (elsewhere.has(`${file} ${pair}`)) leaned.add(`${file} ${pair}`);
        else refused.push(`${location}: ${pair} does not name its ${field}`);
      }
      for (const ask of siteAsks(pair, fields)) {
        const decision = verdict(ask);
        if (decision !== "allow")
          refused.push(`${location}: ${pair} requires ${ask.action} on ${ask.resource}: ${decision}`);
      }
    }
    expect(refused).toEqual([]);
    expect([...leaned].sort()).toEqual([...elsewhere].sort());
  }, 120_000);

  it.each(["lambda:GetAlias", "lambda:ListVersionsByFunction"])("limits %s to the measured functions", (action) => {
    const fn = gateAlias.replace(/:live$/, "");
    expect(verdict({ action, resource: `${fn}-unrelated` })).not.toBe("allow");
    for (const suffix of ["", "-kube", "-retire", "-retire-kube"])
      expect(verdict({ action, resource: `${fn}${suffix}` })).toBe("allow");
  });

  it("holds no grant on the removed ECS bootstrap function, its network review or its review files", () => {
    for (const action of ["lambda:InvokeFunction", "lambda:GetAlias", "lambda:ListVersionsByFunction"])
      for (const resource of [ecsAlias, ecsAlias.replace(/:live$/, "")])
        expect(verdict({ action, resource }), `${action} ${resource}`).not.toBe("allow");
    for (const key of ["plans", "provenance"]) {
      const object = reviewReceipt.replace("/plans/", `/${key}/`);
      for (const action of ["s3:GetObject", "s3:PutObject"])
        expect(verdict({ action, resource: object })).not.toBe("allow");
    }
    for (const action of ["ListChangeSets", "CreateChangeSet", "ExecuteChangeSet", "DeleteChangeSet"])
      expect(verdict({ action: `cloudformation:${action}`, resource: reviewStack })).not.toBe("allow");
    // The one install service stays invocable at its live alias and readable by name, on ECS as on EKS.
    expect(verdict({ action: "lambda:InvokeFunction", resource: gateAlias })).toBe("allow");
    for (const action of ["lambda:GetAlias", "lambda:ListVersionsByFunction"])
      expect(verdict({ action, resource: gateAlias.replace(/:live$/, "") }), action).toBe("allow");
  });

  it("holds the grants A10 and A17 need to this install's own resources", () => {
    const no = (ask: Ask) => expect(verdict(ask), `${ask.action} ${ask.resource}`).not.toBe("allow");
    for (const action of imageActions) {
      no({ action, resource: imageRepository.replace(INSTALL, "zzzzzzzz") });
      no({ action, resource: imageRepository.replace(ACCOUNT, STRANGER) });
    }
    // a signing profile that is not this install's.
    no({
      action: "signer:StartSigningJob",
      resource: PROFILE,
      context: { "aws:ResourceTag/wardensec:install": "zzzzzzzz" },
    });
    no({ action: "signer:StartSigningJob", resource: PROFILE });
    no({
      action: "signer:StartSigningJob",
      resource: PROFILE.replace(ACCOUNT, STRANGER),
      context: { "aws:ResourceTag/wardensec:install": INSTALL },
    });
    // the signing job reads the release bucket's zips by version and nothing else of it: no other release object, no
    // other bucket's settings, and neither bucket's policy.
    no({ action: "s3:GetObjectVersion", resource: s3(RELEASE, "door/x") });
    no({ action: "s3:GetObjectVersion", resource: s3(RELEASE, "gate/cluster.json") });
    for (const resource of [s3(RELEASE), s3(SIGNED)])
      for (const action of ["s3:GetBucketPolicy", "s3:PutBucketPolicy", "s3:PutBucketVersioning", "s3:DeleteBucket"])
        no({ action, resource });
    for (const action of ["s3:GetBucketVersioning", "s3:GetBucketLocation", "s3:ListBucket"])
      no({ action, resource: s3(STATE) });
    // the signed bucket outside signed/, another install's ledger, and the hub's state.
    no({ action: "s3:PutObject", resource: s3(SIGNED, "elsewhere/job.zip") });
    no({ action: "s3:ListBucketVersions", resource: s3(SIGNED), context: { "s3:prefix": "elsewhere/" } });
    no({
      action: "s3:GetObjectVersion",
      resource: s3(`wardensec-authority-${ACCOUNT}-stuvwxyz-g01`, "r/000000000001.json"),
    });
    no({ action: "s3:ListBucketVersions", resource: s3(STATE) });
    no({ action: "s3:GetObjectVersion", resource: s3(STATE, "wardensec/x") });
    // of the gate's prefix, the cluster record alone, and only read: never its renders, plans or door addresses.
    for (const key of ["gate/plans/x.json", "gate/renders/x.json", "door/x", "gate/cluster.json.bak"])
      no({ action: "s3:GetObject", resource: s3(RELEASE, key) });
    no({ action: "s3:PutObject", resource: s3(RELEASE, "gate/cluster.json"), context: { "s3:if-match": "x" } });
    // the ledger is read, never changed.
    for (const action of ["s3:PutObject", "s3:DeleteObjectVersion", "s3:PutObjectRetention", "s3:GetBucketPolicy"])
      no({ action, resource: s3(AUTHORITY, "r/000000000001.json") });
    // the readback tag alone, on the hub's read-only role alone: never a commitment tag, never another role.
    no({ action: "iam:TagRole", resource: HUB_ROLE, context: { "aws:TagKeys": ["wardensec:commitment"] } });
    no({
      action: "iam:TagRole",
      resource: HUB_ROLE,
      context: { "aws:TagKeys": [READBACK_TAG, "wardensec:commitment"] },
    });
    no({ action: "iam:TagRole", resource: role("Wardensec-Deploy"), context: { "aws:TagKeys": [READBACK_TAG] } });
    no({ action: "iam:UntagRole", resource: HUB_ROLE, context: { "aws:TagKeys": [READBACK_TAG] } });
    no({
      action: "iam:TagUser",
      resource: `arn:${P}:iam::${ACCOUNT}:user/someone`,
      context: { "aws:TagKeys": [READBACK_TAG] },
    });
    // The standing installer cannot change termination protection or mutate any stack.
    no({
      action: "cloudformation:UpdateTerminationProtection",
      resource: `arn:${P}:cloudformation:${REGION}:${ACCOUNT}:stack/payments/0f0e`,
    });
    for (const action of [
      "cloudformation:UpdateStack",
      "cloudformation:UpdateStackSet",
      "cloudformation:UpdateStackInstances",
      "cloudformation:DeleteStack",
    ])
      no({ action, resource: `arn:${P}:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-hub/0f0e` });
    for (const action of ["iam:ListRolePolicies", "iam:ListAttachedRolePolicies"]) {
      no({ action, resource: role("eks/worker", STRANGER) });
      no({ action, resource: "*" });
    }
    no({ action: "iam:SimulatePrincipalPolicy", resource: role("Anyone", STRANGER) });
  });

  // The standing installer can neither open a deployment window nor change termination protection.
  it("denies Deploy window writes and termination protection to the standing installer", () => {
    const no = (ask: Ask) => expect(verdict(ask), `${ask.action} ${ask.resource}`).not.toBe("allow");
    const deploy = role("Wardensec-Deploy");
    const policy = (n: number) => ({ "iam:PolicyARN": `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Deploy-${n}` });
    const lease = "wardensec:window:gate:0123456789abcdef";
    no({ action: "iam:AttachRolePolicy", resource: deploy, context: policy(1) });
    no({ action: "iam:DetachRolePolicy", resource: deploy, context: policy(1) });
    no({ action: "iam:TagRole", resource: deploy, context: { "aws:TagKeys": [lease] } });
    no({ action: "iam:TagRole", resource: deploy, context: { "aws:TagKeys": ["wardensec:window:idle"] } });
    no({ action: "iam:UntagRole", resource: deploy, context: { "aws:TagKeys": [lease] } });
    expect(
      verdict({
        action: "cloudformation:UpdateTerminationProtection",
        resource: `arn:${P}:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-hub/0f0e`,
      }),
    ).not.toBe("allow");
  });

  it("may make the S3 path proof's interface and instance reads", () => {
    // The proof reads the interfaces in Warden's node subnets (src/setup/resolve.ts) and the tags of the
    // instances they attach to (src/setup/s3-path.ts). Both run as the installer; a refused read leaves no table
    // proved, so the hub would never route S3 through its own endpoint.
    const proof: readonly (readonly [string, string])[] = [
      ["ec2:DescribeNetworkInterfaces", "src/setup/resolve.ts"],
      ["ec2:DescribeInstances", "src/setup/s3-path.ts"],
    ];
    for (const [pair, file] of proof) {
      expect(calls.get(pair) ?? [], pair).toContain(file);
      // IAM names no resource type for either read, so each is asked on "*".
      expect(asksOf(pair), pair).toEqual([any(pair)]);
      expect(verdict(any(pair)), pair).toBe("allow");
    }
  });

  it("is one door: the role's grant is its boundary's document, and its inline policy only denies", () => {
    expect(attached).toEqual([`arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary-Installer`]);
    expect(inline.flatMap((p) => p.Statement).filter((s) => s.Effect !== "Deny")).toEqual([]);
  });
});
