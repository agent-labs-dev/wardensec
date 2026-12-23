import { randomBytes } from "node:crypto";
import { z } from "zod";
import { readMemberState } from "../applier/member.js";
import { canon } from "../authority/kernel/canon.js";
import { AwsCallError, type AwsCaller, callAllPages } from "../install/aws-call.js";
import { isPinnedS3Version, STACK_NAMES } from "../install/contract.js";
import { type DeploymentIntent, readDeploymentIntent } from "../install/deployment-intent.js";
import { memberRegionRank } from "../install/member-deployment-scope.js";
import type { SigningEvidence } from "../install/signing-evidence.js";
import { sha256Hex } from "../model/primitives.js";
import { canonTemplate } from "../release/canon.js";
import type { VerifiedRelease } from "../release/verify.js";

export const MEMBER_REVIEW_READ_ACTIONS = [
  ["cloudformation", "DescribeStackSet"],
  ["cloudformation", "ListStackInstances"],
  ["cloudformation", "DescribeStackInstance"],
] as const;

const NAME = STACK_NAMES.memberDefend;
const FILE = "wardensec-member-defend.yaml";
const parameters = z.array(z.object({ ParameterKey: z.string(), ParameterValue: z.string() }));
const stackSet = z.object({
  StackSet: z.object({
    StackSetId: z.string(),
    StackSetARN: z.string(),
    StackSetName: z.string(),
    Status: z.string(),
    TemplateBody: z.string(),
    AdministrationRoleARN: z.string(),
    ExecutionRoleName: z.string(),
    PermissionModel: z.string(),
    Parameters: parameters,
    Tags: z.array(z.object({ Key: z.string(), Value: z.string() })),
  }),
});
const list = z.object({
  Summaries: z.array(z.object({ Account: z.string().regex(/^\d{12}$/), Region: z.string(), Status: z.string() })),
});
const instance = z.object({
  StackInstance: z.object({
    Account: z.string(),
    Region: z.string(),
    StackSetId: z.string(),
    Status: z.string(),
    ParameterOverrides: parameters.optional(),
  }),
});

type Scope = { readonly aws: AwsCaller; readonly account: string; readonly region: string; readonly installId: string };
export interface MemberDeploymentInventory {
  readonly id: string;
  readonly template: string;
  readonly defaults: Readonly<Record<string, string>>;
  readonly instances: readonly {
    readonly account: string;
    readonly region: string;
    readonly status: string;
    readonly overrides: Readonly<Record<string, string>>;
  }[];
}

function values(rows: z.infer<typeof parameters>) {
  const entries = Object.fromEntries(rows.map(({ ParameterKey, ParameterValue }) => [ParameterKey, ParameterValue]));
  if (Object.keys(entries).length !== rows.length) throw new Error("Duplicate member deployment parameters");
  return entries;
}

/** A complete, settled snapshot of the administrator-admitted StackSet. Uncertainty blocks pruning. */
export async function readMemberDeploymentInventory(scope: Scope): Promise<MemberDeploymentInventory | null> {
  const { aws, region, account, installId } = scope;
  const held = await aws
    .call("cloudformation", "DescribeStackSet", { StackSetName: NAME }, stackSet, { region })
    .catch((error: unknown) => {
      if (error instanceof AwsCallError && error.code === "StackSetNotFoundException") return null;
      throw error;
    });
  if (held === null) return null;
  const row = held.StackSet;
  const id = row.StackSetId;
  if (
    row.StackSetName !== NAME ||
    !/^wardensec-member-defend:[0-9a-f-]{36}$/i.test(id) ||
    row.StackSetARN !== `arn:aws:cloudformation:${region}:${account}:stackset/${id}` ||
    row.Status !== "ACTIVE" ||
    row.PermissionModel !== "SELF_MANAGED" ||
    row.AdministrationRoleARN !== `arn:aws:iam::${account}:role/Wardensec-MemberAdmin` ||
    row.ExecutionRoleName !== "Wardensec-MemberExec" ||
    row.Tags.filter(({ Key }) => Key === "wardensec:member-executor")
      .map(({ Value }) => Value)
      .join(",") !== installId
  )
    throw new Error("Member Defend StackSet admission could not be verified");
  const defaults = values(row.Parameters);
  if (defaults.InstallId !== installId || defaults.HubAccountId !== account || defaults.HubRegion !== region)
    throw new Error("Member Defend StackSet belongs to another install");
  const pages = await callAllPages(aws, "cloudformation", "ListStackInstances", { StackSetName: id }, list, { region });
  const rows = pages.flatMap((page) => page.Summaries);
  if (rows.length > 256) throw new Error("Member Defend StackSet has too many instances to review");
  const seen = new Set<string>();
  const instances = [];
  for (const { Account, Region, Status } of rows) {
    const key = `${Account}/${Region}`;
    if (seen.has(key) || Account === account || ![region, "us-east-1"].includes(Region) || Status !== "CURRENT")
      throw new Error("Member Defend instance is outside the settled deployment scope");
    seen.add(key);
    const { StackInstance: target } = await aws.call(
      "cloudformation",
      "DescribeStackInstance",
      {
        StackSetName: id,
        StackInstanceAccount: Account,
        StackInstanceRegion: Region,
      },
      instance,
      { region },
    );
    if (target.Account !== Account || target.Region !== Region || target.StackSetId !== id || target.Status !== Status)
      throw new Error("Member Defend instance changed during review");
    const overrides = values(target.ParameterOverrides ?? []);
    if (Object.keys(overrides).some((name) => !Object.hasOwn(defaults, name)))
      throw new Error("Member Defend instance has an unknown override");
    instances.push({ account: Account, region: Region, status: Status, overrides });
  }
  instances.sort(
    (a, b) =>
      a.account.localeCompare(b.account) ||
      memberRegionRank(a.region, true) - memberRegionRank(b.region, true) ||
      a.region.localeCompare(b.region),
  );
  return { id, template: row.TemplateBody, defaults, instances };
}

export function memberArtifactKeys(
  inventory: MemberDeploymentInventory | null,
  releases: readonly VerifiedRelease[],
): string[] {
  if (inventory === null) return [];
  const canonical = sha256Hex(canonTemplate(Buffer.from(inventory.template)));
  const templates = releases.flatMap((release) =>
    release.text.canon.some(({ name, sha256 }) => name === FILE && sha256 === canonical)
      ? release.text.files.filter(({ name }) => name === FILE)
      : [],
  );
  if (templates.length === 0) throw new Error("The held member template is outside verified release history");
  const references = [
    inventory.defaults,
    ...inventory.instances.map(({ overrides }) => ({ ...inventory.defaults, ...overrides })),
  ];
  const keys = templates.map(({ sha256 }) => `templates/${NAME}/${sha256}.yaml`);
  for (const {
    FenceWriterSignedKey: key,
    FenceWriterSignedVersion: version,
    FenceWriterCodeSha256: sha,
  } of references) {
    const digest = /^member-code\/([0-9a-f]{64})$/.exec(key ?? "")?.[1];
    if (!key || !digest || !isPinnedS3Version(version) || sha !== Buffer.from(digest, "hex").toString("base64"))
      throw new Error("The member signing archive reference is not pinned");
    keys.push(key);
  }
  return [...new Set(keys)];
}

/** Carry each enrolled instance into the same canonical release warrant as the hub. */
export async function reviewMemberDeployments(
  scope: Omit<Scope, "aws">,
  inventory: MemberDeploymentInventory | null,
  release: VerifiedRelease,
  evidence: SigningEvidence,
  enabledMembers: ReadonlySet<string>,
  activation?: {
    readonly DefendEip: string;
    readonly DefendStsVpce: string;
    readonly DefendS3Vpce: string;
    readonly ProtectedPrincipals: string;
    readonly BlockSets: "yes" | "no";
  },
): Promise<DeploymentIntent[]> {
  if (inventory === null || inventory.instances.length === 0) return [];
  const template = release.text.files.find(({ name }) => name === FILE);
  const canonical = release.text.canon.find(({ name }) => name === FILE)?.sha256;
  if (!template || !canonical || canonical !== sha256Hex(canonTemplate(Buffer.from(inventory.template))))
    throw new Error(
      "The member administrator must install the verified release's StackSet template before instance review",
    );
  const { account, region, installId } = scope;
  const { defaults, id } = inventory;
  const cfn = {
    describeStackSet: () =>
      Promise.resolve({
        id,
        arn: `arn:aws:cloudformation:${region}:${account}:stackset/${id}`,
        name: NAME,
        status: "ACTIVE",
        template: inventory.template,
        permissionModel: "SELF_MANAGED",
        administrationRole: `arn:aws:iam::${account}:role/Wardensec-MemberAdmin`,
        executionRole: "Wardensec-MemberExec",
        parameters: Object.entries(defaults).map(([key, value]) => ({ key, value })),
        tags: [{ key: "wardensec:member-executor", value: installId }],
      }),
    describeStackInstance: (_id: string, member: string, at: string) => {
      const found = inventory.instances.find((row) => row.account === member && row.region === at);
      if (!found) throw new Error("Member Defend instance changed during review");
      return Promise.resolve(found);
    },
  };
  const intents: DeploymentIntent[] = [];
  const rank = (member: MemberDeploymentInventory["instances"][number]) =>
    memberRegionRank(member.region, enabledMembers.has(member.account));
  for (const member of [...inventory.instances].sort(
    (a, b) => a.account.localeCompare(b.account) || rank(a) - rank(b) || a.region.localeCompare(b.region),
  )) {
    if (activation !== undefined && !enabledMembers.has(member.account)) continue;
    const parameters = { ...defaults, ...member.overrides };
    if (
      parameters.FencePolicyArn !==
        `arn:aws:iam::${member.account}:policy/wardensec/Wardensec-Defend-Fence-${installId}` ||
      parameters.MemberExecutionRoleName !== "Wardensec-MemberExec" ||
      parameters.SigningProfileVersionArn !== `${evidence.profile_arn}/${evidence.profile_version}`
    )
      throw new Error("Member enrollment or signing profile could not be verified");
    const intent = readDeploymentIntent(
      canon({
        v: 2,
        account,
        region,
        install_id: installId,
        target: {
          kind: "member-instances",
          name: NAME,
          stackset_id: id,
          accounts: [member.account],
          instance_region: member.region,
        },
        release_sha256: release.release_sha256,
        template_sha256: template.sha256,
        parameters: {
          ...parameters,
          ...(activation === undefined ? {} : activation),
          Release: release.text.release,
          DefendEnabled: enabledMembers.has(member.account) ? "yes" : "no",
          FenceWriterSignedKey: evidence.output.key,
          FenceWriterSignedVersion: evidence.output.version,
          FenceWriterCodeSha256: Buffer.from(evidence.output.sha256, "hex").toString("base64"),
        },
        code: { FenceWriterFunction: evidence.input_sha256 },
        before_sha256: "0".repeat(64),
        nonce: randomBytes(32).toString("hex"),
      }),
    );
    if (!intent) throw new Error("Member deployment intent could not be read");
    const before = await readMemberState(cfn, intent, canonical);
    if (!before) throw new Error("Member deployment starting state could not be verified");
    intents.push({ ...intent, before_sha256: before.before });
  }
  return intents;
}
