import { readFileSync } from "node:fs";
import { expect } from "vitest";
import type { FoldState } from "../../src/authority/kernel/fold.js";
import { WindowWorld } from "../../src/install/__fixtures__/deploy-window.js";
import { edgeTemplate } from "../../src/install/__fixtures__/edge-protection.js";
import { expectUninstallWrites, type UninstallWrite } from "../../src/install/__fixtures__/uninstall-writes.js";
import { hostingPolicyArns } from "../../src/install/deploy-window.js";
import { INITIAL_EMBERS_DESCRIPTION } from "../../src/install/embers.js";
import {
  bootstrapEstate,
  ESTATE_ACCOUNT,
  ESTATE_BUCKET,
  ESTATE_NOW,
} from "../../src/setup/__fixtures__/bootstrap-estate.js";
import {
  type FakeBucket,
  memoryNamesIo,
  type RetainedWorld,
  retainedWorld,
} from "../../src/setup/__fixtures__/retained-estate.js";
import { verifiedWith } from "../../src/setup/__fixtures__/verified.js";
import { NO_GENESIS } from "../../src/setup/a17-walk.js";
import { runA02 } from "../../src/setup/bootstrap/index.js";
import { EDGE_CERTIFICATE_UUID } from "../../src/setup/uninstall/__fixtures__/edge-rollback-failed.js";
import { batchRecorder } from "../../src/setup/uninstall/local-approval.js";
import { type StoppedDeps, stoppedUninstall } from "../../src/setup/uninstall/stopped.js";
import { CREDS, jsonAnswer } from "../../src/testing/__fixtures__/awslite-fake.js";

// `warden uninstall` of an install that stopped between A02 and genesis, over the bootstrap tree's fake estate: A02
// ran, the release store holds images (its repositories refuse every principal but Wardensec-Deploy and are not
// emptied on delete) and objects, and the gate made one act stack before the walk stopped.

const enc = (s: string) => new TextEncoder().encode(s);
const t = (what: string) => enc(`AWSTemplateFormatVersion: '2010-09-09'\nDescription: ${what}\nResources: {}\n`);
export const FILES: Record<string, Uint8Array> = {
  "wardensec-base.yaml": t("base"),
  "wardensec-base-sign-in.yaml": t("sign in"),
  "wardensec-boundaries.yaml": t("boundaries"),
  "wardensec-base-deploy.yaml": t("base deploy"),
  "wardensec-release.yaml": t("release store"),
  "wardensec-edge.yaml": t("different local edge template"),
  "wardensec-gate.yaml": readFileSync("infra/cloudformation/wardensec-gate.yaml"),
  "wardensec-gate.zip": enc("PK gate zip bytes"),
};
export const release = verifiedWith({
  "wardensec-edge.yaml": { bytes: FILES["wardensec-edge.yaml"] as Uint8Array, delivery: ["bucket"] },
  "wardensec-base-sign-in.yaml": { bytes: FILES["wardensec-base-sign-in.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-boundaries.yaml": { bytes: FILES["wardensec-boundaries.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-base.yaml": { bytes: FILES["wardensec-base.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-base-deploy.yaml": { bytes: FILES["wardensec-base-deploy.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-release.yaml": { bytes: FILES["wardensec-release.yaml"] as Uint8Array, delivery: ["inline"] },
  "wardensec-gate.yaml": { bytes: FILES["wardensec-gate.yaml"] as Uint8Array, delivery: ["bucket"] },
  "wardensec-gate.zip": { bytes: FILES["wardensec-gate.zip"] as Uint8Array },
});
export const ADMIN = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Admin`;
export const DEPLOY = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-Deploy`;
export const REGION = "eu-central-1";
export const JOURNAL = "/home/.warden/journal";

export async function stoppedAfterA02(images = true, sharedClock = false) {
  const world = new WindowWorld(ESTATE_ACCOUNT);
  const e = bootstrapEstate({ images, ...(sharedClock ? { journalClock: () => world.nowMs } : {}) });
  e.home(REGION);
  const out = await runA02(
    { aws: e.aws, window: world.port(), region: REGION, confirm: async () => true, sleep: () => Promise.resolve() },
    {
      release,
      read: (name) => FILES[name] ?? null,
      account: ESTATE_ACCOUNT,
      principalArn: ADMIN,
      base: {
        ConsoleHostname: "console.example.com",
        InstallerTrust: "iam-role",
        InstallerPrincipals: ADMIN,
        NodeRoleArn: "",
      },
      gate: {
        ClusterName: "demo",
        ClusterSecurityGroupId: "sg-01234567",
        VpcId: "vpc-01234567",
        PrivateSubnetIds: "subnet-01234567",
        S3PrefixListId: "pl-01234567",
        OwnerEmail: "owner@example.com",
      },
      drawInstallId: () => "abcd2345",
    },
  );
  expect(out.state, JSON.stringify(out)).toBe("done");
  // The walk got as far as one act stack, made by the gate as Wardensec-Deploy.
  e.stacks.set("wardensec-cluster", {
    status: "CREATE_COMPLETE",
    parameters: { InstallId: "abcd2345" },
    outputs: {},
    role: DEPLOY,
  });
  return { e, world };
}

export const run = (
  e: ReturnType<typeof bootstrapEstate>,
  world: WindowWorld,
  typed: string,
  o: {
    release?: boolean;
    fold?: () => Promise<{ state: FoldState } | { unread: string }>;
    gateStatus?: StoppedDeps["gateStatus"];
    stopUnsigned?: StoppedDeps["stopUnsigned"];
    verifyFrozenCluster?: StoppedDeps["verifyFrozenCluster"];
    releaseChoice?: StoppedDeps["releaseChoice"];
    spoolLocked?: StoppedDeps["spoolLocked"];
    recoveringSession?: string;
    stoppedBaseline?: StoppedDeps["stoppedBaseline"];
    serialSession?: StoppedDeps["serialSession"];
    atPrompt?: () => void;
    onLine?: (line: string) => void;
    sleep?: (ms: number) => Promise<void>;
    transport?: StoppedDeps["transport"];
    /** What DescribeSecret answers for the decoy registry on each read. Defaults to the empty value the hub writes. */
    decoyRegistry?: () => Readonly<Record<string, unknown>> | "denied" | "missing";
    region?: string;
    globalAws?: StoppedDeps["aws"];
    regionalAws?: StoppedDeps["regionalAws"];
    noGlobal?: boolean;
    aws?: StoppedDeps["aws"];
    window?: (port: StoppedDeps["window"]) => StoppedDeps["window"];
    world?: RetainedWorld;
    names?: ReturnType<typeof memoryNamesIo>;
    asks?: string[];
    originalResources?: string[];
    now?: number;
  } = {},
) => {
  const hosting = world.tags.get("wardensec:hosting");
  const allowedPolicies = hostingPolicyArns(world.policyArns, Object.fromEntries(world.tags), {
    hosting: hosting === "ecs" ? "ecs" : "eks",
    legacy: hosting === undefined,
  });
  const printed: string[] = [];
  let beforeAsk = "";
  let approved = o.names?.read(`${JOURNAL}/${typed}/uninstall-stopped-targets`) != null;
  const stackNames = new Set(e.stacks.keys());
  const allowed = new Set(
    [...e.stacks.values()].flatMap((stack) =>
      Object.values(stack.resources ?? {}).map((resource) => resource.physical),
    ),
  );
  for (const id of o.originalResources ?? []) allowed.add(id);
  for (const arn of o.world?.tagged.get(typed) ?? []) {
    allowed.add(arn.split(":::").at(-1) ?? "");
    const key = /:key\/([^/]+)$/.exec(arn)?.[1];
    if (key !== undefined) allowed.add(key);
  }
  if (o.world !== undefined) {
    for (const id of o.world.pools.keys()) allowed.add(id);
    for (const id of o.world.zones) allowed.add(id);
  }
  const sdkCalls = [e.aws.calls, ...(o.world === undefined ? [] : [o.world.aws.calls])];
  const starts = sdkCalls.map((calls) => calls.length);
  const windowStart = world.calls.length;
  const otherStart = o.world?.writes.length ?? 0;
  const names = o.names ?? memoryNamesIo();
  let clock = o.now ?? ESTATE_NOW;
  // These runs start from a withdrawal of the zone's delegation journaled long enough ago for caches to forget it.
  if (o.world !== undefined && /^[a-z2-7]{8}$/.test(typed)) {
    const journal = batchRecorder(names, JOURNAL);
    for (const zone of o.world.zones)
      if (journal.delegationWithdrawnAt?.(typed, zone) == null)
        journal.recordDelegationWithdrawn?.(typed, zone, clock - 3 * 86_400_000, 172_800);
  }
  e.home(o.region ?? REGION);
  const signed = o.transport ?? o.world?.transport;
  const transport: NonNullable<StoppedDeps["transport"]> = (req) => {
    if (req.headers["x-amz-target"] !== "secretsmanager.DescribeSecret")
      return signed?.(req) ?? Promise.reject(new Error("no signed service answers here"));
    const answer = o.decoyRegistry?.() ?? {
      Description: INITIAL_EMBERS_DESCRIPTION,
      VersionIdsToStages: { seed: ["AWSCURRENT"] },
    };
    const code = { denied: "AccessDeniedException", missing: "ResourceNotFoundException" };
    return Promise.resolve(typeof answer === "string" ? jsonAnswer({ __type: code[answer] }, 400) : jsonAnswer(answer));
  };
  const done = stoppedUninstall({
    stoppedBaseline: o.stoppedBaseline,
    ...(o.serialSession === undefined ? {} : { serialSession: o.serialSession }),
    ...(o.recoveringSession ? { recoveringSession: o.recoveringSession } : {}),
    aws: o.aws ?? o.world?.aws ?? e.aws,
    credentials: async () => CREDS,
    transport,
    names: { dir: JOURNAL, files: names },
    now: () => clock,
    window: (o.window ?? ((w) => w))(world.port()),
    region: o.region ?? REGION,
    ...(o.noGlobal === true ? {} : { globalAws: o.globalAws ?? e.aws }),
    regionalAws: o.regionalAws ?? (() => null),
    account: ESTATE_ACCOUNT,
    release: o.release === false ? null : { verified: release, read: (name) => FILES[name] ?? null },
    fold: o.fold ?? (async () => ({ unread: NO_GENESIS })),
    ...(o.gateStatus === undefined ? {} : { gateStatus: o.gateStatus }),
    verifyFrozenCluster: o.verifyFrozenCluster ?? (() => Promise.resolve()),
    ...(o.releaseChoice === undefined ? {} : { releaseChoice: o.releaseChoice }),
    stopUnsigned:
      o.stopUnsigned ??
      (() =>
        e.stacks.has("wardensec-gate")
          ? Promise.resolve("stopped")
          : Promise.reject(new Error("The install service is gone."))),
    ...(o.spoolLocked === undefined ? {} : { spoolLocked: o.spoolLocked }),
    ask: (q) => {
      beforeAsk = printed.join("\n");
      approved ||= /^[a-z2-7]{8}$/.test(typed) && q.includes(typed);
      o.asks?.push(q);
      o.atPrompt?.();
      return Promise.resolve(typed);
    },
    print: (lines) => {
      printed.push(...lines);
      for (const line of lines) o.onLine?.(line);
    },
    sleep: async (ms) => {
      clock += ms;
      await o.sleep?.(ms);
    },
  });
  return done.then((r) => {
    const windowCalls = world.calls.slice(windowStart).map((entry): UninstallWrite => {
      const [action = "", detail] = entry.split(" ");
      return { service: "iam", action, input: { detail } };
    });
    const stack = /^arn:aws:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/([^/]+)\/[a-f0-9-]{36}$/;
    const writes = [
      ...sdkCalls.flatMap((calls, i) => calls.slice(starts[i])),
      ...windowCalls,
      ...(o.world?.writes.slice(otherStart) ?? []),
    ];
    expectUninstallWrites(writes, approved, ({ action, service, input }) => {
      if (service === "iam") {
        const detail = String(input.detail);
        return action === "TagRole" || action === "UntagRole"
          ? detail.split(",").every((key) => /^wardensec:window:/.test(key))
          : allowedPolicies.some((arn) => arn.endsWith(`/${detail}`));
      }
      if (service === "cloudformation") {
        if (action === "ExecuteChangeSet") return e.changeSets.has(String(input.ChangeSetName));
        const match = stack.exec(String(input.StackName));
        return (
          match !== null && String(input.StackName).includes(`:${ESTATE_ACCOUNT}:`) && stackNames.has(match[1] ?? "")
        );
      }
      if (service === "lambda") return allowed.has(String(input.FunctionName).split(":").at(-1) ?? "");
      if (service === "s3" && action === "PutObject")
        return (
          input.Bucket === ESTATE_BUCKET &&
          input.Key === "deploy-window.json" &&
          input.ExpectedBucketOwner === ESTATE_ACCOUNT &&
          (input.IfNoneMatch === "*" || typeof input.IfMatch === "string")
        );
      if (service === "s3")
        return (
          ["DeleteObjects", "DeleteBucket"].includes(action) &&
          (input.Bucket === ESTATE_BUCKET || allowed.has(String(input.Bucket)))
        );
      if (service === "route53") return action === "DeleteHostedZone" && allowed.has(String(input.Id));
      if (service === "cognito-idp") return allowed.has(String(input.UserPoolId));
      if (service === "elasticloadbalancing") return allowed.has(String(input.LoadBalancerArn));
      if (service === "kms") return allowed.has(String(input.KeyId ?? input.AliasName));
      if (service === "logs") return allowed.has(String(input.logGroupName));
      return false;
    });
    return { r, text: printed.join("\n"), beforeAsk, names };
  });
};

export const ID = "abcd2345";
export const AUTH = `wardensec-authority-${ESTATE_ACCOUNT}-${ID}-g01`;
export const STATE = `wardensec-state-${ESTATE_ACCOUNT}-${ID}`;
export const SPOOL = `wardensec-spool-${ESTATE_ACCOUNT}-${ID}`;
export const ADVISORIES = `wardensec-advisories-${ESTATE_ACCOUNT}-${ID}`;
export const SIGNED = `wardensec-signed-${ESTATE_ACCOUNT}-${ID}`;
export const EDGE_LOGS = `wardensec-edge-logs-${ESTATE_ACCOUNT}-${ID}`;
export const KEY = "ba775042-1111-4222-8333-444455556666";
export const KEY_ALIAS = `alias/wardensec-ledger-${ID}`;
export const SECRETS_KEY = "c0ffee00-1111-4222-8333-444455556666";
export const SECRETS_ALIAS = `alias/wardensec-secrets-${ID}`;
export const LOG_GROUP = `/wardensec/ledger/${ID}`;
export const POOL = "us-east-1_AbCdEf123";
export const ZONE = "Z0123456789ABC";
const ALB = `arn:aws:elasticloadbalancing:eu-central-1:${ESTATE_ACCOUNT}:loadbalancer/app/wardensec-${ID}-e1/50dc6c495c0c9188`;
export const bucket = (name: string) => ({ type: "AWS::S3::Bucket", physical: name });
export const tagged = { "wardensec:install": ID };
export const hubResources = {
  AuthorityBucket: bucket(AUTH),
  StateBucket: bucket(STATE),
  SpoolBucket: bucket(SPOOL),
  AdvisoriesBucket: bucket(ADVISORIES),
  SignedCodeBucket: bucket(SIGNED),
  LedgerLogGroup: { type: "AWS::Logs::LogGroup", physical: LOG_GROUP },
  CodeSigningProfile: { type: "AWS::Signer::SigningProfile", physical: "wd_fixture_profile" },
};
export const hub = "wardensec-hub";
export const defaultBuckets = (front: boolean): Record<string, FakeBucket> => ({
  [AUTH]: { versions: 3, lock: true, policyOf: hub, tags: tagged },
  [STATE]: { versions: 2, lock: true, policyOf: hub, tags: tagged },
  [SPOOL]: { versions: 4, policyOf: hub, tags: tagged },
  [ADVISORIES]: { versions: 19, policyOf: hub, tags: tagged },
  [SIGNED]: { versions: 5, policyOf: hub, tags: tagged },
  ...(front ? { [EDGE_LOGS]: { versions: 7, policyOf: "wardensec-edge", tags: tagged } } : {}),
});

export async function afterGo(
  over: {
    globalTags?: Record<string, string>;
    buckets?: Record<string, FakeBucket>;
    front?: boolean;
    suppliedZone?: boolean;
  } = {},
  region = "us-east-1",
) {
  const alb = ALB.replace(REGION, region);
  const { e, world } = await stoppedAfterA02();
  e.stacks.set(hub, {
    status: "CREATE_COMPLETE",
    parameters: { InstallId: ID, GlobalRegion: "us-east-1" },
    outputs: { AuthorityBucketName: AUTH, StateBucketName: STATE },
    role: DEPLOY,
    resources: hubResources,
  });
  e.stacks.set("wardensec-hub-global", {
    status: "CREATE_COMPLETE",
    parameters: { GlobalRegion: "us-east-1" },
    outputs: {},
    role: DEPLOY,
    tags: over.globalTags ?? tagged,
  });
  const front = over.front === true;
  const firewallId = "00000000-0000-4000-8000-000000000002";
  const acl = `arn:aws:wafv2:${region}:${ESTATE_ACCOUNT}:regional/webacl/wardensec-edge/${firewallId}`;
  const base = e.stacks.get("wardensec-base");
  if (!base) throw new Error("administrator fixture missing");
  const signIn = e.stacks.get("wardensec-base-sign-in");
  if (!signIn) throw new Error("sign-in fixture missing");
  if (front)
    signIn.resources = { WebAcl: { type: "AWS::WAFv2::WebACL", physical: `wardensec-edge|${firewallId}|REGIONAL` } };
  base.resources = {
    ...base.resources,
    LedgerKey: { type: "AWS::KMS::Key", physical: KEY },
    LedgerKeyAlias: { type: "AWS::KMS::Alias", physical: KEY_ALIAS },
    SecretsKey: { type: "AWS::KMS::Key", physical: SECRETS_KEY },
    SecretsKeyAlias: { type: "AWS::KMS::Alias", physical: SECRETS_ALIAS },
    ...(front
      ? {
          UserPool: { type: "AWS::Cognito::UserPool", physical: POOL },
          ...(over.suppliedZone ? {} : { PublicZone: { type: "AWS::Route53::HostedZone", physical: ZONE } }),
        }
      : {}),
  };
  if (front) {
    e.stacks.set("wardensec-edge", {
      status: "CREATE_COMPLETE",
      template: edgeTemplate.toString(),
      parameters: {
        InstallId: ID,
        ZoneId: over.suppliedZone ? "ZCUSTOMER" : ZONE,
        EdgeWebAclArn: acl,
        EdgeDeletionProtection: "on",
      },
      outputs: {},
      role: DEPLOY,
      resources: {
        Certificate: {
          type: "AWS::CertificateManager::Certificate",
          physical: `arn:aws:acm:${region}:${ESTATE_ACCOUNT}:certificate/${EDGE_CERTIFICATE_UUID}`,
        },
        EdgeLogBucket: bucket(EDGE_LOGS),
        FirstOperator: { type: "AWS::Cognito::UserPoolUser", physical: "wd-owner" },
        WebAclAlbAssociation: { type: "AWS::WAFv2::WebACLAssociation", physical: alb },
        Alb: { type: "AWS::ElasticLoadBalancingV2::LoadBalancer", physical: alb },
      },
    });
    e.stacks.set("wardensec-address", {
      status: "CREATE_COMPLETE",
      parameters: { InstallId: ID },
      outputs: {},
      role: DEPLOY,
      resources: {
        NothingToCreate: { type: "AWS::CloudFormation::WaitConditionHandle", physical: "wait-condition handle" },
      },
    });
  }
  const w = retainedWorld(e, {
    buckets: over.buckets ?? defaultBuckets(front),
    pools: front ? [POOL] : [],
    zones: front ? [ZONE] : [],
    albs: front ? [alb] : [],
    firewallArn: acl,
    tagged: {
      [ID]: [
        ...Object.keys(over.buckets ?? defaultBuckets(front)).map((b) => `arn:aws:s3:::${b}`),
        ...(front
          ? [
              `arn:aws:cognito-idp:${region}:${ESTATE_ACCOUNT}:userpool/${POOL}`,
              ...(over.suppliedZone ? [] : [`arn:aws:route53:::hostedzone/${ZONE}`]),
            ]
          : []),
        `arn:aws:logs:${region}:${ESTATE_ACCOUNT}:log-group:${LOG_GROUP}`,
        `arn:aws:kms:${region}:${ESTATE_ACCOUNT}:key/${KEY}`,
        `arn:aws:kms:${region}:${ESTATE_ACCOUNT}:key/${SECRETS_KEY}`,
      ],
    },
    aliases: { [KEY]: [KEY_ALIAS], [SECRETS_KEY]: [SECRETS_ALIAS] },
  });
  return { e, world, w };
}

/** The base as a fresh install leaves it: its deploy role is Wardensec-DeployV2, admitted at a pinned journal version. */
export function freshDeployRole(e: ReturnType<typeof bootstrapEstate>) {
  const base = e.stacks.get("wardensec-base");
  if (!base) throw new Error("administrator fixture missing");
  base.parameters.DeployJournalVersion = "3HL4kqtJlcpXroDTDmJ.rmSpXd3dIbrH";
  base.outputs.DeployRoleArn = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Wardensec-DeployV2`;
}
