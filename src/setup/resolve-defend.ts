import { z } from "zod";
import { type AwsCaller, callAllListed } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { readExecutedStack } from "../install/context.js";
import { STACK_NAMES } from "../install/contract.js";
import { MAX_DEFEND_CONTROL_PLANE_SUBNETS } from "../install/defend-network.js";
import type { Answers } from "./answers.js";
import {
  isSignedKeyFor,
  plannedSignedKey,
  plannedSignedSha256,
  type SignedCode,
  signedPrefix,
} from "./code-signing.js";
import type { GenesisHash } from "./genesis.js";
import type { DefendSource, ParameterSource } from "./sources.js";

// Act A17's parameter sources. Every value is read, read back, or refused until typed: none is left to the Defend
// template's default without a sentence saying so.

// The reads A17 makes through setup's own session (src/setup/dispatch.ts wires them): A03's stock and position 0 are
// S3 objects, which the read-only door deliberately cannot read. Absent, nothing on this run could read them.
export interface DefendReads {
  verifierSha256(): Promise<{ sha256: string } | { unread: string }>;
  genesisSha256(bucket: string): Promise<GenesisHash>;
  /**
   * The verifier zip as the install's own profile signed it: `carriedKey`, re-hashed, when the stack carries one this
   * release's signing wrote; otherwise a new signing job where this run may write, or unread.
   */
  signedVerifier?(at: SignedVerifierAt): Promise<SignedCode | { unread: string }>;
  /** the digest read for A10's signer zip (wardensec-signer.zip). */
  signerSha256?(): Promise<{ sha256: string } | { unread: string }>;
  /**
   * Told what A10's signer zip will be signed from once the plan is approved. The plan itself carries values planned
   * from the zip's digest (plannedSignedKey), so reading it signs nothing; the run settles them with this.
   */
  signerPlanned?(toSign: SignerToSign): void;
}

/** What the run needs to settle A10's planned signer values: the signing to find or make, and what the stack carries. */
export interface SignerToSign {
  readonly at: SignedVerifierAt;
  /** The SignerCodeSha256 the edge stack carries for the same release, "" when it carries none. */
  readonly carriedSha256: string;
}

export interface SignedVerifierAt {
  readonly profileName: string;
  readonly signedBucket: string;
  /** The release zip's digest as the verified release lists it, hex. */
  readonly releaseSha256: string;
  readonly carriedKey: string | null;
}

export interface DefendUnread {
  source: DefendSource;
  why: string;
  defaultApplies?: string;
  refuseDefault: true;
}

export interface DefendResolution {
  values: Map<DefendSource, string>;
  provenance: Map<DefendSource, string>;
  unread: DefendUnread[];
}

const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const CIDR = /^([0-9]{1,3}\.){3}[0-9]{1,3}\/[0-9]{1,2}$/;
const ROUTE_TABLE = /^rtb-[0-9a-f]{8,17}$/;
const RUNTIME_ARN = /^arn:aws[a-z-]*:lambda:[a-z0-9-]+::runtime:[0-9a-f]{64}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const CSC_ARN = /^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:code-signing-config:csc-[a-z0-9]{17}$/;
const PROFILE = /^[a-zA-Z0-9_]{2,64}$/;

const SUBNETS = [
  "controlPlaneSubnetCidr1",
  "controlPlaneSubnetCidr2",
  "controlPlaneSubnetCidr3",
  "controlPlaneSubnetCidr4",
] as const satisfies readonly DefendSource[];
const TABLES = [
  "controlPlaneRouteTable1",
  "controlPlaneRouteTable2",
  "controlPlaneRouteTable3",
  "controlPlaneRouteTable4",
] as const satisfies readonly DefendSource[];

// Read back from the Defend stack: the source, the parameter it fills, its shape, and where a first value comes from.
const CARRIED: readonly (readonly [DefendSource, string, RegExp, string])[] = [
  [
    "verifierRuntimeVersionArn",
    "VerifierRuntimeVersionArn",
    RUNTIME_ARN,
    "the nodejs22.x runtime version to pin: `aws lambda get-function-configuration --function-name wardensec-signer` prints the one the signer runs, as RuntimeVersionConfig.RuntimeVersionArn",
  ],
];
const DERIVED = ["verifierCodeSha256", "genesisSha256"] as const satisfies readonly DefendSource[];
const SIGNING = [
  "codeSigningConfigArn",
  "signedCodeBucket",
  "verifierSignedKey",
  "signerSignedKey",
  "signerCodeSha256",
] as const satisfies readonly DefendSource[];

/** Lambda's CodeSha256: the base64 of the binary digest a hex SHA-256 spells. */
export function lambdaCodeSha256(hex: string): string {
  return Buffer.from(hex, "hex").toString("base64");
}

const ClusterSubnets = z.object({
  cluster: z
    .object({
      resourcesVpcConfig: z
        .object({ vpcId: z.string().optional(), subnetIds: z.array(z.string()).optional() })
        .optional(),
    })
    .optional(),
});
const SubnetCidrs = z.object({
  Subnets: z.array(z.object({ SubnetId: z.string().optional(), CidrBlock: z.string().optional() })).optional(),
});
const RouteTables = z.object({
  RouteTables: z
    .array(
      z.object({
        RouteTableId: z.string().optional(),
        Associations: z.array(z.object({ SubnetId: z.string().optional(), Main: z.boolean().optional() })).optional(),
      }),
    )
    .optional(),
});

const reason = (e: unknown): string =>
  e instanceof Error ? (("code" in e && typeof e.code === "string" ? e.code : null) ?? e.message) : String(e);

export function isDefendSource(source: ParameterSource): source is DefendSource {
  return (
    source === "hubStateBucket" ||
    source === "hubAuthorityBucket" ||
    (SUBNETS as readonly string[]).includes(source) ||
    (TABLES as readonly string[]).includes(source) ||
    CARRIED.some(([s]) => s === source) ||
    (DERIVED as readonly string[]).includes(source) ||
    source === "verifierReserveConcurrency" ||
    (SIGNING as readonly string[]).includes(source)
  );
}

export async function resolveDefendSources(
  deps: {
    aws: ReadOnlyAws;
    answers: Answers;
    defend?: DefendReads;
    release?: { readonly bucket: string; readonly release: string } | { readonly unread: string };
  },
  wanted: ReadonlySet<ParameterSource>,
): Promise<DefendResolution> {
  const out: DefendResolution = { values: new Map(), provenance: new Map(), unread: [] };
  const want = (s: DefendSource) => wanted.has(s);
  const refuse = (source: DefendSource, why: string, defaultApplies?: string) =>
    out.unread.push({ source, why, refuseDefault: true, ...(defaultApplies === undefined ? {} : { defaultApplies }) });
  const keep = (source: DefendSource, value: string, where: string) => {
    out.values.set(source, value);
    out.provenance.set(source, where);
  };

  let authorityBucket: string | null = null;
  // The hub's code-signing outputs, null where unread.
  let signing: { config: string; bucket: string; profile: string } | null = null;
  let signingUnread = "nothing on this run read the hub stack";
  const signingWanted = SIGNING.some(want) || want("verifierCodeSha256");
  const signerWanted = want("signerSignedKey") || want("signerCodeSha256");
  if (want("hubStateBucket") || want("hubAuthorityBucket") || want("genesisSha256") || signingWanted) {
    const name = STACK_NAMES.hub;
    let outputs: Record<string, string> | null = null;
    let failed: string | null = null;
    try {
      outputs = (await readExecutedStack(deps.aws, name))?.outputs ?? null;
    } catch (e) {
      failed = reason(e);
    }
    for (const [source, output] of [
      ["hubStateBucket", "StateBucketName"],
      ["hubAuthorityBucket", "AuthorityBucketName"],
    ] as const) {
      const value = (outputs?.[output] ?? "").trim();
      if (source === "hubAuthorityBucket" && BUCKET.test(value)) authorityBucket = value;
      if (!want(source)) continue;
      if (BUCKET.test(value)) keep(source, value, `read from stack ${name}: its ${output} output`);
      else
        refuse(
          source,
          failed !== null
            ? `reading stack ${name}: ${failed}`
            : outputs === null
              ? `stack ${name} does not exist; A06 builds it before A17`
              : `stack ${name} has no usable ${output} output`,
        );
    }
    if (signingWanted) {
      const config = (outputs?.CodeSigningConfigArn ?? "").trim();
      const bucket = (outputs?.SignedCodeBucketName ?? "").trim();
      const profile = (outputs?.CodeSigningProfileName ?? "").trim();
      if (CSC_ARN.test(config) && BUCKET.test(bucket) && PROFILE.test(profile)) signing = { config, bucket, profile };
      else
        signingUnread =
          failed !== null
            ? `reading stack ${name}: ${failed}`
            : outputs === null
              ? `stack ${name} does not exist; A06 builds it before A17`
              : `stack ${name} has no code-signing outputs yet: run A06 again with this release, which adds the signing profile, its code signing config and the signed-code bucket`;
      const where = `read from stack ${name}`;
      if (want("codeSigningConfigArn")) {
        if (signing === null) refuse("codeSigningConfigArn", signingUnread);
        else keep("codeSigningConfigArn", signing.config, `${where}: its CodeSigningConfigArn output`);
      }
      if (want("signedCodeBucket")) {
        if (signing === null) refuse("signedCodeBucket", signingUnread);
        else keep("signedCodeBucket", signing.bucket, `${where}: its SignedCodeBucketName output`);
      }
    }
  }

  if (signerWanted) await resolveSignedSigner(deps, want, keep, refuse, signing, signingUnread);

  if ([...SUBNETS, ...TABLES].some(want)) await resolveControlPlane(deps, keep, refuse);

  const carriedWanted = CARRIED.filter(([s]) => want(s));
  const derivedWanted = DERIVED.some(want) || want("verifierSignedKey");
  if (carriedWanted.length > 0 || derivedWanted || want("verifierReserveConcurrency")) {
    const name = STACK_NAMES.defend;
    let parameters: Record<string, string> | null = null;
    let failed: string | null = null;
    try {
      parameters = (await readExecutedStack(deps.aws, name))?.parameters ?? null;
    } catch (e) {
      failed = reason(e);
    }
    const releaseName = deps.release !== undefined && "release" in deps.release ? deps.release.release : null;
    const sameRelease = parameters !== null && releaseName !== null && (parameters.Release ?? "") === releaseName;
    for (const [source, key, pattern, howTo] of carriedWanted) {
      const carried = (parameters?.[key] ?? "").trim();
      if (failed !== null) refuse(source, `reading stack ${name}: ${failed}; type ${howTo}`);
      else if (parameters === null) refuse(source, `a first install has no ${key} to read back; type ${howTo}`);
      else if (!pattern.test(carried)) refuse(source, `stack ${name} carries no usable ${key}; type ${howTo}`);
      else keep(source, carried, `read from stack ${name}: this step keeps the ${key} the verifier runs with`);
    }
    // A value the stack carries must be the one its source holds now; a difference means one of them was changed.
    const checked = (source: DefendSource, key: string, derived: string, where: string, carriedApplies: boolean) => {
      const carried = (parameters?.[key] ?? "").trim();
      if (failed !== null) refuse(source, `reading stack ${name}: ${failed}, so its ${key} cannot be checked`);
      else if (carriedApplies && carried !== "" && carried !== derived)
        refuse(
          source,
          `stack ${name} carries ${key} ${carried}, and ${where} says ${derived}: one of them was changed outside Warden, so this step is refused until you find which`,
        );
      else keep(source, derived, `read from ${where}`);
    };
    if (want("verifierCodeSha256") || want("verifierSignedKey")) {
      const both = (why: string) => {
        if (want("verifierCodeSha256")) refuse("verifierCodeSha256", why);
        if (want("verifierSignedKey")) refuse("verifierSignedKey", why);
      };
      const read =
        deps.defend === undefined
          ? { unread: "nothing on this run could read it" }
          : await deps.defend.verifierSha256();
      const where = `release ${releaseName ?? "(unread)"}'s load (wardensec-verifier.zip)`;
      if ("unread" in read) both(`reading ${where}: ${read.unread}`);
      else if (!SHA256.test(read.sha256)) both(`${where} lists no usable digest`);
      else if (signing === null) both(signingUnread);
      else if (failed !== null) both(`reading stack ${name}: ${failed}, so its signed verifier cannot be checked`);
      else {
        const carriedKey = (parameters?.VerifierSignedKey ?? "").trim();
        const reusable =
          sameRelease && isSignedKeyFor(carriedKey, "wardensec-verifier.zip", read.sha256) ? carriedKey : null;
        const signed =
          deps.defend?.signedVerifier === undefined
            ? {
                unread:
                  "the verifier zip is signed with this account's own signing profile when Defend starts (`warden defend on`); showing the step summary signs nothing",
              }
            : await deps.defend.signedVerifier({
                profileName: signing.profile,
                signedBucket: signing.bucket,
                releaseSha256: read.sha256,
                carriedKey: reusable,
              });
        if ("unread" in signed) both(signed.unread);
        else if (!isSignedKeyFor(signed.key, "wardensec-verifier.zip", read.sha256) || !SHA256.test(signed.sha256))
          both(`the signed verifier zip is not under ${signing.bucket}/signed/wardensec-verifier/${read.sha256}/`);
        else {
          const reused = signed.key === reusable;
          const signedWhere = reused
            ? `the signed zip stack ${name} carries, ${signing.bucket}/${signed.key}, hashed again`
            : signedNowOrEarlier(signed, signing, where);
          if (want("verifierSignedKey")) keep("verifierSignedKey", signed.key, `read from ${signedWhere}`);
          if (want("verifierCodeSha256"))
            checked("verifierCodeSha256", "VerifierCodeSha256", lambdaCodeSha256(signed.sha256), signedWhere, reused);
        }
      }
    }
    if (want("genesisSha256")) {
      if (authorityBucket === null)
        refuse(
          "genesisSha256",
          `stack ${STACK_NAMES.hub} names no ledger bucket to read the first-signature record from`,
        );
      else {
        const where = `the first-signature record ${authorityBucket}/r/000000000000.json`;
        const read =
          deps.defend === undefined
            ? { unread: "nothing on this run could read it" }
            : await deps.defend.genesisSha256(authorityBucket);
        if (read === "absent")
          refuse(
            "genesisSha256",
            `${where} is not written yet: Defend is enabled after the first person's the first signature`,
          );
        else if ("unread" in read) refuse("genesisSha256", `${read.unread}`);
        else checked("genesisSha256", "GenesisSha256", read.sha256, where, true);
      }
    }
    if (want("verifierReserveConcurrency")) {
      const carried = (parameters?.ReserveConcurrency ?? "").trim();
      if (failed !== null)
        refuse(
          "verifierReserveConcurrency",
          `reading stack ${name}: ${failed}`,
          '"no" — a reservation the verifier has would be released',
        );
      else if (parameters !== null && /^(yes|no)$/.test(carried))
        keep(
          "verifierReserveConcurrency",
          carried,
          `read from stack ${name}: this step keeps the reservation A17 recorded`,
        );
      else
        keep(
          "verifierReserveConcurrency",
          "no",
          "Shared Lambda concurrency. Lambda requires 100 or more unreserved slots after all four reservations.",
        );
    }
  }
  return out;
}

async function resolveControlPlane(
  deps: { aws: AwsCaller; answers: Pick<Answers, "cluster"> },
  keep: (s: DefendSource, v: string, where: string) => void,
  refuse: (s: DefendSource, why: string) => void,
): Promise<void> {
  const all = [...SUBNETS, ...TABLES];
  const fail = (why: string) => {
    for (const s of all) refuse(s, why);
  };
  const cluster = deps.answers.cluster;
  try {
    const described = await deps.aws.call("eks", "DescribeCluster", { name: cluster }, ClusterSubnets);
    const vpc = described.cluster?.resourcesVpcConfig?.vpcId ?? "";
    const ids = described.cluster?.resourcesVpcConfig?.subnetIds ?? [];
    if (ids.length === 0 || vpc === "") return fail(`cluster ${cluster} reports no control-plane subnets`);
    if (ids.length > MAX_DEFEND_CONTROL_PLANE_SUBNETS)
      return fail(
        `cluster ${cluster} places its control plane in ${ids.length} subnets and the isolated network routes to at most ${MAX_DEFEND_CONTROL_PLANE_SUBNETS}`,
      );
    const [subnets, tables] = await Promise.all([
      deps.aws.call("ec2", "DescribeSubnets", { SubnetIds: ids }, SubnetCidrs),
      callAllListed(
        deps.aws,
        "ec2",
        "DescribeRouteTables",
        { Filters: [{ Name: "vpc-id", Values: [vpc] }] },
        RouteTables,
        "RouteTables",
      ),
    ]);
    const cidrOf = new Map((subnets.Subnets ?? []).map((s) => [s.SubnetId ?? "", s.CidrBlock ?? ""]));
    const main = (tables.RouteTables ?? []).find((t) => (t.Associations ?? []).some((a) => a.Main === true));
    const tableOf = (subnet: string) =>
      (tables.RouteTables ?? []).find((t) => (t.Associations ?? []).some((a) => a.SubnetId === subnet)) ?? main;
    const cidrs = ids.map((id) => cidrOf.get(id) ?? "");
    const distinct = [...new Set(ids.map((id) => tableOf(id)?.RouteTableId ?? ""))];
    if (cidrs.some((c) => !CIDR.test(c))) return fail(`a control-plane subnet of ${cluster} has no IPv4 CIDR`);
    if (distinct.some((t) => !ROUTE_TABLE.test(t)))
      return fail(`a control-plane subnet of ${cluster} uses no route table this read could name`);
    if (distinct.length > TABLES.length)
      return fail(`the control-plane subnets of ${cluster} use more than ${TABLES.length} route tables`);
    const where = `read from cluster ${cluster}: its control-plane subnets and the route tables they use`;
    for (const [i, s] of SUBNETS.entries()) keep(s, cidrs[i] ?? "", where);
    for (const [i, s] of TABLES.entries()) keep(s, distinct[i] ?? "", where);
  } catch (e) {
    fail(`reading cluster ${cluster}'s control-plane network: ${reason(e)}`);
  }
}

export async function defendControlPlaneProblem(aws: AwsCaller, cluster: string): Promise<string | null> {
  let problem: string | null = null;
  await resolveControlPlane(
    { aws, answers: { cluster } },
    () => undefined,
    (_, why) => {
      problem = why;
    },
  );
  return problem;
}

// A10's signer zip is signed with the install's own profile when the act runs, but the plan cannot wait for that: the
// key AWS Signer names (`<prefix><job id>.zip`) and the signed zip's digest exist only after a job has run, and only
// `do` runs one. So the card plans both from the release's zip digest alone (plannedSignedKey, plannedSignedSha256), the
// same whether or not a signing exists, and hands the run what it needs to settle them after the approval
// (`signerPlanned`): find the signing already made for that digest, or make it, and hold it to the plan (dispatch.ts
// settleSigner).
async function resolveSignedSigner(
  deps: Parameters<typeof resolveDefendSources>[0],
  want: (s: DefendSource) => boolean,
  keep: (source: DefendSource, value: string, where: string) => void,
  refuse: (source: DefendSource, why: string) => void,
  signing: { config: string; bucket: string; profile: string } | null,
  signingUnread: string,
): Promise<void> {
  const FILE = "wardensec-signer.zip";
  const both = (why: string) => {
    if (want("signerSignedKey")) refuse("signerSignedKey", why);
    if (want("signerCodeSha256")) refuse("signerCodeSha256", why);
  };
  const name = STACK_NAMES.edge;
  let parameters: Record<string, string> | null = null;
  let failed: string | null = null;
  try {
    parameters = (await readExecutedStack(deps.aws, name))?.parameters ?? null;
  } catch (e) {
    failed = reason(e);
  }
  const releaseName = deps.release !== undefined && "release" in deps.release ? deps.release.release : null;
  const sameRelease = parameters !== null && releaseName !== null && (parameters.Release ?? "") === releaseName;
  const read =
    deps.defend?.signerSha256 === undefined
      ? { unread: "nothing on this run could read it" }
      : await deps.defend.signerSha256();
  const where = `release ${releaseName ?? "(unread)"}'s load (${FILE})`;
  if ("unread" in read) return both(`reading ${where}: ${read.unread}`);
  if (!SHA256.test(read.sha256)) return both(`${where} lists no usable digest`);
  if (signing === null) return both(signingUnread.replace("before A17", "before A10"));
  if (failed !== null) return both(`reading stack ${name}: ${failed}, so its signed signer cannot be checked`);
  const carriedKey = (parameters?.SignerSignedKey ?? "").trim();
  const reusable = sameRelease && isSignedKeyFor(carriedKey, FILE, read.sha256) ? carriedKey : null;
  deps.defend?.signerPlanned?.({
    at: {
      profileName: signing.profile,
      signedBucket: signing.bucket,
      releaseSha256: read.sha256,
      carriedKey: reusable,
    },
    carriedSha256: reusable === null ? "" : (parameters?.SignerCodeSha256 ?? "").trim(),
  });
  const planned = `planned from ${where}'s digest ${read.sha256}; the zip is signed with this account's profile ${signing.profile} (or the signing already made for that digest is reused) when you approve, and the step is refused if the job wrote anywhere but ${signing.bucket}/${signedPrefix(FILE, read.sha256)}`;
  if (want("signerSignedKey")) keep("signerSignedKey", plannedSignedKey(FILE, read.sha256), planned);
  if (want("signerCodeSha256")) keep("signerCodeSha256", plannedSignedSha256(FILE, read.sha256), planned);
}

function signedNowOrEarlier(signed: SignedCode, signing: { profile: string; bucket: string }, where: string): string {
  return signed.earlier === true
    ? `the zip this account's profile ${signing.profile} signed earlier from ${where}'s digest, ${signing.bucket}/${signed.key}, hashed again`
    : `the zip signed now with this account's profile ${signing.profile}, after it hashed to ${where}'s digest`;
}
