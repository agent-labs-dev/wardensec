import { createHash } from "node:crypto";
import { isPinnedS3Version, STACK_NAMES } from "../install/contract.js";
import { DEFEND_CLUSTER_NETWORK, MAX_DEFEND_CONTROL_PLANE_SUBNETS } from "../install/defend-network.js";
import type { EstateRead, ValueEnv } from "../install/param-sources.js";
import type { DeriveResult } from "./apply/params.js";
import { deriveParam } from "./apply/params.js";
import type { DefendStackPlan } from "./derived/defend.js";
import { StackOutputError } from "./stack-outputs.js";

// The gate's own reads for the Defend stacks, a Defend-only exception to carrying derived values from signed state.
//
// After genesis every other stack's derived values are carried from signed state. The Defend stacks cannot be: genesis
// cannot hold them (GenesisSha256 is genesis's own hash, the signed zips are written by a signing job after it, the
// enclave's outputs exist only once the Defend stack does). So at plan time the gate reads each one itself, the reads
// setup's act A17 makes (src/setup/resolve-defend.ts), and never takes a caller's word for any of them:
//
//   HubVpcId, ClusterSubnetCidr1..4,   the resident cluster's control plane (eks:DescribeCluster), its subnets'
//   ClusterRouteTable1..4              CIDRs (ec2:DescribeSubnets) and the distinct route tables they use, an explicit
//                                      association or the VPC's main table (ec2:DescribeRouteTables), in subnet order.
//                                      More than four of either is refused, never cut.
//   StateBucket, AuthorityBucket,      the hub stack's outputs.
//   CodeSigningConfigArn, SignedCode-
//   Bucket, SigningProfileVersionArn
//   VerifierSignedKey, FenceWriter-    the signed zip under signed/<stem>/<the adopted release's digest of the zip>/ in
//   CodeSha256, VerifierCodeSha256,    the hub's signed-code bucket, listed and read by the gate and hashed: the key a
//   FenceWriterSignedKey               stack already runs when it is still there, else the newest. A zip nobody signed
//                                      for this release is not read; the gate does not sign.
//   VerifierRuntimeVersionArn          the gate's own function's runtime version (nodejs22.x, the verifier's runtime).
//   GenesisSha256                      position 0's hash, from the gate's own fold.
//   SigningHost                        the signing party genesis signed (sign.<zone>).
//   EnclaveCidr                        the stack's own, else the first 10.255.N.0/24 clear of the hub VPC's routes on
//                                      EKS, or 10.255.0.0/24 on ECS, where the enclave never peers.
//   OrgId                              the hub stack's own OrgId, empty for one account.
//   ReserveConcurrency                 the Defend stack's own value, kept; "no" on a first install, as A17 does.
//   DefendEip, DefendStsVpce, DefendS3Vpce, the Defend stack's outputs.
//   VerifierSecurityGroupId
//   EstateEgressCidrs                  the resident cluster's NAT addresses on EKS, or the ECS stack's own output.
//   Release, ReleaseBucket, InstallId, the adopted release's line, the gate's own bucket and install (the tag every
//   the rest                           Defend resource carries), the account and Region.
//
// The values the bell derived from the effective Defend configuration (derived/defend.ts: DefendEnabled, BlockSets,
// ProtectedPrincipals, the hub's account and Region, a cluster's name and groups) are taken as the bell gave them. Each
// read fails quiet to "not read: <what>", which refuses the plan (GATE_PARAM_NOT_READ); nothing has a default.

/** One stack as DescribeStacks shows it, or null when it does not exist. */
export interface StackRead {
  readonly params: Readonly<Record<string, string>>;
  readonly outputs: Readonly<Record<string, string>>;
  readonly status?: string;
  readonly changedAt?: number;
}

/** The reads the gate makes, each over its own awslite client (head-wiring.ts). */
export interface DefendEstateReads {
  stack(name: string, read: "params" | "outputs"): Promise<StackRead | null>;
  verifierSettled?(changedAt: number): Promise<boolean>;
  cluster(name: string): Promise<{ readonly vpcId: string | null; readonly subnetIds: readonly string[] }>;
  subnetCidrs(ids: readonly string[]): Promise<ReadonlyMap<string, string>>;
  routeTables(vpcId: string): Promise<
    readonly {
      readonly routeTableId: string;
      readonly associations: readonly { readonly subnetId: string | null; readonly main: boolean }[];
      readonly routes?: readonly { readonly destination: string; readonly local: boolean }[];
    }[]
  >;
  /** The public addresses of the VPC's available NAT gateways. */
  natAddresses(vpcId: string): Promise<readonly string[]>;
  /** The runtime version the gate's own function runs, or null. */
  ownRuntimeVersionArn(): Promise<string | null>;
  listSigned(bucket: string, prefix: string): Promise<readonly { readonly key: string; readonly lastModified: Date }[]>;
  getSigned(bucket: string, key: string): Promise<{ readonly body: Uint8Array; readonly versionId: string | null }>;
}

/** What the gate holds itself: where it runs, its fold's facts, and the adopted release. */
export interface DefendEstateFacts {
  readonly account: string;
  readonly region: string;
  readonly installId: string;
  readonly releaseBucket: string;
  /** The adopted release's line (v1.2.3) and its zips' digests, hex, from its verified release.txt. */
  readonly release: {
    readonly name: string;
    readonly verifierSha256: string | null;
    readonly fenceWriterSha256: string | null;
  };
  /** Position 0's hash, the resident cluster's ARN and the signing party, from the gate's own fold. */
  readonly genesisSha256: string | null;
  readonly ownClusterArn: string | null;
  readonly onEcs?: boolean;
  readonly signingHost: string | null;
}

export const HUB_STACK_NAME = "wardensec-hub";
export const DEFEND_STACK = "wardensec-defend";

const MAX_ZIP_BYTES = 50 * 1024 * 1024;
const SLOTS = MAX_DEFEND_CONTROL_PLANE_SUBNETS;
const MAX_EGRESS = 50;
const CIDR = /^([0-9]{1,3}\.){3}[0-9]{1,3}\/[0-9]{1,2}$/;
const RTB = /^rtb-[0-9a-f]{8,17}$/;
const IPV4 = /^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const SIGNED_TAIL = /^[A-Za-z0-9._-]{1,128}$/;
const CLUSTER_ARN = /^arn:aws(?:-[a-z]+)*:eks:[a-z0-9-]+:[0-9]{12}:cluster\/([A-Za-z0-9][A-Za-z0-9_-]{0,99})$/;
const RUNTIME_ARN = /^arn:aws[a-z-]*:lambda:[a-z0-9-]+::runtime:[0-9a-f]{64}$/;
const ORG_ID = /^o-[a-z0-9]{10,32}$/;

/**
 * The resident cluster's reads, each in fixed words: a GATE_PARAM_NOT_READ names which one failed, and the head logs it
 * by its key (handler.ts reportParamNotRead).
 */
export const READ = {
  noCluster: "the install's own cluster (neither genesis nor the install service's CLUSTER_ARN names one)",
  cluster: "the resident cluster (eks:DescribeCluster failed)",
  vpc: "the resident cluster's VPC (eks:DescribeCluster names none)",
  subnets: "the control plane's subnet ranges (ec2:DescribeSubnets failed)",
  routeTables: "the cluster VPC's route tables (ec2:DescribeRouteTables failed)",
} as const;
export type DefendRead = (typeof READ)[keyof typeof READ];

/** A refusal's read by its key (noCluster, cluster, vpc, subnets, routeTables), or "other": what a log line may carry. */
export function defendReadKey(text: string): keyof typeof READ | "other" {
  return (Object.keys(READ) as (keyof typeof READ)[]).find((k) => READ[k] === text) ?? "other";
}

type Got = { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly notRead: string };
const ok = (value: unknown): Got => ({ ok: true, value });
const no = (what: string): Got => ({ ok: false, notRead: `not read: ${what}` });

const quiet = async <T>(read: () => Promise<T>): Promise<T | null> => {
  try {
    return await read();
  } catch (e) {
    if (e instanceof StackOutputError) throw e;
    return null;
  }
};

/** Lambda's CodeSha256: the base64 of the zip's SHA-256. */
export function lambdaCodeSha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("base64");
}

/** The prefix a signing job writes one release's signed zip under (src/setup/code-signing.ts `signedPrefix`). */
export function signedPrefix(stem: "wardensec-verifier" | "wardensec-fence-writer", releaseHex: string): string {
  return `signed/${stem}/${releaseHex}/`;
}

/**
 * The control plane's network, as A17 resolves it: the subnets' CIDRs in the order EKS lists them and the distinct
 * route tables they use (an explicit association, else the VPC's main table), in subnet order.
 */
const subnetLimit = (count: number): string => `more than ${SLOTS} control-plane subnets (found ${count})`;

export function controlPlaneNetwork(
  subnetIds: readonly string[],
  cidrOf: ReadonlyMap<string, string>,
  tables: Awaited<ReturnType<DefendEstateReads["routeTables"]>>,
): { readonly cidrs: readonly string[]; readonly tables: readonly string[] } | { readonly notRead: string } {
  if (subnetIds.length === 0) return { notRead: "the resident cluster's control-plane subnets" };
  if (subnetIds.length > SLOTS) return { notRead: subnetLimit(subnetIds.length) };
  const main = tables.filter((t) => t.associations.some((a) => a.main));
  const tableOf = (s: string) => {
    const explicit = tables.filter((t) => t.associations.some((a) => a.subnetId === s));
    const applicable = explicit.length ? explicit : main;
    return applicable.length === 1 ? applicable[0] : undefined;
  };
  const cidrs = subnetIds.map((s) => cidrOf.get(s) ?? "");
  if (new Set(cidrs).size !== cidrs.length || cidrs.some((c) => !CIDR.test(c) || v4(c) === null))
    return { notRead: "a control-plane subnet's IPv4 CIDR" };
  const distinct = [...new Set(subnetIds.map((s) => tableOf(s)?.routeTableId ?? ""))];
  if (distinct.some((t) => !RTB.test(t))) return { notRead: "the route table of a control-plane subnet" };
  if (distinct.length > SLOTS)
    return { notRead: `more than ${SLOTS} control-plane route tables (found ${distinct.length})` };
  return { cidrs, tables: distinct };
}

/** The signed zip of one release: the carried key when it is still listed, else the newest; its bytes' CodeSha256. */
async function signedZip(
  reads: DefendEstateReads,
  bucket: string,
  stem: "wardensec-verifier" | "wardensec-fence-writer",
  releaseHex: string | null,
  carried: string | undefined,
): Promise<
  | { readonly key: string; readonly codeSha256: string; readonly versionId: string | null }
  | { readonly notRead: string; readonly unsigned?: true }
> {
  if (releaseHex === null || !HEX64.test(releaseHex)) return { notRead: `the adopted release's ${stem}.zip digest` };
  const prefix = signedPrefix(stem, releaseHex);
  const listed = await quiet(() => reads.listSigned(bucket, prefix));
  if (listed === null) return { notRead: `the signed-code bucket's ${stem} zips` };
  const keys = listed.filter((o) => o.key.startsWith(prefix) && SIGNED_TAIL.test(o.key.slice(prefix.length)));
  if (keys.length === 0)
    return { notRead: `a ${stem}.zip signed for the adopted release (A17 signs it)`, unsigned: true };
  const newest = [...keys].sort((a, b) =>
    a.lastModified.getTime() !== b.lastModified.getTime()
      ? b.lastModified.getTime() - a.lastModified.getTime()
      : a.key < b.key
        ? 1
        : -1,
  )[0] as { key: string };
  const key = keys.some((o) => o.key === carried) ? (carried as string) : newest.key;
  const archive = await quiet(() => reads.getSigned(bucket, key));
  if (archive === null || archive.body.length === 0 || archive.body.length > MAX_ZIP_BYTES)
    return { notRead: `the signed ${stem} zip` };
  return { key, codeSha256: lambdaCodeSha256(archive.body), versionId: archive.versionId };
}

const v4 = (cidr: string): { readonly base: number; readonly bits: number } | null => {
  const [ip, len] = cidr.split("/");
  const bits = Number(len);
  if (ip === undefined || !IPV4.test(ip) || !Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  const n = ip.split(".").reduce((a, o) => a * 256 + Number(o), 0);
  const size = 2 ** (32 - bits);
  return { base: n - (n % size), bits };
};
const span = (c: { base: number; bits: number }) => [c.base, c.base + 2 ** (32 - c.bits)] as const;

export function enclaveCidr(tables: Awaited<ReturnType<DefendEstateReads["routeTables"]>>): string | null {
  const routes = tables
    .flatMap((t) => t.routes ?? [])
    .flatMap((r) => {
      const c = v4(r.destination);
      return c === null ? [] : [{ ...c, local: r.local }];
    });
  const candidates = Array.from({ length: 256 }, (_, n) => `10.255.${n}.0/24`);
  const meets = (c: string, r: { base: number; bits: number }) => {
    const [a0, a1] = span(v4(c) as { base: number; bits: number });
    const [b0, b1] = span(r);
    return a0 < b1 && b0 < a1;
  };
  return (
    candidates.find((c) => routes.every((r) => !meets(c, r) || (!r.local && r.bits === 0))) ??
    candidates.find((c) => routes.every((r) => !meets(c, r) || (!r.local && r.bits < 24))) ??
    null
  );
}

/**
 * The derivation of every parameter of one Defend stack plan, from the gate's own reads. The bell's own values (the
 * plan's `params`) win; the cluster stack's other parameters are not this module's (`owns` says which are).
 */
export async function defendDerive(
  plan: DefendStackPlan,
  facts: DefendEstateFacts,
  reads: DefendEstateReads,
  pending?: Set<string>,
): Promise<{ readonly derive: (name: string) => DeriveResult; readonly owns: (name: string) => boolean }> {
  const estate: Partial<Record<EstateRead, Got>> = {};
  const outputs: ValueEnv["outputs"] = { base: { ReleaseBucketName: facts.releaseBucket, InstallId: facts.installId } };
  const direct = new Map<string, Got>();
  const live = await quiet(() => reads.stack(plan.stack_name, "params"));
  const needsHub = plan.kind === "defend" || plan.kind === "member-defend";
  const needsDefend = plan.kind === "member-defend" || (plan.kind === "cluster" && plan.params.DefendEnabled === "yes");
  const hub = needsHub ? await quiet(() => reads.stack(HUB_STACK_NAME, "outputs")) : null;
  const readDefend = () => reads.stack(DEFEND_STACK, "outputs");
  const defend = needsDefend ? await (pending === undefined ? quiet(readDefend) : readDefend()) : null;
  if (needsDefend && defend === null && pending !== undefined) {
    for (const name of ["DefendEip", "DefendStsVpce", "DefendS3Vpce", "VerifierSecurityGroupId"]) pending.add(name);
  }
  if (hub !== null) outputs.hub = hub.outputs;
  if (defend !== null) outputs.defend = defend.outputs;
  estate["gate.region"] = ok(facts.region);
  estate["gate.accountId"] = ok(facts.account);

  const ownName = CLUSTER_ARN.exec(facts.ownClusterArn ?? "")?.[1] ?? null;
  let resident: { vpcId: string; subnetIds: readonly string[] } | { notRead: DefendRead } | undefined;
  const vpc = async (): Promise<{ vpcId: string; subnetIds: readonly string[] } | { notRead: DefendRead }> => {
    if (resident !== undefined) return resident;
    if (ownName === null) resident = { notRead: READ.noCluster };
    else {
      const c = await quiet(() => reads.cluster(ownName));
      resident =
        c === null
          ? { notRead: READ.cluster }
          : c.vpcId === null
            ? { notRead: READ.vpc }
            : { vpcId: c.vpcId, subnetIds: c.subnetIds };
    }
    return resident;
  };
  // The signed-code bucket is the hub's own, by its name: an output that names any other bucket is not read.
  const signedBucket = hub?.outputs.SignedCodeBucketName;
  const bucketOk = signedBucket === `wardensec-signed-${facts.account}-${facts.installId}`;

  if (plan.kind === "defend") {
    if (facts.onEcs === true) {
      for (const name of DEFEND_CLUSTER_NETWORK) direct.set(name, ok(""));
      direct.set("EnclaveCidr", ok(live?.params.EnclaveCidr ?? "10.255.0.0/24"));
    } else {
      const c = await vpc();
      const blocked =
        "notRead" in c ? c : c.subnetIds.length > SLOTS ? { notRead: subnetLimit(c.subnetIds.length) } : null;
      if (blocked !== null) {
        for (const k of ["eks.vpcId", "eks.controlPlaneSubnetCidrs", "ec2.controlPlaneRouteTableIds"] as const)
          estate[k] = no(blocked.notRead);
        const kept = live?.params.EnclaveCidr;
        direct.set("EnclaveCidr", kept === undefined ? no(blocked.notRead) : ok(kept));
      } else if (!("notRead" in c)) {
        estate["eks.vpcId"] = ok(c.vpcId);
        const cidrs = await quiet(() => reads.subnetCidrs(c.subnetIds));
        const tables = await quiet(() => reads.routeTables(c.vpcId));
        const net =
          cidrs === null
            ? { notRead: READ.subnets }
            : tables === null
              ? { notRead: READ.routeTables }
              : controlPlaneNetwork(c.subnetIds, cidrs, tables);
        const enclave = live?.params.EnclaveCidr ?? (tables === null ? null : enclaveCidr(tables));
        direct.set(
          "EnclaveCidr",
          enclave === null ? no("a /24 for the isolated network the hub VPC does not hold") : ok(enclave),
        );
        if ("notRead" in net) {
          estate["eks.controlPlaneSubnetCidrs"] = no(net.notRead);
          estate["ec2.controlPlaneRouteTableIds"] = no(net.notRead);
        } else {
          estate["eks.controlPlaneSubnetCidrs"] = ok(net.cidrs);
          estate["ec2.controlPlaneRouteTableIds"] = ok(net.tables);
        }
      }
    }
    const verifier = bucketOk
      ? await signedZip(
          reads,
          signedBucket,
          "wardensec-verifier",
          facts.release.verifierSha256,
          live?.params.VerifierSignedKey,
        )
      : { notRead: "the hub's signed-code bucket" };
    if ("notRead" in verifier) {
      if ("unsigned" in verifier) {
        pending?.add("VerifierSignedKey");
        pending?.add("VerifierCodeSha256");
      }
      estate["gate.verifierSignedKey"] = no(verifier.notRead);
      estate["gate.verifierSignedSha256"] = no(verifier.notRead);
    } else {
      estate["gate.verifierSignedKey"] = ok(verifier.key);
      estate["gate.verifierSignedSha256"] = ok(verifier.codeSha256);
    }
    const runtime = await quiet(() => reads.ownRuntimeVersionArn());
    estate["lambda.verifierRuntimeVersionArn"] =
      runtime !== null && RUNTIME_ARN.test(runtime)
        ? ok(runtime)
        : no("the install service function's runtime version");
    estate["authority.genesisSha256"] =
      facts.genesisSha256 !== null && HEX64.test(facts.genesisSha256)
        ? ok(facts.genesisSha256)
        : no("position 0's hash");
    direct.set(
      "SigningHost",
      facts.signingHost === null ? no("the signing party the first signature signed") : ok(facts.signingHost),
    );
    const org = hub === null ? null : (hub.params.OrgId ?? "");
    direct.set(
      "OrgId",
      org === null ? no("the hub stack's OrgId") : org === "" || ORG_ID.test(org) ? ok(org) : no("the hub's OrgId"),
    );
    // Kept as the Defend stack holds it; a first install takes A17's first value (resolve-defend.ts).
    const reserve = live?.params.ReserveConcurrency ?? "no";
    direct.set("ReserveConcurrency", reserve === "yes" || reserve === "no" ? ok(reserve) : no("ReserveConcurrency"));
  }

  if (plan.kind === "member-defend") {
    // The hub's plain stack makes its Defend IAM here; only a StackSet runs the global region first.
    direct.set("GlobalRegion", ok(facts.region));
    const eip = defend?.outputs.DefendEip;
    const vpce = defend?.outputs.DefendStsVpce;
    const s3 = defend?.outputs.DefendS3Vpce;
    estate["cloudformation.defendEip"] = eip === undefined ? no("the Defend stack's DefendEip output") : ok(eip);
    estate["cloudformation.defendStsVpce"] =
      vpce === undefined ? no("the Defend stack's DefendStsVpce output") : ok(vpce);
    estate["cloudformation.defendS3Vpce"] = s3 === undefined ? no("the Defend stack's DefendS3Vpce output") : ok(s3);
    const profile = hub?.outputs.CodeSigningProfileVersionArn;
    estate["gate.signingProfileVersionArn"] =
      profile === undefined ? no("the hub stack's CodeSigningProfileVersionArn output") : ok(profile);
    const fence = bucketOk
      ? await signedZip(
          reads,
          signedBucket,
          "wardensec-fence-writer",
          facts.release.fenceWriterSha256,
          live?.params.FenceWriterSignedKey,
        )
      : { notRead: "the hub's signed-code bucket" };
    if ("unsigned" in fence) {
      pending?.add("FenceWriterSignedKey");
      pending?.add("FenceWriterSignedVersion");
      pending?.add("FenceWriterCodeSha256");
    }
    let writer = fence;
    const verifierDigest = facts.release.verifierSha256;
    if (
      !("notRead" in fence) &&
      plan.params.DefendEnabled !== "no" &&
      live?.params.FenceWriterSignedKey !== undefined &&
      live.params.FenceWriterSignedKey !== "" &&
      live.params.FenceWriterSignedKey !== fence.key
    ) {
      const targetVerifier =
        verifierDigest !== null &&
        defend?.params.VerifierSignedKey?.startsWith(signedPrefix("wardensec-verifier", verifierDigest)) === true &&
        defend.status !== undefined &&
        ["UPDATE_COMPLETE", "CREATE_COMPLETE"].includes(defend.status);
      if (
        !targetVerifier ||
        defend.changedAt === undefined ||
        !(await reads.verifierSettled?.(defend.changedAt).catch(() => false))
      ) {
        writer = {
          notRead: "the adopted verifier's completed rollout and the session cutoff writer's admission drain",
        };
      }
    }
    if (live === null && !plan.create && plan.params.DefendEnabled !== "no")
      writer = { notRead: "the installed session cutoff writer" };
    estate["gate.fenceWriterSignedKey"] = "notRead" in writer ? no(writer.notRead) : ok(writer.key);
    // Readback uses the version of the bytes just hashed. Activation supplies its protected copy's own pin.
    estate["gate.fenceWriterSignedVersion"] =
      "notRead" in writer
        ? no(writer.notRead)
        : isPinnedS3Version(writer.versionId)
          ? ok(writer.versionId)
          : no("the signed fence writer archive version");
    estate["gate.fenceWriterSignedSha256"] = "notRead" in writer ? no(writer.notRead) : ok(writer.codeSha256);
    if (facts.onEcs === true) {
      const ecs = await quiet(() => reads.stack(STACK_NAMES.runtime, "outputs"));
      const egress = ecs?.outputs.NatEgressCidrs;
      estate["ec2.estateEgressCidrs"] =
        egress === undefined || egress === "" ? no("the ECS stack's NatEgressCidrs output") : ok(egress.split(","));
    } else {
      const c = await vpc();
      const nat = "notRead" in c ? null : await quiet(() => reads.natAddresses(c.vpcId));
      estate["ec2.estateEgressCidrs"] =
        nat === null
          ? no("notRead" in c ? c.notRead : "the environment's NAT gateway addresses")
          : nat.length > MAX_EGRESS || nat.some((a) => !IPV4.test(a))
            ? no(`at most ${MAX_EGRESS} NAT gateway addresses`)
            : ok([...new Set(nat)].sort().map((a) => `${a}/32`));
    }
  }

  if (plan.kind === "cluster") {
    const sg = defend?.outputs.VerifierSecurityGroupId;
    if (plan.params.DefendEnabled === "yes")
      direct.set(
        "VerifierSecurityGroupId",
        sg === undefined ? no("the Defend stack's VerifierSecurityGroupId") : ok(sg),
      );
    else direct.set("VerifierSecurityGroupId", ok(live?.params.VerifierSecurityGroupId ?? ""));
  }

  // The bell's own values, derived from the effective Defend configuration, win over any read.
  for (const [name, value] of Object.entries(plan.params)) direct.set(name, ok(value));

  const env: ValueEnv = {
    context: { region: facts.region, accountId: facts.account, hosting: facts.onEcs ? "ecs" : "eks" },
    outputs,
    estate: Object.fromEntries(
      Object.entries(estate).map(([k, g]) => [
        k,
        g.ok ? { ok: true, value: g.value } : { ok: false, notRead: g.notRead },
      ]),
    ) as ValueEnv["estate"],
    release: { release: facts.release.name },
    keeper: {},
    docs: {},
  };
  const fromEnv = deriveParam(env);
  // Turned off (defend.disable): the member stack keeps every value but DefendEnabled as it stands.
  const keepLive = plan.kind === "member-defend" && plan.params.DefendEnabled === "no";
  const owned = plan.kind === "cluster" ? new Set(["DefendEnabled", "VerifierSecurityGroupId"]) : null;
  return {
    owns: (name) => owned === null || owned.has(name),
    derive(name) {
      const d = direct.get(name);
      if (d !== undefined) {
        if (!d.ok) return { ok: false, notRead: d.notRead };
        const v = d.value;
        return { ok: true, value: Array.isArray(v) ? v.join(",") : String(v) };
      }
      if (keepLive) {
        const v = live?.params[name];
        return v === undefined
          ? { ok: false, notRead: `not read: the member-defend stack's ${name}` }
          : { ok: true, value: v };
      }
      return fromEnv(name);
    },
  };
}

/** Re-read the network the first approval selected. A cluster replacement or a subnet reassociation
 * must never silently redirect a retained activation, including one drafted through Settings. */
export async function preparedDefendNetwork(
  arn: string | null,
  cluster: Pick<
    import("../awslite/svc/eks.js").Cluster,
    "arn" | "status" | "endpointPrivateAccess" | "vpcId" | "subnetIds" | "clusterSecurityGroupId"
  >,
  resident: StackRead | null,
  prepared: StackRead,
  reads: Pick<DefendEstateReads, "subnetCidrs" | "routeTables">,
): Promise<boolean> {
  const { vpcId, subnetIds, clusterSecurityGroupId: destination } = cluster;
  const source = prepared.outputs.VerifierSecurityGroupId ?? "";
  const group = /^sg-(?:[a-f0-9]{8}|[a-f0-9]{17})$/;
  if (
    !arn ||
    cluster.arn !== arn ||
    cluster.status !== "ACTIVE" ||
    !cluster.endpointPrivateAccess ||
    !vpcId ||
    vpcId !== prepared.params.HubVpcId ||
    !destination ||
    !group.test(destination) ||
    !group.test(source) ||
    source === destination ||
    resident?.params.ClusterName !== arn.split("/")[1] ||
    resident?.params.ClusterSecurityGroupId !== destination ||
    !subnetIds.length ||
    subnetIds.length > SLOTS
  )
    return false;
  const [cidrs, tables] = await Promise.all([reads.subnetCidrs(subnetIds), reads.routeTables(vpcId)]);
  const live = controlPlaneNetwork(subnetIds, cidrs, tables);
  if ("notRead" in live) return false;
  const matches = (prefix: string, values: readonly string[]) => {
    const held = Array.from({ length: SLOTS }, (_, n) => prepared.params[prefix + (n + 1)]).filter(Boolean);
    return held.length === values.length && values.every((v) => held.includes(v));
  };
  return matches("ClusterSubnetCidr", live.cidrs) && matches("ClusterRouteTable", live.tables);
}
