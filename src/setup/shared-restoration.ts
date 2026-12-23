import { join } from "node:path";
import { z } from "zod";
import type { PlanStep } from "../footprint/uninstall-plan.js";
import { AwsCallError, runtimeAwsCaller } from "../install/aws-call.js";
import { BOUNDARIES_STACK, STACK_NAMES } from "../install/contract.js";
import { type KubeClient, KubeClientError } from "../install/kube/client.js";
import type { RemovalScope } from "../install/removal-target.js";
import { type JsonValue, sha256Hex } from "../model/primitives.js";
import { canonicalJson } from "../normalise/canonical.js";
import { sharedDetails } from "./a02.js";
import type { SetupAws } from "./aws.js";
import { setupCredentialSource } from "./gate-client.js";
import { installerKubeClient } from "./kube-apply.js";
import { nodeNamesIo } from "./names-io.js";
import {
  baselineFile,
  checkBaseline,
  identity,
  type Observe,
  SharedEvidenceError,
  type SharedTarget,
} from "./shared-baseline.js";
import {
  type BootstrapKind,
  bootstrapFields,
  bootstrapRef,
  DelegationReadError,
  observeShared,
  SHARED_READS,
  sharedAnnotations,
  sharedLabels,
} from "./shared-observations.js";
import type { UninstallEntryDeps } from "./uninstall-entry.js";

type Evidence = NonNullable<Awaited<ReturnType<typeof checkBaseline>>>;
type Reader = Pick<
  UninstallEntryDeps,
  "namesIo" | "journalDir" | "credentials" | "loader" | "transport" | "skipRestoration"
>;

function command({ kind, id }: SharedTarget, region: string) {
  const aws = "aws --region " + region + " ";
  switch (kind) {
    case "delegation": {
      const [zone, name] = id.split("/");
      return zone === "external"
        ? "dig +trace NS " + name
        : aws + "route53 list-resource-record-sets --hosted-zone-id " + zone;
    }
    case "log-policy":
    case "security-group":
    case "policies":
    case "delegated-admin":
      return "warden footprint --after-uninstall";
    case "filters":
      return aws + "logs describe-metric-filters --log-group-name " + id;
    case "routes":
      return aws + "ec2 describe-route-tables --route-table-ids " + id;
    case "private-dns":
      return aws + "ec2 describe-vpc-endpoints --vpc-endpoint-ids " + id;
    case "access":
      return aws + "eks list-access-entries --cluster-name " + id;
    case "namespace":
      return "kubectl get namespace wardensec -o json";
    case "default-account":
      return "kubectl -n wardensec get serviceaccount default -o json";
    case "resource-policy":
      return aws + "organizations describe-resource-policy";
    case "stack-set":
      return aws + "cloudformation describe-stack-set --stack-set-name " + id;
  }
}

// The baseline can veto a stack step, never add a stack target. Retire removes
// workloads. Only the two retained bootstrap objects below can be updated by
// the administrator, after signature, ownership and resource version checks.
function affects(target: SharedTarget, step: PlanStep) {
  switch (target.kind) {
    case "delegation":
    case "private-dns":
    case "delegated-admin":
      return false;
    case "namespace":
    case "default-account":
      return false;
    case "resource-policy":
    case "policies":
    case "stack-set":
      return (
        step.action === "delete_stackset" ||
        step.action === "delete_stackset_instances" ||
        step.target === STACK_NAMES.org
      );
    case "log-policy":
      return step.action === "delete_stack" && step.target === BOUNDARIES_STACK;
    case "access":
      return step.action === "delete_stack" && (step.by === "retire" || step.target === STACK_NAMES.gate);
    case "filters":
    case "routes":
    case "security-group":
      return step.action === "delete_stack" && step.by === "retire";
  }
}

// Retire and the gate delete their own access entries in different steps.
// During a retry every original entry must still be identical, and every remaining
// addition must exactly match a signed entry, including the ARN and access policies.
function retiringEntries(before: JsonValue, last: JsonValue, live: JsonValue) {
  if (!Array.isArray(before) || !Array.isArray(last) || !Array.isArray(live)) return false;
  const original = new Set(before.map(canonicalJson));
  const installed = new Set(last.map(canonicalJson));
  const current = new Set(live.map(canonicalJson));
  return (
    original.size === before.length &&
    installed.size === last.length &&
    current.size === live.length &&
    [...original].every((row) => current.has(row)) &&
    [...current].every((row) => installed.has(row))
  );
}

export function sharedRestoration(proof: Evidence, observe: Observe) {
  const { baseline, applied } = proof;
  const changed = new Set<string>();
  async function inspect(step?: PlanStep) {
    const lines: string[] = [];
    let blocked = false;
    for (const [index, target] of baseline.settings.entries()) {
      if (step && !affects(target, step)) continue;
      const name = identity(target);
      const check = command(target, baseline.region);
      const prior = canonicalJson(target.before);
      const recorded =
        typeof target.before === "boolean" || target.before === null || prior === "[]"
          ? prior
          : "SHA-256 " + sha256Hex(prior) + " in " + baselineFile(baseline.installId);
      try {
        const value = await observe(target);
        const live = canonicalJson(value);
        const last = canonicalJson(applied[index] ?? null);
        if (live === prior) {
          if (!step)
            lines.push(
              changed.has(name)
                ? "restored to signed pre-install baseline: " + name
                : name + " unchanged (matches signed pre-install baseline)",
            );
        } else if (step && target.kind === "access" && retiringEntries(target.before, applied[index] ?? null, value)) {
          changed.add(name);
        } else if (live === last && ["delegation", "private-dns", "delegated-admin"].includes(target.kind)) {
          lines.push(name + " is customer-managed and still matches the installed value. Check with " + check);
        } else if (live === last) {
          if (step) changed.add(name);
          else lines.push(name + " still matches the installed value. Restoration not verified. Check with " + check);
        } else {
          blocked = true;
          lines.push(
            name +
              " preserved (modified after install; signed baseline recorded " +
              recorded +
              "). Check with " +
              check,
          );
        }
      } catch (error) {
        blocked = true;
        const dns =
          error instanceof DelegationReadError && error.reason === "unreachable"
            ? " (the parent's name servers did not answer on UDP or TCP port 53)"
            : "";
        lines.push(name + " unread" + dns + ". Restoration not verified. Check with " + check);
      }
    }
    return { blocked, lines };
  }
  return {
    markRestored(target: SharedTarget) {
      changed.add(identity(target));
    },
    async guard(step: PlanStep) {
      const { blocked, lines } = await inspect(step);
      return blocked ? { failed: "SharedSettingChanged", detail: lines.join("\n") } : null;
    },
    async readback() {
      return (await inspect()).lines;
    },
  };
}

export function reviewShared(d: Reader & Pick<UninstallEntryDeps, "print">, install: string) {
  if (!d.journalDir) return;
  try {
    if ((d.namesIo ?? nodeNamesIo()).read(join(d.journalDir, baselineFile(install))) === null) return;
  } catch {
    d.print(["The shared settings file could not be read. Check access to the setup directory."]);
  }
  d.print([
    "To restore shared settings, the founding approver must paste the original Shared settings SHA-256 line saved at setup into the Why field when signing removal.",
    "A different reason signs ordinary removal without shared settings restoration.",
  ]);
}

function skipped(reason: string) {
  const line = "Shared settings restoration skipped. " + reason + " No shared setting is reported as restored.";
  return { guard: () => null, restoreBootstrap: () => null, readback: () => [line], notice: line };
}

export async function sharedRemoval(
  d: Reader,
  scope: RemovalScope,
  hub: string,
  binding: { authority: string; ref: string },
  live?: {
    aws: SetupAws;
    seq: number;
    genesis: string;
    cluster: string;
    required: boolean;
    beforeWrite: () => void;
    print: (lines: readonly string[]) => void;
  },
) {
  if (!d.journalDir) return null;
  const io = d.namesIo ?? nodeNamesIo();
  const file = join(d.journalDir, baselineFile(scope.install));
  const hint = join(d.journalDir, scope.install, "shared-removal-" + binding.ref);
  const aws = runtimeAwsCaller({
    region: scope.region,
    credentials: d.credentials,
    ...(d.loader ? { loader: d.loader } : {}),
    allow: [...SHARED_READS, ["s3", "GetObject"], ["s3", "ListObjectVersions"]],
  });
  let proof: Evidence;
  const read = (path: string) => {
    try {
      return io.read(path);
    } catch {
      throw new SharedEvidenceError(
        "The private shared settings file could not be read. Check the original setup directory.",
        "unavailable",
      );
    }
  };
  try {
    const text = read(file);
    const seq = live?.seq ?? Number(read(hint));
    if (text === null && (live ? !live.required : !seq)) return null;
    if (live) {
      io.mkdir(join(d.journalDir, scope.install));
      io.write(hint, String(seq));
    }
    proof = await checkBaseline(
      live?.aws ?? aws,
      scope,
      { ...binding, hub, seq, ...(live ? { genesis: live.genesis } : {}) },
      text,
    );
  } catch (error) {
    if (
      error instanceof SharedEvidenceError &&
      (error.kind === "ordinary" || (error.kind === "unavailable" && d.skipRestoration))
    )
      return skipped(error.message);
    throw error;
  }
  const credentials = d.credentials;
  const source = credentials ? () => Promise.resolve(credentials) : setupCredentialSource(d.loader);
  const kube = async (name: string) => {
    const arn = "arn:" + scope.partition + ":eks:" + scope.region + ":" + scope.account + ":cluster/" + name;
    const { cluster } = await aws.call(
      "eks",
      "DescribeCluster",
      { name },
      z.object({
        cluster: z.object({
          arn: z.literal(arn),
          endpoint: z.string(),
          certificateAuthority: z.object({ data: z.string() }),
        }),
      }),
    );
    return installerKubeClient({
      clusterArn: arn,
      endpoint: cluster.endpoint,
      caBase64: cluster.certificateAuthority.data,
      credentials: source,
    });
  };
  const observe: Observe = (target) =>
    observeShared(aws, kube, target, async (kind, id) => {
      const credentials = await source();
      return sharedDetails({ region: scope.region, credentials: () => credentials, transport: d.transport })(kind, id);
    });
  const run = sharedRestoration(proof, observe);
  return {
    ...run,
    notice: null,
    async restoreBootstrap(step: PlanStep) {
      if (!live || step.action !== "remove_namespaced_objects" || step.target !== "wardensec") return null;
      for (const [index, target] of proof.baseline.settings.entries()) {
        if (target.kind !== "namespace" && target.kind !== "default-account") continue;
        if (target.id !== live.cluster || proof.baseline.hosting !== "eks") return { failed: "SharedClusterMismatch" };
        try {
          const result = await restoreFields(
            await kube(target.id),
            target.kind,
            target.before,
            proof.applied[index],
            live.beforeWrite,
          );
          if (result === "restored") run.markRestored(target);
        } catch (error) {
          if (error instanceof AwsCallError || error instanceof KubeClientError) {
            live.print([
              identity(target) +
                " not restored or verified. The administrator could not complete Kubernetes access. Ask a cluster administrator for " +
                target.id +
                " to run " +
                command(target, scope.region) +
                ". Compare the UID and fields with " +
                baselineFile(scope.install) +
                " and restore only fields still matching the installed values.",
            ]);
            continue;
          }
          return {
            failed: "SharedReadbackFailed",
            detail: "Check " + identity(target) + " with " + command(target, scope.region),
          };
        }
      }
      return null;
    },
  };
}

const Fields = z.object({
  uid: z.string().min(1),
  labels: z.record(z.string(), z.string()),
  annotations: z.record(z.string(), z.string()).optional(),
  automountServiceAccountToken: z.boolean().nullable().optional(),
});

export async function restoreFields(
  client: Pick<KubeClient, "get" | "replaceAccessObject">,
  kind: BootstrapKind,
  before: unknown,
  applied: unknown,
  beforeWrite: () => void,
) {
  const ref = bootstrapRef(kind);
  const live = await client.get(ref);
  const actual = bootstrapFields(kind, live);
  const prior = Fields.parse(before);
  if (canonicalJson(actual) === canonicalJson(prior)) return "unchanged";
  if (!live || !actual || actual.uid !== prior.uid || canonicalJson(actual) !== canonicalJson(Fields.parse(applied)))
    return "preserved";
  const metadata = z
    .looseObject({
      uid: z.literal(prior.uid),
      resourceVersion: z.string().min(1),
      deletionTimestamp: z.never().optional(),
      labels: z.record(z.string(), z.string()).optional(),
      annotations: z.record(z.string(), z.string()).optional(),
    })
    .parse(live.metadata);
  const update: Record<string, unknown> = { ...live, metadata };
  const merge = (now: Record<string, string> | undefined, was: Record<string, string> | undefined, names: string[]) => {
    const fields = { ...now };
    for (const key of names) {
      const value = was?.[key];
      if (value === undefined) delete fields[key];
      else fields[key] = value;
    }
    return fields;
  };
  metadata.labels = merge(metadata.labels, prior.labels, sharedLabels);
  if (kind === "namespace") metadata.annotations = merge(metadata.annotations, prior.annotations, sharedAnnotations);
  else if (prior.automountServiceAccountToken === null) delete update.automountServiceAccountToken;
  else update.automountServiceAccountToken = prior.automountServiceAccountToken;
  beforeWrite();
  await client.replaceAccessObject(update, prior.uid, metadata.resourceVersion);
  if (canonicalJson(bootstrapFields(kind, await client.get(ref))) !== canonicalJson(prior))
    throw new Error("Unverified bootstrap fields");
  return "restored";
}
