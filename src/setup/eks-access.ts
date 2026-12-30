import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parseAllDocuments, stringify } from "yaml";
import { chartValues, renderChart } from "../chart/render.js";
import { findUndeclared } from "../gate/kube/plan.js";
import { AdmissionRefused, type KubeDeleter } from "../gate/retire/kube.js";
import { isObject } from "../install/kube/address.js";
import {
  admissionLiteral,
  declaresPolicyVariables,
  type ImageGeneration,
  listOutgoingGeneration,
  policyChecked,
} from "../install/kube/admission-generations.js";
import { type KubeClient, type KubeObject, type KubeRef, refOf } from "../install/kube/client.js";
import { DEFEND_ACCESS, defendAccessIndex, KUBE_UID } from "../install/kube/identity.js";
import { LANE_LEASE, removeLaneLease } from "../install/kube/lane-lease.js";
import { consoleTargetPrefix } from "../model/console-target.js";
import { INSTALL_ID_PATTERN } from "../model/install-id.js";
import { chartArchiveName, chartFilesOf } from "../release/blob.js";
import { recordedReleaseCommand, releaseCommand } from "../release/command.js";
import { installImageRepositoryUri, usesInstallImage } from "../release/image-source.js";
import { isScopedInstaller } from "./aws.js";
import { REMOVED_INSTALL, removedInstall } from "./cleanup-receipt.js";
import { ControllerAccount } from "./controller-identity.js";
import type { LocalRelease } from "./gate-client.js";
import { writeGoPlan } from "./go-output.js";
import { type JournalIo, nodeJournalIo } from "./journal.js";

const seedOrder = [
  "Namespace",
  "ClusterRole",
  "ClusterRoleBinding",
  "Role",
  "RoleBinding",
  "SecurityGroupPolicy",
  "ValidatingAdmissionPolicy",
  "ValidatingAdmissionPolicyBinding",
];

/** The live-event reader's Lease, LEASE_NAME of src/lane/lease.ts (its test holds the two equal). */
export { LANE_LEASE };

/** The installers' get of SecurityGroupPolicy wardensec-console. The guard refuses a wardensec- name on a Role here. */
export const INSTALLER_NETWORK_ROLE = "installer-network";

export function eksAccessManifest(
  bytes: Uint8Array,
  digest: string,
  installId: string,
  version: string,
  signedImage?: string,
  generation?: string,
  previous?: ImageGeneration,
  targetGroupPrefix?: string,
  controller?: ControllerAccount,
  networkGroups?: readonly [string, string],
  defend?: { account: string; nodeGroup: string },
): string {
  if (!/^[a-z2-7]{8}$/.test(installId) || !/^1\.\d{2}$/.test(version)) throw new Error("invalid EKS install identity");
  const chart = chartFilesOf(bytes, digest);
  const values = chartValues(chart) as {
    console: { loadBalancer: { targetGroupArnPrefix: string } };
    genesis: { releaseSha256: string };
    admission: { allowedImageRefsBySa: Record<string, string[]> };
    aws: { installId: string; secretsReaderRoleArn: string };
    nodes: { group: string };
    defend?: { enabled: boolean };
    cluster: { kubernetesMinor: string };
    install: { delivery: string };
  };
  if (generation !== undefined) {
    if (!/^[0-9a-f]{64}$/.test(generation)) throw new Error("invalid signed release digest");
    values.genesis.releaseSha256 = generation;
  }
  if (signedImage !== undefined) {
    if (!/^[a-z0-9.-]+\/[a-z0-9._/-]+@sha256:[a-f0-9]{64}$/.test(signedImage))
      throw new Error("invalid signed image reference");
    for (const sa of ["wardensec", "wardensec-console", "wardensec-egress"])
      values.admission.allowedImageRefsBySa[sa] = [signedImage];
  }
  if (defend) {
    if (
      !values.defend ||
      !/^\d{12}$/.test(defend.account) ||
      !/^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/.test(defend.nodeGroup)
    )
      throw new Error("Invalid Defend cluster access settings.");
    values.aws.secretsReaderRoleArn = `arn:aws:iam::${defend.account}:role/wardensec-secrets-reader`;
    values.nodes.group = defend.nodeGroup;
  }
  if (values.defend) values.defend.enabled = !!defend;
  values.aws.installId = installId;
  values.cluster.kubernetesMinor = `v${version}`;
  values.install.delivery = "setup";
  if (targetGroupPrefix !== undefined) values.console.loadBalancer.targetGroupArnPrefix = targetGroupPrefix;
  const objects = renderChart(chart, values).objects.map((o) => listOutgoingGeneration(o, previous));
  if (controller) {
    const { namespace, name } = ControllerAccount.parse(controller);
    const role = controllerRoleName(installId);
    const apiGroup = "rbac.authorization.k8s.io";
    const common = { apiVersion: `${apiGroup}/v1`, metadata: { name: role, namespace } };
    objects.push(
      {
        ...common,
        kind: "Role",
        rules: [{ apiGroups: [""], resources: ["serviceaccounts"], resourceNames: [name], verbs: ["get"] }],
      },
      {
        ...common,
        kind: "RoleBinding",
        roleRef: { apiGroup, kind: "Role", name: role },
        subjects: [{ apiGroup, kind: "Group", name: "wardensec-installers" }],
      },
    );
  }
  if (networkGroups !== undefined) {
    if (
      networkGroups.some((id) => !/^sg-(?:[a-f0-9]{8}|[a-f0-9]{17})$/.test(id)) ||
      networkGroups[0] === networkGroups[1]
    )
      throw new Error("invalid console security groups");
    objects.push({
      apiVersion: "vpcresources.k8s.aws/v1beta1",
      kind: "SecurityGroupPolicy",
      metadata: { name: "wardensec-console", namespace: "wardensec" },
      spec: {
        podSelector: { matchLabels: { app: "wardensec-console", "wardensec.ai/install-id": installId } },
        securityGroups: { groupIds: networkGroups },
      },
    });
    const leaseRole = `wardensec-node-lease-${installId}`;
    const apiGroup = "rbac.authorization.k8s.io";
    const metadata = { name: leaseRole, namespace: "kube-node-lease" };
    objects.push(
      {
        apiVersion: `${apiGroup}/v1`,
        kind: "Role",
        metadata,
        rules: [{ apiGroups: ["coordination.k8s.io"], resources: ["leases"], verbs: ["get"] }],
      },
      {
        apiVersion: `${apiGroup}/v1`,
        kind: "RoleBinding",
        metadata,
        roleRef: { apiGroup, kind: "Role", name: leaseRole },
        subjects: [{ apiGroup, kind: "Group", name: "wardensec-installers" }],
      },
    );
    // The installers' read of the pod group is its own Role, carried only by this manifest. The chart's roles stay
    // exactly as the gate renders them, so the gate's plan has no difference to refuse. It carries no Warden labels:
    // retire never takes it, and eks-access-remove deletes it with the rest of this manifest.
    const networkMetadata = { name: INSTALLER_NETWORK_ROLE, namespace: "wardensec" };
    objects.push(
      {
        apiVersion: `${apiGroup}/v1`,
        kind: "Role",
        metadata: networkMetadata,
        rules: [
          {
            apiGroups: ["vpcresources.k8s.aws"],
            resources: ["securitygrouppolicies"],
            resourceNames: ["wardensec-console"],
            verbs: ["get"],
          },
        ],
      },
      {
        apiVersion: `${apiGroup}/v1`,
        kind: "RoleBinding",
        metadata: networkMetadata,
        roleRef: { apiGroup, kind: "Role", name: INSTALLER_NETWORK_ROLE },
        subjects: [{ apiGroup, kind: "Group", name: "wardensec-installers" }],
      },
    );
  }
  // The first signed gate apply selects the generation. The administrator only creates the namespace.
  for (const object of objects) {
    if (object.kind === "Namespace" && isObject(object.metadata)) delete object.metadata.annotations;
  }
  const seed = seedOrder.flatMap((kind) => objects.filter((o) => o.kind === kind));
  seed.sort((a, b) => defendAccessIndex(refOf(a)) - defendAccessIndex(refOf(b)));
  if (!completeDefendAccess(seed) || defendObjects(seed).length !== (defend ? DEFEND_ACCESS.length : 0))
    throw new Error("Incomplete Defend access manifest.");
  return seed.map((object) => stringify(object)).join("---\n");
}

// The cluster administrator's one touch on the EKS path. Before approval, setup writes the verified chart's namespace,
// roles, bindings and admission policies to a file named for the install, the administrator reviews and applies it,
// and the plan's preflight reads the cluster back: the plan cannot be approved until every object is there and every
// role and binding is the file's own. The install id is drawn here, once, and A02 takes it from the same directory.

const INSTALL_ID_FILE = "install-id";

export const eksAccessFile = (installId: string): string => `eks-access-${installId}.yaml`;

/** The administrator's first-install command, root-pinned without --to (src/release/command.ts recordedReleaseCommand). */
export const eksAccessCommand = (digest: string, release: string | undefined): string =>
  recordedReleaseCommand("setup", "eks-access", ["--plan-sha", digest], release);

// The launcher takes no --to for eks-access-remove.
export const administratorRemovalLine = (digest: string, release: string | undefined) =>
  recordedReleaseCommand("setup", "eks-access-remove", ["--plan-sha", digest], release);

export function eksRemovalLines(input: {
  release: string | undefined;
  access: { digest: string; node: boolean } | undefined;
  network: { digest: string; rules: readonly string[] } | undefined;
}): string[] {
  const { access, network, release } = input;
  const lines: string[] = [];
  let step = 1;
  if (access)
    lines.push(
      `${step++}. Cluster administrator: remove Warden's access objects${access.node ? " and node access entry" : ""}:`,
      `  ${administratorRemovalLine(access.digest, release)}`,
    );
  if (network?.rules.length)
    lines.push(
      `${step++}. Remove each rule you added for Warden before removing its network groups.`,
      ...network.rules.map((line) => `  ${line}`),
    );
  if (network)
    lines.push(
      `${step}. Administrator: remove Warden's network groups:`,
      `  ${administratorRemovalLine(network.digest, release)}`,
    );
  return lines;
}

export const eksAccessSha256 = (manifest: string): string =>
  createHash("sha256").update(manifest, "utf8").digest("hex");

function readText(path: string, files: JournalIo | undefined): string | null {
  if (files !== undefined) return files.exists(path) ? files.read(path) : null;
  return existsSync(path) ? readFileSync(path, "utf8") : null;
}

/** The original file fixes the target name across subsequent release updates. */
export function approvesTarget(manifest: string, prefix: string, arn: string): boolean {
  const guard = parseAllDocuments(manifest)
    .map((d) => d.toJS() as KubeObject)
    .find(
      (o) => o.kind === "ValidatingAdmissionPolicy" && isObject(o.metadata) && o.metadata.name === "wardensec-guard",
    );
  const reviewedPrefix = admissionLiteral(guard?.spec, "wdConsoleTargetPrefix");
  if (typeof reviewedPrefix === "string") return reviewedPrefix === prefix;
  // Original receipts can predate inline CEL. Read their pin during migration.
  const vars = guard && isObject(guard.spec) && Array.isArray(guard.spec.variables) ? guard.spec.variables : [];
  const pin = vars.find((v) => v.name === "consoleTargetPrefix") ?? vars.find((v) => v.name === "consoleTargetGroup");
  if (!pin || typeof pin.expression !== "string") return false;
  try {
    return JSON.parse(pin.expression) === (pin.name === "consoleTargetPrefix" ? prefix : arn);
  } catch {
    return false;
  }
}

/** The install id kept for A02 in the journal directory, if one was drawn there. */
export function keptInstallId(dir: string, files?: JournalIo): string | undefined {
  const id = readText(join(dir, INSTALL_ID_FILE), files)?.trim();
  return id !== undefined && INSTALL_ID_PATTERN.test(id) ? id : undefined;
}

export function bootstrapIdInput(dir: string, files?: JournalIo, approved?: string): { plannedInstallId?: string } {
  if (removedInstall(dir, files ?? nodeJournalIo())) throw new Error(REMOVED_INSTALL);
  const raw = readText(join(dir, INSTALL_ID_FILE), files);
  const kept = raw?.trim();
  if (kept !== undefined && !INSTALL_ID_PATTERN.test(kept))
    throw new Error("The local bootstrap install ID could not be verified.");
  if (approved && kept && kept !== approved) throw new Error("The approved install ID differs from the local journal.");
  const id = kept ?? approved;
  return id === undefined ? {} : { plannedInstallId: id };
}

/** Bind the install that bootstrap verified, including a standalone A02 run. */
export function bindBootstrapInstallId(dir: string, id: string, files?: JournalIo) {
  if (!INSTALL_ID_PATTERN.test(id)) throw new Error("The completed administrator base returned an invalid install ID.");
  const path = join(dir, INSTALL_ID_FILE);
  const io = files ?? nodeJournalIo();
  if (files) files.mkdir(dir);
  else mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (io.claim) io.claim(path, `${id}\n`);
  else if (!io.exists(path)) io.write(path, `${id}\n`);
  if (keptInstallId(dir, files) !== id)
    throw new Error("The completed administrator base belongs to a different install than the local journal.");
}

export function savedEksAccess(dir: string, files?: JournalIo): string | null {
  const id = keptInstallId(dir, files);
  return id === undefined ? null : readText(join(dir, eksAccessFile(id)), files);
}

const controllerRoleName = (installId: string) => `wardensec-controller-read-${installId}`;

export function seededController(manifest: string, installId: string): ControllerAccount | undefined {
  const role = parseAllDocuments(manifest)
    .map((doc) => doc.toJS())
    .find((obj) => obj?.kind === "Role" && obj.metadata?.name === controllerRoleName(installId));
  const result = ControllerAccount.safeParse({
    namespace: role?.metadata?.namespace,
    name: role?.rules?.[0]?.resourceNames?.[0],
  });
  return result.success ? result.data : undefined;
}

export const defendAccessFile = (id: string) => `eks-defend-access-${id}.yaml`;

/** A later Defend review grants only the four objects from the verified chart. */
export function defendManifest(
  release: LocalRelease,
  id: string,
  version: string,
  account: string,
  nodeGroup: string,
): string {
  const chart = release.verified.text.chart;
  const bytes = release.read(chartArchiveName(chart.version));
  if (!bytes) throw new Error("The verified chart is unavailable.");
  const seed = eksAccessManifest(
    bytes,
    chart.tgz_sha256,
    id,
    version,
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    { account, nodeGroup },
  );
  return defendObjects(parseAllDocuments(seed).map((d) => d.toJS()))
    .map((o) => stringify(o))
    .join("---\n");
}

/** Preserve the bootstrap digest and each review's independent UID receipts. Removal binds both files. */
export function reviewedAccess(dir: string, files?: JournalIo) {
  const original = savedEksAccess(dir, files);
  const id = keptInstallId(dir, files);
  if (!original || !id) return null;
  const extra = readText(join(dir, defendAccessFile(id)), files);
  if (extra !== null) {
    const objects = parseAllDocuments(extra).map((d) => d.toJS());
    if (
      seededDefend(original) ||
      objects.length !== DEFEND_ACCESS.length ||
      defendObjects(objects).length !== objects.length ||
      !completeDefendAccess(objects)
    )
      throw new Error("The additional Defend access review is incomplete.");
  }
  return {
    original,
    manifest: extra === null ? original : [original, extra].join("---\n"),
    receipts(cluster: string) {
      const first = accessReceipts(dir, cluster, eksAccessSha256(original), files);
      if (extra === null) return first;
      const second = accessReceipts(dir, cluster, eksAccessSha256(extra), files);
      return {
        ...first,
        offered: () => first.offered() && second.offered(),
        uid: (ref: KubeRef) => (defendAccessIndex(ref) < 0 ? first.uid(ref) : second.uid(ref)),
      };
    },
  };
}

export function seededDefend(manifest: string): boolean {
  return parseAllDocuments(manifest).some((doc) => defendAccessIndex(refOf(doc.toJS())) >= 0);
}

export function seededConsoleGroups(manifest: string): readonly [string, string] | undefined {
  for (const doc of parseAllDocuments(manifest)) {
    const obj = doc.toJS();
    if (!isObject(obj) || obj.kind !== "SecurityGroupPolicy" || !isObject(obj.spec)) continue;
    const groups = isObject(obj.spec.securityGroups) ? obj.spec.securityGroups.groupIds : null;
    if (Array.isArray(groups) && groups.length === 2 && typeof groups[0] === "string" && typeof groups[1] === "string")
      return [groups[0], groups[1]];
  }
  return undefined;
}

/** Preserve the bytes the administrator reviewed across approval and retries. */
export function keepEksAccess(dir: string, name: string, manifest: string, files?: JournalIo): boolean {
  const existing = readText(join(dir, name), files);
  if (existing !== null) return existing === manifest;
  writeGoPlan(dir, name, manifest, files);
  return true;
}

/** The kept install id, or one drawn now and kept, so the manifest names the install A02 makes. */
export function plannedInstallId(dir: string, draw: () => string, files?: JournalIo): string {
  const { plannedInstallId: kept } = bootstrapIdInput(dir, files);
  if (kept !== undefined) return kept;
  const drawn = draw();
  if (!INSTALL_ID_PATTERN.test(drawn)) throw new Error("the drawn install id is not eight characters [a-z2-7]");
  bindBootstrapInstallId(dir, drawn, files);
  return drawn;
}

/** The manifest from the launcher-verified release's own chart archive, or null when it cannot be read. */
export function localEksAccessManifest(
  release: LocalRelease,
  installId: string,
  version: string,
  account: string,
  region: string,
  previous?: ImageGeneration,
  targetGroupPrefix?: string,
  controller?: ControllerAccount,
  networkGroups?: readonly [string, string],
  defendNodeGroup?: string,
): string | null {
  const chart = release.verified.text.chart;
  try {
    const partition = targetGroupPrefix?.split(":")[1];
    if (
      !partition ||
      ![
        consoleTargetPrefix(partition, region, account, installId),
        consoleTargetPrefix(partition, region, account, installId, true),
      ].includes(targetGroupPrefix ?? "")
    )
      return null;
    const bytes = release.read(chartArchiveName(chart.version));
    if (!bytes || !usesInstallImage(release.verified.text)) return null;
    const signedImage = `${installImageRepositoryUri(account, region, installId)}@${release.verified.text.image.index}`;
    return eksAccessManifest(
      bytes,
      chart.tgz_sha256,
      installId,
      version,
      signedImage,
      release.verified.release_sha256,
      previous,
      targetGroupPrefix,
      controller,
      networkGroups,
      defendNodeGroup === undefined ? undefined : { account, nodeGroup: defendNodeGroup },
    );
  } catch {
    return null;
  }
}

function uidOf(object: KubeObject): string | null {
  const uid = isObject(object.metadata) ? object.metadata.uid : null;
  return typeof uid === "string" && KUBE_UID.test(uid) ? uid : null;
}

export function accessReceipts(dir: string, cluster: string, digest: string, files?: JournalIo) {
  const prefix = eksAccessSha256(JSON.stringify([cluster, digest]));
  const name = (r: KubeRef) => `eks-uid-${prefix}-${r.kind}-${r.namespace ?? "cluster"}-${r.name}`;
  return {
    offer: () => writeGoPlan(dir, `eks-review-${prefix}`, digest, files),
    offered: () => readText(join(dir, `eks-review-${prefix}`), files) === digest,
    version: (r: KubeRef, rv: string) => writeGoPlan(dir, `${name(r)}-version`, rv, files),
    uid: (r: KubeRef) => readText(join(dir, name(r)), files),
    securityLabels: (r: KubeRef) => readText(join(dir, name(r) + "-security"), files),
    recordLabels: (r: KubeRef, labels: string) => writeGoPlan(dir, name(r) + "-security", labels, files),
    record: (r: KubeRef, uid: string) => writeGoPlan(dir, name(r), uid, files),
  };
}

export function retainAccessReview(
  dir: string,
  id: string,
  cluster: string,
  saved: string,
  manifest: string,
  release: string,
  files?: JournalIo,
): boolean {
  const images = parseAllDocuments(saved)
    .map((doc) => doc.toJS() as KubeObject)
    .filter(
      (obj) =>
        obj.kind === "ValidatingAdmissionPolicy" && isObject(obj.metadata) && obj.metadata.name === "wardensec-images",
    );
  const table = admissionLiteral(images[0]?.spec, "wdGenerations");
  if (images.length !== 1 || !isObject(table) || Object.keys(table).length !== 1 || !Object.hasOwn(table, release))
    return false;
  const digest = eksAccessSha256(saved);
  if (!accessReceipts(dir, cluster, digest, files).offered()) return false;
  if (!keepEksAccess(dir, `eks-access-${eksAccessSha256(manifest)}.previous.yaml`, saved, files)) return false;
  writeGoPlan(dir, eksAccessFile(id), manifest, files);
  return true;
}

export function previousAccessReview(dir: string, cluster: string, digest: string, files?: JournalIo) {
  const manifest = readText(join(dir, `eks-access-${digest}.previous.yaml`), files);
  if (manifest === null) return undefined;
  const receipts = accessReceipts(dir, cluster, eksAccessSha256(manifest), files);
  if (!receipts.offered()) throw new Error("The earlier cluster access offer could not be verified.");
  return { manifest, receipts };
}

export function seedIdentities(manifest: string, receipts: ReturnType<typeof accessReceipts>): string | null {
  const identities: Record<string, string> = {};
  for (const doc of parseAllDocuments(manifest)) {
    const r = refOf(doc.toJS());
    const uid = receipts.uid(r);
    if (uid === null || !KUBE_UID.test(uid)) return null;
    identities[[r.kind, r.namespace ?? "", r.name].join("/")] = uid;
  }
  return JSON.stringify(identities);
}

function securityLabels(object: KubeObject): string {
  const labels = isObject(object.metadata) && isObject(object.metadata.labels) ? object.metadata.labels : {};
  return JSON.stringify(
    Object.entries(labels)
      .filter(([k]) => k.startsWith("pod-security.kubernetes.io/"))
      .sort(),
  );
}

const VERSION_LABEL = /(\["pod-security\.kubernetes\.io\/(?:enforce|warn|audit)-version",)"v1\.\d+"\]/g;

/** Whether two label sets have the same keys and values apart from the minor each version label names. */
function sameButMinor(a: string, b: string): boolean {
  const [left, right] = [a, b].map((labels) => labels.replace(VERSION_LABEL, "$1]"));
  // A version label left with a value names something other than a minor.
  return left === right && left !== undefined && !left.includes('-version","');
}

/**
 * The namespace's Pod Security labels follow the cluster's minor. "receipt": the cluster holds the manifest's labels
 * and only the receipt trails by its versions. "update": the cluster holds the recorded labels and the manifest names
 * another minor. Any other difference is "refused".
 */
function labelState(
  receipt: string | null,
  live: string,
  manifest: string,
): "equal" | "receipt" | "update" | "refused" {
  if (receipt === null) return "refused";
  if (live === manifest) return receipt === live ? "equal" : sameButMinor(receipt, live) ? "receipt" : "refused";
  return live === receipt && sameButMinor(live, manifest) ? "update" : "refused";
}

const VERSION_KEY = /^pod-security\.kubernetes\.io\/(?:enforce|warn|audit)-version$/;
const labelsOf = (o: KubeObject) => (isObject(o.metadata) && isObject(o.metadata.labels) ? o.metadata.labels : {});

/**
 * The labels either manifest declares, the three versions aside, that are not the same in both and on the cluster. A
 * label neither manifest declares is the customer's.
 */
function changedLabels(original: KubeObject | undefined, manifest: KubeObject | undefined, live: KubeObject): string[] {
  const [before, after, now] = [original ? labelsOf(original) : {}, manifest ? labelsOf(manifest) : {}, labelsOf(live)];
  return [...new Set([...Object.keys(before), ...Object.keys(after)])]
    .filter((k) => !VERSION_KEY.test(k) && (before[k] !== after[k] || after[k] !== now[k]))
    .sort();
}

/** The live namespace with only its three version labels taken from the manifest. */
function withVersionLabels(live: KubeObject, manifest: KubeObject): KubeObject {
  const versions = Object.entries(labelsOf(manifest)).filter(([k]) => VERSION_KEY.test(k));
  return {
    ...live,
    metadata: {
      ...(isObject(live.metadata) ? live.metadata : {}),
      labels: { ...labelsOf(live), ...Object.fromEntries(versions) },
    },
  };
}

type AccessRead = {
  get(ref: KubeRef): Promise<KubeObject | null>;
  dryRunApply?: KubeClient["dryRunApply"];
};

function defendObjects(objects: KubeObject[]) {
  return objects.filter((obj) => defendAccessIndex(refOf(obj)) >= 0);
}

function completeDefendAccess(objects: KubeObject[]) {
  const refs = defendObjects(objects).map((obj) => defendAccessIndex(refOf(obj)));
  return !refs.length || (refs.length === DEFEND_ACCESS.length && refs.every((index, i) => index === i));
}

// A clean status alone does not mean the API server's admission plugin has observed the binding.
async function defendReady(
  objects: KubeObject[],
  client: AccessRead,
  receipts: ReturnType<typeof accessReceipts>,
  grant: KubeRef,
) {
  const guards = defendObjects(objects).slice(0, defendAccessIndex(grant));
  const failure = "The Defend admission guard could not be verified. Access stopped.";
  if (!client.dryRunApply || guards.length < 2) return failure;
  const uid = "00000000-0000-0000-0000-000000000000";
  const id = `${uid}-000000000000`;
  const labels = { "wardensec.ai/quarantine": id };
  const probe = {
    apiVersion: "networking.k8s.io/v1",
    kind: "NetworkPolicy",
    metadata: {
      namespace: "default",
      name: `wardensec-quarantine-${id}`,
      labels,
      ownerReferences: [{ apiVersion: "v1", kind: "Pod", name: "wardensec-defend-probe", uid }],
    },
    spec: { podSelector: { matchLabels: labels }, policyTypes: ["Ingress", "Egress"] },
  };
  const issue = await policyReadback(guards, (r) => client.get(r), receipts);
  if (issue) return issue;
  for (let attempt = 0; attempt < 30; attempt++) {
    const result = await client.dryRunApply(probe, "create");
    if (!result.ok) {
      const denial = result.admission;
      if (
        result.status !== 403 ||
        denial?.policy !== "wardensec-defend-guard" ||
        denial.binding !== denial.policy ||
        denial.message !== "Defend requires the authenticated Kubernetes role for this account."
      )
        return failure;
      for (const guard of guards) {
        const ref = refOf(guard);
        const live = await client.get(ref);
        if (
          !live ||
          !receipts.uid(ref) ||
          uidOf(live) !== receipts.uid(ref) ||
          !policyChecked(live) ||
          findUndeclared(ref.kind, guard, live).length
        )
          return failure;
      }
      return null;
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return failure;
}

export async function createEksAccess(
  manifest: string,
  digest: string,
  receipts: ReturnType<typeof accessReceipts>,
  client: AccessRead & {
    createAccessObject(object: KubeObject): Promise<KubeObject | null>;
    replaceAccessObject?(o: KubeObject, uid: string, version: string): Promise<KubeObject>;
  },
  previous?: ReturnType<typeof previousAccessReview>,
): Promise<string | null> {
  if (eksAccessSha256(manifest) !== digest) return "Cluster access manifest digest differs from the reviewed digest.";
  const objects = parseAllDocuments(manifest).map((doc) => doc.toJS() as KubeObject);
  if (!completeDefendAccess(objects)) return "The Defend access manifest is incomplete or out of order.";
  if (objects.some(declaresPolicyVariables))
    return "The reviewed manifest declares unsupported admission policy variables.";
  const pending: KubeObject[] = [];
  const carried: { object: KubeObject; uid: string; version?: string; write?: KubeObject }[] = [];
  // Recorded only after every object was compared.
  const trailing: (() => void)[] = [];
  const key = (r: KubeRef) => [r.kind, r.namespace ?? "", r.name].join("/");
  const earlier = new Map<string, KubeObject>();
  if (previous) {
    if (!previous.receipts.offered() || !receipts.offered()) return "Review both cluster access offers first.";
    for (const doc of parseAllDocuments(previous.manifest)) {
      const obj = doc.toJS() as KubeObject;
      const name = key(refOf(obj));
      if (earlier.has(name)) return "Duplicate identity in earlier cluster access offer.";
      earlier.set(name, obj);
    }
  }
  for (const object of objects) {
    const ref = refOf(object);
    const name = [ref.kind, ref.namespace, ref.name].filter(Boolean).join("/");
    const uid = receipts.uid(ref);
    const original = earlier.get(key(ref));
    earlier.delete(key(ref));
    const oldUid = original && previous?.receipts.uid(ref);
    const live = await client.get(ref);
    if (oldUid != null && uid !== null && oldUid !== uid) return `The creation receipts for ${name} disagree.`;
    if (original && oldUid != null && uid === null) {
      if (!live || uidOf(live) !== oldUid) return `Recorded object ${name} is missing or replaced. Creation stopped.`;
      const labels =
        ref.kind === "Namespace"
          ? labelState(previous?.receipts.securityLabels(ref) ?? null, securityLabels(live), securityLabels(object))
          : "equal";
      if (labels === "refused") return "The namespace security labels differ from the creation receipt.";
      if (findUndeclared(ref.kind, object, live).length === 0) carried.push({ object, uid: oldUid });
      else {
        const version = isObject(live.metadata) && live.metadata.resourceVersion;
        // The cluster moved up a minor since the earlier creation: the namespace's version labels follow it.
        const write = labels === "update" ? withVersionLabels(live, object) : object;
        if (
          (ref.kind !== "ValidatingAdmissionPolicy" && labels !== "update") ||
          !client.replaceAccessObject ||
          typeof version !== "string" ||
          !version ||
          (labels === "update" ? findUndeclared(ref.kind, object, write) : findUndeclared(ref.kind, original, live))
            .length
        )
          return `Recorded object ${name} changed. Creation stopped.`;
        carried.push({ object, uid: oldUid, version, write });
      }
      continue;
    }
    if (uid !== null) {
      if (ref.kind === "Namespace") {
        const labels = live && labelState(receipts.securityLabels(ref), securityLabels(live), securityLabels(object));
        // This manifest's own namespace is never moved to another minor here: updateEksAccess does that.
        if (labels !== "equal" && labels !== "receipt")
          return "The namespace security labels differ from the creation receipt.";
        if (labels === "receipt") trailing.push(() => receipts.recordLabels(ref, securityLabels(object)));
      }
      if (live === null || uidOf(live) !== uid || findUndeclared(ref.kind, object, live).length > 0)
        return `Recorded object ${name} is missing, replaced or changed. Creation stopped.`;
    } else if (live !== null) return `${name} already exists. Creation stopped without adopting it.`;
    else pending.push(object);
  }
  if (earlier.size) return "The new manifest omits an earlier cluster access identity.";
  for (const record of trailing) record();
  for (const { object, uid, version, write = object } of carried) {
    const ref = refOf(object);
    if (version !== undefined) {
      const answered = await client.replaceAccessObject?.(write, uid, version);
      const stored = ref.kind === "Namespace" ? await client.get(ref) : answered;
      if (!stored || uidOf(stored) !== uid || findUndeclared(ref.kind, object, stored).length)
        return `Cannot verify updated ${key(ref)}.`;
    }
    if (ref.kind === "Namespace") receipts.recordLabels(ref, securityLabels(object));
    receipts.record(ref, uid);
  }
  for (const object of pending) {
    const ref = refOf(object);
    if (defendAccessIndex(ref) >= 0 && ref.kind.startsWith("ClusterRole")) {
      const problem = await defendReady(objects, client, receipts, ref);
      if (problem) return problem;
    }
    const name = [ref.kind, ref.namespace, ref.name].filter(Boolean).join("/");
    const created = await client.createAccessObject(object);
    if (created === null) return `${name} already exists. Creation stopped without adopting it.`;
    const uid = uidOf(created);
    if (uid === null) return `Creation of ${name} returned no verifiable UID. Inspect the cluster before retrying.`;
    if (ref.kind === "Namespace") receipts.recordLabels(ref, securityLabels(created));
    receipts.record(ref, uid);
    if (
      (ref.kind === "Namespace" && securityLabels(object) !== securityLabels(created)) ||
      findUndeclared(ref.kind, object, created).length > 0
    )
      return `Created ${name} differs from the reviewed manifest. Creation stopped.`;
  }
  return policyReadback(objects, (ref) => client.get(ref), receipts);
}

async function policyReadback(
  objects: KubeObject[],
  get: (ref: KubeRef) => Promise<KubeObject | null>,
  receipts: ReturnType<typeof accessReceipts>,
) {
  for (const object of objects.filter((o) => o.kind === "ValidatingAdmissionPolicy")) {
    const ref = refOf(object);
    for (let attempt = 0; ; attempt++) {
      const live = await get(ref);
      if (!live || uidOf(live) !== receipts.uid(ref) || findUndeclared(ref.kind, object, live).length)
        return `Policy ${ref.name} differs from its creation receipt or manifest.`;
      if (policyChecked(live)) break;
      if (
        attempt >= 30 ||
        (isObject(live.status) &&
          isObject(live.metadata) &&
          live.status.observedGeneration === live.metadata.generation &&
          isObject(live.status.typeChecking))
      )
        return `Policy ${ref.name} has no clean type-check result for its current generation. Inspect its status, then retry.`;
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  }
  return null;
}

/** Compare the complete object set before changing any object. Retried updates use a fresh version. */
export async function updateEksAccess(
  manifest: string,
  digest: string,
  original: string,
  receipts: ReturnType<typeof accessReceipts>,
  client: AccessRead & {
    replaceAccessObject?(o: KubeObject, uid: string, version: string): Promise<KubeObject>;
  },
  record: (ref: KubeRef, version: string) => void,
): Promise<"equal" | "different" | "updated"> {
  if (eksAccessSha256(manifest) !== digest)
    throw new Error("Cluster access update digest differs from the reviewed digest.");
  const objects = (text: string) => parseAllDocuments(text).map((doc) => doc.toJS() as KubeObject);
  const key = (obj: KubeObject) => {
    const r = refOf(obj);
    return [r.kind, r.namespace ?? "", r.name].join("/");
  };
  const seeded = objects(original);
  const prior = new Set(seeded.map(key));
  const next = objects(manifest);
  if (!completeDefendAccess(next)) throw new Error("The Defend access manifest is incomplete or out of order.");
  if (next.some(declaresPolicyVariables))
    throw new Error("The updated manifest declares unsupported admission policy variables.");
  if (next.length !== prior.size || next.some((o) => !prior.delete(key(o))))
    throw new Error("The update changes the set of bootstrap identities.");
  const [namespaceBefore, namespaceNext] = [seeded, next].map((all) => all.find((o) => o.kind === "Namespace"));
  const changes = [];
  // Written only after every object was compared.
  let trailing: (() => void) | undefined;
  for (const obj of next) {
    const ref = refOf(obj),
      uid = receipts.uid(ref);
    const live = await client.get(ref);
    if (
      !live ||
      uid === null ||
      uidOf(live) !== uid ||
      !isObject(live.metadata) ||
      typeof live.metadata.resourceVersion !== "string"
    )
      throw new Error(`Cannot verify original UID for ${key(obj)}. Update stopped.`);
    if (ref.kind === "Namespace") {
      const state = labelState(receipts.securityLabels(ref), securityLabels(live), securityLabels(obj));
      if (state === "refused")
        throw new Error("The namespace Pod Security labels differ from the approved manifest or receipt.");
      const changed = changedLabels(namespaceBefore, namespaceNext, live);
      if (changed.length)
        throw new Error(
          `The namespace labels differ from the approved manifest: ${changed.join(", ")}. Update stopped.`,
        );
      if (state === "receipt") trailing = () => receipts.recordLabels(ref, securityLabels(obj));
      // The live object carries what the gate and the customer added. The manifest's copy does not.
      if (state === "update")
        changes.push({ obj: withVersionLabels(live, obj), ref, uid, rv: live.metadata.resourceVersion });
      continue;
    }
    if (findUndeclared(ref.kind, obj, live).length) changes.push({ obj, ref, uid, rv: live.metadata.resourceVersion });
  }
  if (!changes.length) {
    const issue = await policyReadback(next, (ref) => client.get(ref), receipts);
    if (issue) throw new Error(issue);
    trailing?.();
    return "equal";
  }
  if (!client.replaceAccessObject) return "different";
  trailing?.();
  for (const { obj, ref, uid, rv } of changes) {
    if (defendAccessIndex(ref) >= 0 && ref.kind.startsWith("ClusterRole")) {
      const issue = await defendReady(next, client, receipts, ref);
      if (issue) throw new Error(issue);
    }
    const answered = await client.replaceAccessObject(obj, uid, rv);
    const stored = ref.kind === "Namespace" ? await client.get(ref) : answered;
    if (
      !stored ||
      uidOf(stored) !== uid ||
      !isObject(stored.metadata) ||
      typeof stored.metadata.resourceVersion !== "string" ||
      (ref.kind === "Namespace"
        ? securityLabels(stored) !== securityLabels(obj) || changedLabels(namespaceBefore, namespaceNext, stored).length
        : findUndeclared(ref.kind, obj, stored).length)
    )
      throw new Error(`Cannot verify updated ${key(obj)}.`);
    if (ref.kind === "Namespace") receipts.recordLabels(ref, securityLabels(obj));
    record(ref, stored.metadata.resourceVersion);
  }
  const issue = await policyReadback(next, (ref) => client.get(ref), receipts);
  if (issue) throw new Error(issue);
  return "updated";
}

export class NamespaceCleanupStopped extends Error {}

/** The caller first verifies the installation stacks are absent. No unrecorded UID is a target. */
export async function removeEksAccess(
  manifest: string,
  digest: string,
  receipts: ReturnType<typeof accessReceipts>,
  client: Pick<KubeDeleter, "get" | "inventory" | "deleteWithIdentity" | "lease" | "deleteLease">,
  pause: () => Promise<void> = () => new Promise((resolve) => setTimeout(resolve, 1000)),
): Promise<string[]> {
  if (eksAccessSha256(manifest) !== digest)
    throw new Error("Cluster access manifest digest differs from the reviewed digest.");
  const documents = parseAllDocuments(manifest).map((doc) => doc.toJS() as KubeObject);
  if (!completeDefendAccess(documents)) throw new Error("Incomplete Defend access manifest.");
  const targets = documents.map((object) => refOf(object)).reverse();
  const reviewedNamespace = documents.find((object) => object.kind === "Namespace");
  const namespaceLabels =
    reviewedNamespace && isObject(reviewedNamespace.metadata) && isObject(reviewedNamespace.metadata.labels)
      ? reviewedNamespace.metadata.labels
      : {};
  const install = namespaceLabels["wardensec.ai/install-id"];
  if (!receipts.offered()) throw new Error("The original cluster access review record is missing.");
  const pending = [];
  for (const ref of targets) {
    const uid = receipts.uid(ref);
    const live = await client.get(ref);
    if (live === null) continue;
    const name = [ref.kind, ref.namespace, ref.name].filter(Boolean).join("/");
    if (uid === null) throw new Error(`${name} has no creation receipt. Removal stopped.`);
    if (uid !== live.uid) throw new Error(`${name} was replaced. Removal stopped.`);
    pending.push({ ref, live, name });
  }
  // Bindings precede their policies within the cluster-scoped part of the reversed seed order.
  const rank = (ref: KubeRef) => {
    const index = defendAccessIndex(ref);
    if (index >= 0) return -1 - index;
    return ref.namespace !== null ? 0 : ref.kind === "Namespace" ? 1 : 2;
  };
  pending.sort((a, b) => rank(a.ref) - rank(b.ref));
  const removed = [];
  for (const { ref, live, name } of pending) {
    if (ref.kind === "Namespace") {
      if (typeof install === "string") await removeLaneLease(client, ref.name, install, pause);
      const children = await client.inventory(ref.name);
      // These exclusions use the discovered API identity. Owners, labels, reporter fields,
      // token annotations and UIDs shared by differently addressed resources grant no exemption.
      const unknown = new Map<string, string>();
      for (const { group, plural, kind, name } of children) {
        const reservedCore =
          group === "" &&
          ((plural === "serviceaccounts" && kind === "ServiceAccount" && name === "default") ||
            (plural === "configmaps" && kind === "ConfigMap" && name === "kube-root-ca.crt"));
        const clusterEvent = (group === "" || group === "events.k8s.io") && plural === "events" && kind === "Event";
        if (reservedCore || clusterEvent) continue;
        unknown.set(JSON.stringify([group, plural, name]), `${kind}${group ? "." + group : ""}/${name}`);
      }
      if (unknown.size)
        throw new NamespaceCleanupStopped(
          `Namespace wardensec contains ${unknown.size} remaining objects: ${[...unknown.values()].sort().join(", ")}. Cleanup stopped. To remove the namespace yourself: kubectl delete namespace wardensec`,
        );
    }
    if (defendAccessIndex(ref) >= 0 && ref.kind.startsWith("ValidatingAdmissionPolicy")) {
      for (const grant of DEFEND_ACCESS.filter((r) => r.kind.startsWith("ClusterRole")))
        if (await client.get(grant)) throw new Error("Defend access is still present. Removal stopped.");
    }
    // The API server can enforce a policy for a few seconds after its binding is gone. Wait out only the refusals of
    // a Warden policy whose binding is read absent. Any other refusal stops the cleanup.
    for (let attempt = 0; ; attempt++) {
      try {
        await client.deleteWithIdentity(ref, live.uid, live.version);
        break;
      } catch (error) {
        if (!(error instanceof AdmissionRefused) || error.policy === null || attempt >= 30) throw error;
        const policy = error.policy;
        const binding = targets.find((t) => t.kind === "ValidatingAdmissionPolicyBinding" && t.name === policy);
        if (!binding || (await client.get(binding)) !== null) throw error;
        await pause();
      }
    }
    for (let attempt = 0; ; attempt++) {
      const current = await client.get(ref);
      if (current === null) break;
      if (current.uid !== live.uid) throw new Error(`${name} was replaced during removal.`);
      if (attempt >= 60) throw new Error(`Deletion of ${name} is still pending. Rerun the same cleanup command.`);
      await pause();
    }
    removed.push(name);
  }
  return removed;
}

export type EksAccessCheck =
  | { readonly state: "applied" }
  | { readonly state: "missing" | "different"; readonly objects: readonly string[] }
  | { readonly state: "unread" };

/** Recheck the exact bootstrap identities at execution. Only a handed-off installer relies on
 * the administrator's receipts for grants outside the workload namespace. */
export async function checkBootstrapAccess(
  manifest: string,
  get: AccessRead["get"],
  receipts: ReturnType<typeof accessReceipts>,
  expected: string | undefined,
  caller: { arn: string; approved: boolean; installId?: string; networkInstall?: string },
): Promise<EksAccessCheck | null> {
  if (!receipts.offered()) return null;
  const ids = seedIdentities(manifest, receipts);
  if (ids === null || ids !== expected) return null;
  const { installId, networkInstall } = caller;
  const scoped =
    caller.approved && isScopedInstaller(caller.arn) && installId
      ? { installId, networkInstall, scopedInstaller: true }
      : undefined;
  return await checkEksAccess(manifest, get, receipts, scoped);
}

/** Compare every seeded object against the verified render, allowing Kubernetes server defaults. */
export async function checkEksAccess(
  manifest: string,
  get: (ref: KubeRef) => Promise<KubeObject | null>,
  receipts?: ReturnType<typeof accessReceipts>,
  scoped?: {
    installId: string;
    networkInstall?: string | undefined;
    bootstrapAnnotations?: Readonly<Record<string, string>>;
    scopedInstaller?: boolean;
  },
): Promise<EksAccessCheck> {
  const missing: string[] = [];
  const different: string[] = [];
  try {
    for (const doc of parseAllDocuments(manifest)) {
      const object = doc.toJS() as KubeObject | null;
      if (object === null) continue;
      const ref = refOf(object);
      const name = `${ref.kind} ${ref.namespace == null ? "" : `${ref.namespace}/`}${ref.name}`;
      // The administrator reads these grants before handoff. Resume proves the
      // ServiceAccount GET with the scoped session and retains the creation UIDs.
      if (
        scoped &&
        scoped.scopedInstaller !== false &&
        (ref.kind === "Role" || ref.kind === "RoleBinding") &&
        (ref.name === controllerRoleName(scoped.installId) ||
          (scoped.networkInstall &&
            ref.namespace === "kube-node-lease" &&
            ref.name === `wardensec-node-lease-${scoped.networkInstall}`))
      ) {
        if (!KUBE_UID.test(receipts?.uid(ref) ?? "")) different.push(name);
        continue;
      }
      let live = await get(ref);
      if (live && ref.kind === "Namespace" && isObject(live.metadata) && scoped?.bootstrapAnnotations) {
        const annotations = isObject(live.metadata.annotations) ? live.metadata.annotations : {};
        const projected = scoped.bootstrapAnnotations;
        if (Object.entries(projected).every(([key, value]) => annotations[key] === value)) {
          const unchanged = Object.fromEntries(
            Object.entries(annotations).filter(([key]) => !Object.hasOwn(projected, key)),
          );
          const { annotations: _applied, ...metadata } = live.metadata;
          live = {
            ...live,
            metadata: { ...metadata, ...(Object.keys(unchanged).length ? { annotations: unchanged } : {}) },
          };
        }
      }
      if (live === null) missing.push(name);
      else if (
        !policyChecked(live) ||
        (ref.kind === "Namespace" &&
          (securityLabels(object) !== securityLabels(live) ||
            (receipts &&
              labelState(receipts.securityLabels(ref), securityLabels(live), securityLabels(object)) === "refused"))) ||
        (receipts !== undefined && (uidOf(live) === null || uidOf(live) !== receipts.uid(ref))) ||
        findUndeclared(ref.kind, object, live).length > 0
      )
        different.push(name);
    }
  } catch {
    return { state: "unread" };
  }
  if (missing.length > 0) return { state: "missing", objects: missing };
  if (different.length > 0) return { state: "different", objects: different };
  return { state: "applied" };
}

/** Why a plan cannot be approved yet, and the administrator's one command. */
export function eksAccessBlockLines(
  check: EksAccessCheck,
  path: string,
  sha256: string,
  release: string | undefined,
  again = releaseCommand("setup", "go", [], release),
): string[] {
  const why =
    check.state === "missing"
      ? `One step is left for a cluster administrator: ${check.objects.length === 1 ? `${check.objects[0]} from the cluster access manifest is` : `${check.objects.length} objects of the cluster access manifest are`} not in the cluster yet.`
      : check.state === "different"
        ? `These objects differ from the cluster access manifest: ${check.objects.join(", ")}.`
        : "The cluster could not be read to check the cluster access manifest.";
  return [
    `Setup stopped before approval. ${why}`,
    `Have a cluster administrator review ${path} (sha256 ${sha256}).`,
    "Cluster administrator runs before approval:",
    `  ${eksAccessCommand(sha256, release)}`,
    "Then run setup go again:",
    `  ${again}`,
  ];
}
