import { AwsError } from "../awslite/http.js";
import { collectPages, PageLimitError } from "../awslite/protocol.js";
import type { AccessEntry, EksAccessReader, EksReaderWriter } from "../awslite/svc/eks-access-types.js";
import type { StackRecord } from "../install/context.js";
import { type EksReaderGrant, READER_ROLE } from "../install/kube/reader-grant.js";
import { clusterOfArn } from "../install/kube/token.js";
import { sha256Hex } from "../model/primitives.js";

export { type EksReaderGrant, eksReaderGrant } from "../install/kube/reader-grant.js";

const INSTALL_TAG = "wardensec:install";

export function supportsReaderAccessEntry(authenticationMode: string | null): boolean {
  return authenticationMode === "API" || authenticationMode === "API_AND_CONFIG_MAP";
}

export function readerAccessEntryMatches(grant: EksReaderGrant, entry: AccessEntry): boolean {
  const { partition, region, account, name } = clusterOfArn(grant.clusterArn);
  const hubAccount = grant.principalArn.split(":")[4];
  const entryPrefix = `arn:${partition}:eks:${region}:${account}:access-entry/${name}/role/${hubAccount}/${READER_ROLE}/`;
  return (
    entry.principalArn === grant.principalArn &&
    entry.accessEntryArn.startsWith(entryPrefix) &&
    /^[0-9a-z-]+$/.test(entry.accessEntryArn.slice(entryPrefix.length)) &&
    entry.type === "STANDARD" &&
    entry.username === grant.username &&
    entry.kubernetesGroups.length === 1 &&
    entry.kubernetesGroups[0] === grant.group &&
    entry.tags[INSTALL_TAG] === grant.installId
  );
}

type PolicyReader = EksAccessReader;

export type InstallClient = PolicyReader & {
  createApprovedEntry(grant: EksReaderGrant): Promise<AccessEntry>;
};

export function signedEksReaderInstaller(client: EksAccessReader & EksReaderWriter): InstallClient {
  return {
    describeAccessEntry: client.describeAccessEntry,
    listAssociatedAccessPolicies: client.listAssociatedAccessPolicies,
    createApprovedEntry: (grant) =>
      client.createReaderAccessEntry(clusterOfArn(grant.clusterArn).name, grant.principalArn, grant.installId),
  };
}

async function verifyNoAssociatedPolicy(client: PolicyReader, name: string, principalArn: string): Promise<void> {
  const message = "The EKS reader mapping has an access policy or an incomplete policy reading.";
  try {
    const policies = await collectPages(
      async (token) => {
        const page = await client.listAssociatedAccessPolicies(name, principalArn, token);
        if (page.next !== null) throw new Error(message);
        return page;
      },
      { maxPages: 1, maxItems: 5000 },
    );
    if (policies.length) throw new Error(message);
  } catch (error) {
    if (error instanceof PageLimitError) throw new Error(message, { cause: error });
    throw error;
  }
}

async function readEntry(client: PolicyReader, name: string, principalArn: string): Promise<AccessEntry | null> {
  try {
    return await client.describeAccessEntry(name, principalArn);
  } catch (error) {
    if (error instanceof AwsError && error.kind === "not_found") return null;
    throw error;
  }
}

export async function verifyExistingReader(
  grant: EksReaderGrant,
  entryArn: string,
  client: PolicyReader,
): Promise<void> {
  const { name } = clusterOfArn(grant.clusterArn);
  const entry = await readEntry(client, name, grant.principalArn);
  if (entry === null || entry.accessEntryArn !== entryArn || !readerAccessEntryMatches(grant, entry)) {
    throw new Error("The saved EKS reader entry differs from the approved identity.");
  }
  await verifyNoAssociatedPolicy(client, name, grant.principalArn);
}

export async function createVerifiedReader(grant: EksReaderGrant, client: InstallClient): Promise<string> {
  const { name } = clusterOfArn(grant.clusterArn);
  if ((await readEntry(client, name, grant.principalArn)) !== null) {
    throw new Error("The selected cluster already maps the scanner role. Review it with the cluster administrator.");
  }
  const entry = await client.createApprovedEntry(grant);
  if (!readerAccessEntryMatches(grant, entry)) {
    throw new Error(
      "The EKS reader mapping differs from the approved install. Review it with the cluster administrator.",
    );
  }
  await verifyNoAssociatedPolicy(client, name, grant.principalArn);
  return entry.accessEntryArn;
}

export type RemovalClient = PolicyReader & {
  // The signed caller must grant deletion on this exact ARN. EKS addresses its API request by principal.
  deleteApprovedEntry(entryArn: string, cluster: string, principalArn: string): Promise<boolean>;
};

export async function removeVerifiedReader(
  grant: EksReaderGrant,
  approvedEntryArn: string,
  client: RemovalClient,
): Promise<boolean> {
  const { name } = clusterOfArn(grant.clusterArn);
  const entry = await readEntry(client, name, grant.principalArn);
  if (entry === null) return false;
  if (entry.accessEntryArn !== approvedEntryArn || !readerAccessEntryMatches(grant, entry)) {
    throw new Error(
      "The EKS reader mapping differs from the approved removal. Review it with the cluster administrator.",
    );
  }
  await verifyNoAssociatedPolicy(client, name, grant.principalArn);
  return client.deleteApprovedEntry(approvedEntryArn, name, grant.principalArn);
}

export interface SavedEksReaderEntry {
  readonly grant: EksReaderGrant;
  readonly entryArn: string;
}

export async function readEksReaderSurvivors(
  entries: readonly SavedEksReaderEntry[],
  regionalRead: (region: string) => PolicyReader,
): Promise<readonly { arn: string; state: "present" | "replaced" | "unread" }[]> {
  const survivors: { arn: string; state: "present" | "replaced" | "unread" }[] = [];
  for (const { grant, entryArn } of entries) {
    const { name, region } = clusterOfArn(grant.clusterArn);
    try {
      const entry = await readEntry(regionalRead(region), name, grant.principalArn);
      if (entry !== null) {
        survivors.push({
          arn: entry.accessEntryArn,
          state: entry.accessEntryArn === entryArn && readerAccessEntryMatches(grant, entry) ? "present" : "replaced",
        });
      }
    } catch {
      survivors.push({ arn: entryArn, state: "unread" });
    }
  }
  return survivors;
}

export async function retireApprovedEksReaders(
  entries: readonly SavedEksReaderEntry[],
  signedClient: (entry: SavedEksReaderEntry) => RemovalClient,
  regionalRead: (region: string) => PolicyReader,
): Promise<Awaited<ReturnType<typeof readEksReaderSurvivors>>> {
  for (const entry of entries) {
    try {
      await removeVerifiedReader(entry.grant, entry.entryArn, signedClient(entry));
    } catch {
      // Read back through the independent inventory door. A replaced entry belongs to its administrator.
    }
  }
  return readEksReaderSurvivors(entries, regionalRead);
}

// The node group creates an untagged entry. Bind its physical ARN while the owning stack still proves
// that it created the role. EKS addresses deletes by principal, so check both identities again at removal.
type NodeClient = Pick<EksAccessReader, "describeAccessEntry"> & {
  deleteAccessEntry(cluster: string, principalArn: string): Promise<boolean>;
};
export function nodeEntryPlan(clusterArn: string, manifest: string, entryArn: string) {
  const { partition, region, account, name } = clusterOfArn(clusterArn);
  const principal = `arn:${partition}:iam::${account}:role/wardensec-node`;
  const prefix = `arn:${partition}:eks:${region}:${account}:access-entry/${name}/role/${account}/wardensec-node/`;
  if (!entryArn.startsWith(prefix) || !/^[a-z0-9-]+$/.test(entryArn.slice(prefix.length)))
    throw new Error("The node access entry belongs to another cluster or role.");
  return {
    clusterArn,
    name,
    principal,
    entryArn,
    sha256: sha256Hex(JSON.stringify([manifest, clusterArn, principal, entryArn])),
    line: `Remove the EC2_LINUX access entry for ${principal} on ${name} (${entryArn}) after the node role is gone.`,
  };
}
function entryGone(error: unknown, operation: string) {
  return (
    error instanceof AwsError &&
    error.operation === operation &&
    error.service === "eks" &&
    error.status === 404 &&
    error.code === "ResourceNotFoundException"
  );
}
async function nodeEntry(client: NodeClient, name: string, principal: string) {
  try {
    const entry = await client.describeAccessEntry(name, principal);
    if (entry.type !== "EC2_LINUX" || entry.principalArn !== principal)
      throw new Error("The node access entry no longer matches this installation.");
    return entry;
  } catch (e) {
    if (entryGone(e, "DescribeAccessEntry")) return null;
    throw e;
  }
}
export async function captureNodeEntry(
  stack: StackRecord,
  install: string,
  clusterArn: string,
  manifest: string,
  client: NodeClient,
) {
  const { partition, region, account, name } = clusterOfArn(clusterArn);
  const principal = `arn:${partition}:iam::${account}:role/wardensec-node`;
  if (
    stack.parameters.InstallId !== install ||
    stack.parameters.ClusterName !== name ||
    stack.parameters.NodeRoleArn !== "" ||
    stack.outputs.NodeInstanceRoleArn !== principal ||
    !stack.id.startsWith(`arn:${partition}:cloudformation:${region}:${account}:stack/wardensec-cluster/`)
  )
    return null;
  const entry = await nodeEntry(client, name, principal);
  if (!entry) return null;
  if (!entry.createdAt || !(entry.createdAt.getTime() >= stack.createdAt.getTime()))
    throw new Error("The node access entry cannot be attributed to this installation.");
  return nodeEntryPlan(clusterArn, manifest, entry.accessEntryArn);
}
export async function removeNodeEntry(
  plan: ReturnType<typeof nodeEntryPlan>,
  client: NodeClient,
  roleGone: () => Promise<boolean>,
  pause: () => Promise<void>,
) {
  const read = async () => {
    const entry = await nodeEntry(client, plan.name, plan.principal);
    if (entry !== null && entry.accessEntryArn !== plan.entryArn)
      throw new Error("The node access entry was replaced. Removal stopped.");
    return entry;
  };
  if (!(await roleGone())) throw new Error("The node role still exists. Finish uninstall before removing node access.");
  if (!(await read())) return "absent";
  let deleted = false;
  try {
    deleted = await client.deleteAccessEntry(plan.name, plan.principal);
  } catch (error) {
    if (!entryGone(error, "DeleteAccessEntry")) throw error;
  }
  for (let attempt = 0; attempt <= 60; attempt++) {
    if (!(await read())) return deleted ? "removed" : "absent";
    if (attempt < 60) await pause();
  }
  throw new Error("Node access removal is still pending. Rerun the same cleanup command.");
}
