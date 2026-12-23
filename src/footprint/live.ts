// The live rows of the install inventory: what is actually there, read three ways. Each read is a port the entry wires;
// this module calls them, never AWS or a cluster itself.

import type { AwsPlace } from "./record.js";

/** The install label on Kubernetes objects. */
export const INSTALL_LABEL = "wardensec.ai/install-id";

export interface StackResource {
  readonly logical_id: string;
  /** Absent while a resource is being created or after a failed create. */
  readonly physical_id?: string;
  readonly type: string;
  readonly status: string;
}

export interface K8sObjectRef {
  readonly api_version: string;
  readonly kind: string;
  readonly namespace: string | null;
  readonly name: string;
}

export interface TaggedResource {
  readonly ownershipUnread?: true;
  /** The EKS node group (`<cluster>/<name>`) EKS did not answer for, when that is why this instance's owner is unread. */
  readonly unreadNodeGroup?: string;
  readonly publicIp?: string;
  readonly taskOwner?: { readonly cluster: string; readonly definition: string };
  /** The EKS node group (`<cluster>/<name>`) whose instance this is, or whose instance this volume or interface is on. */
  readonly nodeGroupOwner?: string;
  readonly arn: string;
}

export interface LivePorts {
  /** Every resource of one stack, every page; null when the stack does not exist. Throws when it cannot be read. */
  listStackResources(stack: string, place: AwsPlace): Promise<readonly StackResource[] | null>;
  /** Every object in one cluster carrying the install label, namespaced and cluster-scoped. Throws when unreadable. */
  listLabelled(cluster: string, installId: string): Promise<readonly K8sObjectRef[]>;
  /** Every resource carrying the install tag in one account and region. Throws when unreadable. */
  tagSearch(place: AwsPlace, installId: string): Promise<readonly TaggedResource[]>;
}

export interface LiveScope {
  readonly install_id: string;
  readonly stacks: readonly { readonly stack: string; readonly place: AwsPlace }[];
  readonly clusters: readonly string[];
  /** Every account and region the install reaches (IAM is searched once per account, in its home region). */
  readonly places: readonly AwsPlace[];
}

export type LiveGap =
  | { readonly source: "stack"; readonly stack: string; readonly place: AwsPlace }
  | { readonly source: "k8s"; readonly cluster: string }
  | { readonly source: "tag"; readonly place: AwsPlace; readonly node_groups?: readonly string[] };

export interface LiveRead {
  /** By stack name: its resources, or null when the stack does not exist. Unread stacks are absent. */
  readonly stacks: ReadonlyMap<
    string,
    { readonly place: AwsPlace; readonly resources: readonly StackResource[] | null }
  >;
  /** By cluster name. Unread clusters are absent. */
  readonly k8s: ReadonlyMap<string, readonly K8sObjectRef[]>;
  /** By place. Unread places are absent. */
  readonly tagged: readonly { readonly place: AwsPlace; readonly resources: readonly TaggedResource[] }[];
  readonly gaps: readonly LiveGap[];
}

export const INSTALL_ID = /^[a-z2-7]{8}$/;

/** Reads every source the scope names. Never throws for a failed read: each one is a gap. */
export async function readLive(ports: LivePorts, scope: LiveScope): Promise<LiveRead> {
  if (!INSTALL_ID.test(scope.install_id)) throw new TypeError("not an install id");
  const gaps: LiveGap[] = [];
  const stacks = new Map<string, { place: AwsPlace; resources: readonly StackResource[] | null }>();
  const k8s = new Map<string, readonly K8sObjectRef[]>();
  const tagged: { place: AwsPlace; resources: readonly TaggedResource[] }[] = [];
  await Promise.all([
    ...scope.stacks.map(async ({ stack, place }) => {
      try {
        stacks.set(stack, { place, resources: await ports.listStackResources(stack, place) });
      } catch {
        gaps.push({ source: "stack", stack, place });
      }
    }),
    ...scope.clusters.map(async (cluster) => {
      try {
        k8s.set(cluster, await ports.listLabelled(cluster, scope.install_id));
      } catch {
        gaps.push({ source: "k8s", cluster });
      }
    }),
    ...scope.places.map(async (place) => {
      try {
        const resources = await ports.tagSearch(place, scope.install_id);
        if (resources.some((r) => r.ownershipUnread)) {
          const groups = [...new Set(resources.flatMap((r) => (r.unreadNodeGroup ? [r.unreadNodeGroup] : [])))].sort();
          gaps.push({ source: "tag", place, ...(groups.length > 0 ? { node_groups: groups.slice(0, 100) } : {}) });
        }
        tagged.push({ place, resources: resources.filter((r) => !r.ownershipUnread) });
      } catch {
        gaps.push({ source: "tag", place });
      }
    }),
  ]);
  // Ports answer in any order; the read is sorted so two reads of one estate are one inventory.
  const placeKey = (p: AwsPlace) => `${p.account}/${p.region}`;
  tagged.sort((a, b) => placeKey(a.place).localeCompare(placeKey(b.place)));
  gaps.sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
  return { stacks, k8s, tagged, gaps };
}

// ---- ARNs ----

export interface ParsedArn {
  readonly partition: string;
  readonly service: string;
  readonly region: string;
  readonly account: string;
  /** The resource part: estate text, kept only to be matched. */
  readonly resource: string;
}

const ARN = /^arn:(aws|aws-cn|aws-us-gov):([a-z0-9-]{1,32}):([a-z0-9-]{0,32}):([0-9]{12}|):(.{1,1024})$/s;

/** The fixed fields of an ARN, or null when it is not one. */
export function parseArn(arn: string): ParsedArn | null {
  const m = ARN.exec(arn);
  if (m === null) return null;
  const [, partition = "", service = "", region = "", account = "", resource = ""] = m;
  return { partition, service, region, account, resource };
}

// The tagged kinds the inventory names by CloudFormation type; every other ARN is named by its service and resource
// type only, from a closed grammar, so an attacker's ARN never chooses its own kind string.
const IAM_KINDS: Readonly<Record<string, string>> = {
  role: "AWS::IAM::Role",
  user: "AWS::IAM::User",
  group: "AWS::IAM::Group",
  policy: "AWS::IAM::ManagedPolicy",
  "oidc-provider": "AWS::IAM::OIDCProvider",
  "saml-provider": "AWS::IAM::SAMLProvider",
  "instance-profile": "AWS::IAM::InstanceProfile",
};

/** The kind of a tagged resource: a CloudFormation type for IAM, else `aws:<service>/<resource type>`. */
export function kindOfArn(a: ParsedArn): string {
  const type = /^([a-z][a-z0-9-]{0,40})[/:]/.exec(a.resource)?.[1];
  if (a.service === "iam" && type !== undefined && Object.hasOwn(IAM_KINDS, type)) return IAM_KINDS[type] as string;
  return type === undefined ? `aws:${a.service}` : `aws:${a.service}/${type}`;
}

const UNTYPED_ARN_SERVICES: ReadonlySet<string> = new Set(["s3", "sqs", "sns"]);

/**
 * Whether a tagged ARN names the object with this physical id in this region: the whole ARN, the resource itself, or
 * the resource after its type (`function:<id>`, `log-group:<id>`, `table/<id>`), exactly.
 */
export function arnResourceIs(a: ParsedArn, id: string, region: string): boolean {
  if (id === "") return false;
  if (a.region !== "" && a.region !== region) return false;
  if (`arn:${a.partition}:${a.service}:${a.region}:${a.account}:${a.resource}` === id) return true;
  if (a.resource === id) return true;
  if (a.service === "eks") {
    const eks = eksArnId(a);
    if (eks !== null) {
      if (eks === id) return true;
      // Access entry physical ids also arrive with the principal first. Match both complete fields.
      const [cluster, principal] = eks.split("|");
      return a.resource.startsWith("access-entry/") && id === `${principal}|${cluster}`;
    }
  }
  // These services' ARNs name the resource with no type before it: `bucket/key` is an object, not the bucket.
  if (UNTYPED_ARN_SERVICES.has(a.service)) return false;
  const type = /^([a-z][a-z0-9-]{0,40})[/:]/.exec(a.resource)?.[1];
  return type !== undefined && a.resource.slice(type.length + 1) === id;
}

/**
 * The id CloudFormation gives an EKS add-on, node group or access entry, from its ARN, or null for any other EKS ARN. The ARN
 * ends in an id EKS issues (`nodegroup/<cluster>/<name>/<uuid>`, `access-entry/<cluster>/<role|user>/<account>/<name>/
 * <uuid>`); compare node groups as `<cluster>/<name>` and access entries as `<cluster>|<principal ARN>`.
 */
function eksArnId(a: ParsedArn): string | null {
  const cluster = podIdentityAddonCluster(a);
  if (cluster) return `${cluster}|eks-pod-identity-agent`;
  const ng = /^nodegroup\/([A-Za-z0-9][A-Za-z0-9_-]{0,99})\/([A-Za-z0-9][A-Za-z0-9_-]{0,62})\/[0-9a-f-]{36}$/.exec(
    a.resource,
  );
  if (ng) return `${ng[1]}/${ng[2]}`;
  const entry =
    /^access-entry\/([A-Za-z0-9][A-Za-z0-9_-]{0,99})\/(role|user)\/([0-9]{12})\/([A-Za-z0-9+=,.@_-]{1,64})\/[0-9a-f-]{36}$/.exec(
      a.resource,
    );
  if (entry) return `${entry[1]}|arn:${a.partition}:iam::${entry[3]}:${entry[2]}/${entry[4]}`;
  return null;
}

export function podIdentityAddonCluster(a: ParsedArn): string | null {
  if (a.service !== "eks" || !a.account || !a.region) return null;
  return (
    /^addon\/([A-Za-z0-9][A-Za-z0-9_-]{0,99})\/eks-pod-identity-agent\/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.exec(
      a.resource,
    )?.[1] ?? null
  );
}

/** The name part of an ARN's resource: estate text. */
export function arnName(a: ParsedArn): string {
  const parts = a.resource.split(/[/:]/);
  return parts[parts.length - 1] || a.resource;
}
