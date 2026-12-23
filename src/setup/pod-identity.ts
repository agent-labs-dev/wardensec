import { createHash } from "node:crypto";
import { z } from "zod";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { SIGN_IN_STACK, STACK_NAMES } from "../install/contract.js";

// The scanner's and the console's Pod Identity associations on embedded EKS. The administrator's sign-in stack
// creates, for each, a pod role whose one permission is to become the attested role the hub creates and tags, and its
// association, untagged; no standing Warden role can tag, change or delete either. Setup records what EKS returned
// for each association and reads it back on resume, on readback and before the administrator's removal.

export const POD_IDENTITY_LINKS = [
  {
    name: "scanner",
    logicalId: "ScannerPodIdentity",
    output: "ScannerAssociationArn",
    serviceAccount: "wardensec",
    podRole: "wardensec-pod-scanner",
    boundary: "wardensec-pod-boundary-scanner",
    role: "Wardensec-Hub-ReadOnly",
  },
  {
    name: "console",
    logicalId: "ConsolePodIdentity",
    output: "ConsoleAssociationArn",
    serviceAccount: "wardensec-console",
    podRole: "wardensec-pod-console",
    boundary: "wardensec-pod-boundary-console",
    role: "Wardensec-Console",
  },
] as const;

const NAMESPACE = "wardensec";

/** What the approval inventory says of the two associations on EKS. */
export const POD_IDENTITY_INVENTORY = [
  "The administrator creates two pod roles, wardensec-pod-scanner and wardensec-pod-console, and their Pod Identity associations, untagged. Each pod role sits under its own boundary, wardensec-pod-boundary-scanner or wardensec-pod-boundary-console, and may only become its attested role, Wardensec-Hub-ReadOnly or Wardensec-Console, which the hub creates. No Warden role can change the pod roles or the associations.",
  "Setup records each association's id, ARN, cluster, namespace, ServiceAccount, pod role and target as EKS returns them, checks them on every resume, readback and removal, and refuses a recreated or changed association. The administrator's removal deletes exactly those two and the pod roles.",
] as const;
const FIELDS = [
  "association id",
  "association ARN",
  "cluster",
  "namespace",
  "ServiceAccount",
  "role",
  "target",
] as const;
type Field = (typeof FIELDS)[number];
export type RecordedAssociation = Readonly<Record<Field, string>> & { readonly name: string };

export interface LinkScope {
  readonly partition: string;
  readonly region: string;
  readonly account: string;
}

export class PodIdentityRefusal extends Error {
  constructor(name: string, arn: string, field: string, detail: string, removal = false) {
    const outcome = removal
      ? `Uninstall deletes nothing more and stops before DeleteStack on ${SIGN_IN_STACK}`
      : "Setup changes nothing";
    super(
      `The ${name}'s Pod Identity association ${arn} differs in ${field}: ${detail}. ${outcome}; review the association with the cluster administrator.`,
    );
    this.name = "PodIdentityRefusal";
  }
}

const Described = z.object({
  association: z.object({
    clusterName: z.string(),
    namespace: z.string(),
    serviceAccount: z.string(),
    roleArn: z.string(),
    associationArn: z.string(),
    associationId: z.string(),
    targetRoleArn: z.string().nullish(),
    tags: z.record(z.string(), z.string()).nullish(),
  }),
});
const Listed = z.object({
  associations: z.array(z.object({ associationId: z.string(), associationArn: z.string() })).optional(),
  nextToken: z.string().nullish(),
});

/** The sign-in stack's parameters on EKS; ECS passes none, so its stack is unchanged. */
export function signInHosting(hosting: string, cluster: string | undefined): Record<string, string> {
  return hosting === "eks" ? { Hosting: "eks", ClusterName: cluster ?? "" } : {};
}

export function recordedAssociation(
  link: (typeof POD_IDENTITY_LINKS)[number],
  arn: string,
  cluster: string,
  scope: LinkScope,
  removal = false,
): RecordedAssociation {
  const prefix = `arn:${scope.partition}:eks:${scope.region}:${scope.account}:podidentityassociation/${cluster}/`;
  const id = arn.slice(prefix.length);
  if (!arn.startsWith(prefix) || !/^a-[a-z0-9]{17}$/.test(id))
    throw new PodIdentityRefusal(
      link.name,
      arn || `(${SIGN_IN_STACK} ${link.output})`,
      "association ARN",
      "not one EKS returned for the approved cluster",
      removal,
    );
  return {
    name: link.name,
    "association id": id,
    "association ARN": arn,
    cluster,
    namespace: NAMESPACE,
    ServiceAccount: link.serviceAccount,
    role: `arn:${scope.partition}:iam::${scope.account}:role/${link.podRole}`,
    target: `arn:${scope.partition}:iam::${scope.account}:role/${link.role}`,
  };
}

/** What the administrator's stack recorded for each association, checked against the approved cluster and roles. */
export function recordedAssociations(
  outputs: Readonly<Record<string, string>>,
  cluster: string,
  scope: LinkScope,
  removal = false,
): RecordedAssociation[] {
  return POD_IDENTITY_LINKS.map((link) =>
    recordedAssociation(link, outputs[link.output] ?? "", cluster, scope, removal),
  );
}

async function describe(aws: AwsCaller, a: RecordedAssociation) {
  try {
    const read = await aws.call(
      "eks",
      "DescribePodIdentityAssociation",
      { clusterName: a.cluster, associationId: a["association id"] },
      Described,
    );
    return read.association;
  } catch (error) {
    if (error instanceof AwsCallError && (error.httpStatus === 404 || error.code === "ResourceNotFoundException"))
      return null;
    throw error;
  }
}

/**
 * Each recorded association as EKS holds it now: the same id, ARN, cluster, namespace, ServiceAccount, pod role and
 * target, no ownership tag, and the only association for its ServiceAccount. Throws a refusal naming the association
 * and the field that differs; a recreated association has a new id and is refused the same way.
 */
export async function verifyAssociations(
  aws: AwsCaller,
  recorded: readonly RecordedAssociation[],
  removal = false,
): Promise<void> {
  for (const a of recorded) {
    const arn = a["association ARN"];
    const live = await describe(aws, a);
    // A removal that already deleted one may run again; anything else needs the one recorded.
    if (live === null && !removal)
      throw new PodIdentityRefusal(a.name, arn, "association id", "EKS no longer holds it", removal);
    if (live !== null) checkFields(a, live, removal);
    await onlyOne(aws, a, removal);
  }
}

function checkFields(a: RecordedAssociation, live: z.infer<typeof Described>["association"], removal = false): void {
  const arn = a["association ARN"];
  const found: Record<Field, string> = {
    "association id": live.associationId,
    "association ARN": live.associationArn,
    cluster: live.clusterName,
    namespace: live.namespace,
    ServiceAccount: live.serviceAccount,
    role: live.roleArn,
    target: live.targetRoleArn ?? "",
  };
  for (const field of FIELDS)
    if (found[field] !== a[field])
      throw new PodIdentityRefusal(a.name, arn, field, `recorded ${a[field]}, found ${found[field]}`, removal);
  if (live.tags?.["wardensec:install"] !== undefined)
    throw new PodIdentityRefusal(a.name, arn, "tags", "it carries an ownership tag", removal);
}

async function onlyOne(aws: AwsCaller, a: RecordedAssociation, removal = false): Promise<void> {
  const arn = a["association ARN"];
  const others: string[] = [];
  let token: string | undefined;
  for (let page = 0; page < 10; page++) {
    const listed = await aws.call(
      "eks",
      "ListPodIdentityAssociations",
      {
        clusterName: a.cluster,
        namespace: a.namespace,
        serviceAccount: a.ServiceAccount,
        ...(token ? { nextToken: token } : {}),
      },
      Listed,
    );
    for (const x of listed.associations ?? [])
      if (x.associationId !== a["association id"]) others.push(x.associationArn);
    token = listed.nextToken ?? undefined;
    if (!token) break;
  }
  if (token)
    throw new PodIdentityRefusal(
      a.name,
      arn,
      "ServiceAccount",
      "the cluster's associations could not all be read",
      removal,
    );
  if (others.length > 0)
    throw new PodIdentityRefusal(
      a.name,
      arn,
      "ServiceAccount",
      `${others.join(", ")} also names ${a.namespace}/${a.ServiceAccount}`,
      removal,
    );
}

const digest = (value: string): string => createHash("sha256").update(value).digest("hex");

/** The recorded fields as the receipt's parameter map holds them, one entry per association and field. */
export function associationParameters(recorded: readonly RecordedAssociation[]): Record<string, string> {
  return Object.fromEntries(recorded.flatMap((a) => FIELDS.map((f) => [`${a.name} association ${f}`, a[f]])));
}

/** On resume: the receipt written when the associations were first read must name the same ones. */
export function sameAsRecorded(
  current: Readonly<Record<string, string>>,
  receipt: Readonly<Record<string, unknown>> | undefined,
): void {
  if (receipt === undefined) return;
  for (const a of POD_IDENTITY_LINKS)
    for (const f of FIELDS) {
      const key = `${a.name} association ${f}`;
      const was = receipt[key];
      const now = current[key];
      if (now === undefined) continue;
      if (!was || typeof was !== "object" || !("sha256" in was) || was.sha256 !== digest(now))
        throw new PodIdentityRefusal(
          a.name,
          current[`${a.name} association association ARN`] ?? "",
          f,
          "it is not the one recorded when setup first read it",
        );
    }
}

/** The sign-in stack's source with its associations read back and verified, for the approval's receipt. */
export async function signInWithAssociations<
  T extends { parameters: Readonly<Record<string, string>>; outputs: Readonly<Record<string, string>> },
>(aws: AwsCaller, source: T, scope: LinkScope): Promise<T> {
  if (source.parameters.Hosting !== "eks") return source;
  const recorded = recordedAssociations(source.outputs, source.parameters.ClusterName ?? "", scope);
  await verifyAssociations(aws, recorded);
  return { ...source, parameters: { ...source.parameters, ...associationParameters(recorded) } };
}

type Source = {
  readonly parameters: Readonly<Record<string, string>>;
  readonly outputs: Readonly<Record<string, string>>;
};

/**
 * The readback of the administrator's sign-in stack after A02: the base's pool, client and hostname, the gate's
 * hosting and cluster, and on EKS both associations as EKS holds them, added to the stack's receipt.
 */
export async function signInReadback<T extends Source>(
  aws: AwsCaller,
  scope: LinkScope,
  base: Source | undefined,
  signIn: T | undefined,
  gate: Source | undefined,
): Promise<T> {
  for (const name of ["InstallId", "EdgeClientId", "EdgeDomain", "EdgeUserPoolId"]) {
    const value = base?.outputs[name];
    if (value === undefined || signIn?.parameters[name] !== value)
      throw new Error(`${SIGN_IN_STACK}: ${name} does not match ${STACK_NAMES.base} ${name}`);
  }
  if (signIn === undefined || signIn.parameters.ConsoleHostname !== base?.parameters.ConsoleHostname)
    throw new Error(`${SIGN_IN_STACK}: ConsoleHostname does not match ${STACK_NAMES.base} ConsoleHostname`);
  const expected = signInHosting(gate?.parameters.Hosting ?? "eks", gate?.parameters.ClusterName);
  for (const name of ["Hosting", "ClusterName"])
    if ((signIn.parameters[name] ?? "") !== (expected[name] ?? (name === "Hosting" ? "ecs" : "")))
      throw new Error(`${SIGN_IN_STACK}: ${name} does not match ${STACK_NAMES.gate} ${name}`);
  return await signInWithAssociations(aws, signIn, scope);
}

/** Whether wardensec-base-sign-in is settled for this install's hosting, cluster and association outputs. */
export function signInSettled(
  d: { readonly StackStatus?: string; readonly RoleARN?: string; readonly StackId?: string } | null,
  values: ReadonlyMap<string, Readonly<Record<string, string>>>,
  outputs: ReadonlyMap<string, Readonly<Record<string, string>>>,
): boolean {
  const status = d?.StackStatus ?? "";
  const own = values.get(SIGN_IN_STACK) ?? {};
  const out = outputs.get(SIGN_IN_STACK) ?? {};
  const base = values.get(STACK_NAMES.base) ?? {};
  const pins = outputs.get(STACK_NAMES.base) ?? {};
  const gate = values.get(STACK_NAMES.gate) ?? {};
  if (
    !["CREATE_COMPLETE", "UPDATE_COMPLETE"].includes(status) ||
    d?.RoleARN !== undefined ||
    !/^[a-z2-7]{8}$/.test(own.InstallId ?? "") ||
    own.InstallId !== base.InstallId ||
    own.ConsoleHostname !== base.ConsoleHostname ||
    !["EdgeClientId", "EdgeUserPoolId", "EdgeDomain"].every((k) => !!pins[k] && own[k] === pins[k]) ||
    !out.EdgeWebAclArn
  )
    return false;
  const ecs = base.Hosting === "ecs" && (gate.Hosting === undefined || gate.Hosting === "ecs");
  if (ecs) return (own.Hosting ?? "ecs") === "ecs" && (own.ClusterName ?? "") === "";
  const cluster = gate.ClusterName ?? "";
  if (own.Hosting !== "eks" || !own.ClusterName || (cluster !== "" && own.ClusterName !== cluster)) return false;
  const [, partition, , region, account] = (d?.StackId ?? "").split(":");
  if (!partition || !region || !account) return false;
  try {
    recordedAssociations(out, own.ClusterName, { partition, region, account });
    return true;
  } catch {
    return false;
  }
}

/** A02's check of the sign-in stack it created or found: its parameters, its firewall and, on EKS, both associations. */
export async function signInRefusal(
  aws: AwsCaller,
  signIn: Source,
  parameters: Readonly<Record<string, string>>,
  scope: LinkScope,
): Promise<string | null> {
  const acl = signIn.outputs.EdgeWebAclArn ?? "";
  if (
    !Object.entries(parameters).every(([k, v]) => signIn.parameters[k] === v) ||
    !acl.startsWith(`arn:aws:wafv2:${scope.region}:${scope.account}:regional/webacl/wardensec-edge/`) ||
    !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(acl.split("/").at(-1) ?? "")
  )
    return "The administrator sign-in stack did not identify the approved pool, client and firewall.";
  if (parameters.Hosting !== "eks") return null;
  try {
    await verifyAssociations(aws, recordedAssociations(signIn.outputs, parameters.ClusterName ?? "", scope));
    return null;
  } catch (error) {
    if (error instanceof PodIdentityRefusal) return error.message;
    if (error instanceof AwsCallError)
      return `The Pod Identity associations the administrator created could not be read: ${error.service}:${error.action} failed (${error.code}).`;
    throw error;
  }
}
