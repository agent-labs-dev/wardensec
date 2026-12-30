import { LANES } from "../authority/kernel/policykeys/model-target.js";
import { SBOM_WRITE_SCOPE } from "../model/sbom-words.js";
import { templateModelLaneRoleName } from "../model/scanner-route.js";
import { ROLE_FACTS } from "./role-facts.generated.js";
import { DEPLOY_WINDOW_PARTS } from "./who-can-change.js";

// Every identity the release declares, one row each: who uses it, what it reads, what it writes, what it never
// does.

export type IdentityKind = "aws" | "k8s";

/**
 * Where the identity comes from: a released template or the chart, a role a person names at install, or a role the
 * estate already holds that Warden trusts and watches but never makes.
 */
export type IdentitySource = "release" | "named_at_install" | "estate";

export interface IdentityRow {
  /** The identities this row speaks for: IAM role names, or `k8s:<ServiceAccount>`. */
  readonly names: readonly string[];
  readonly kind: IdentityKind;
  readonly source: IdentitySource;
  /** Only while Defend is on. */
  readonly defend: boolean;
  readonly who: string;
  readonly read: string;
  /** "Nothing" exactly when the role may only read (held against the goldens). */
  readonly write: string;
  readonly never: string;
}

export const WRITES_NOTHING = "Nothing";

/**
 * The resource types whose install-tag pins on Wardensec-Deploy bound the verbs, not the resources: a deploy can tag
 * any resource of them into Warden's scope, so the deploy window bounds them rather than the tag.
 * tools/deploy-pins.test.ts holds this list to the one tools/deploy-policy.ts derives from the AWS schemas.
 */
// The EKS three since their create-time tag write dropped the stack tag EKS omits from aws:RequestTag.
export const DEPLOY_TAG_BYPASSABLE: readonly string[] = Object.freeze([
  "EKS access entries",
  "EKS add-ons",
  "EKS node groups",
]);

/** What the deploy role's network, key, cluster, front-door and DNS writes may reach beyond this install's own. */
export const DEPLOY_STAYS_WIDER =
  "Embedded EKS uses the approved VPC, cluster security group, subnet and route-table IDs, the node image, and the role named for a break-glass access entry";

/** The tenant resources the ECS deploy window can still reach. */
export const DEPLOY_STAYS_WIDER_ECS =
  "Fargate uses the administrator-created VPC and approved public hosted zone. The deploy role can tag ACM certificates and Cloud Map resources into scope.";

const F = ROLE_FACTS;
const and = (xs: readonly string[]): string =>
  xs.length <= 1 ? (xs[0] ?? "") : `${xs.slice(0, -1).join(", ")} and ${xs.at(-1) as string}`;
const ecsReads: readonly string[] = F.deploy.ecs.unconditioned_reads;
const eksOnlyReads = F.deploy.eks.unconditioned_reads.filter((a) => !ecsReads.includes(a));
const defendPasses = F.deploy.ecs.passes.filter((r) => r.startsWith("Wardensec-Defend-"));
/** The ECS tasks that run as Warden's read role besides the scan task, which the row names in words. */
const ecsTasksBesideScan = F.hub_readonly.ecs_tasks.filter((t) => t !== "wardensec-scanner");

/** The deploy role's reads while a window is open, from its policies' unconditioned statements (role-facts). */
export const DEPLOY_UNCONDITIONED_READS = `While a window is open, ${ecsReads.length} read actions on any resource of the account, with no condition: ${and(ecsReads)}${eksOnlyReads.length === 0 ? "" : `; on EKS also ${and(eksOnlyReads)}`}. Among them, cognito-idp:DescribeUserPoolClient answers with a user pool client's secret and ecs:DescribeTaskDefinition with a task's environment values. Otherwise what CloudFormation reads back about the resources it builds, and its own function code`;

/** What the deploy role's boundary leaves it: every action, less these denies (role-facts). */
export const DEPLOY_BOUNDARY_DENIES = `Its boundary, ${F.deploy_boundary.name}, allows every action and denies only these: ${F.deploy_boundary.denies.join("; ")}`;

const row = (
  names: readonly string[],
  who: string,
  read: string,
  write: string,
  never: string,
  o: { kind?: IdentityKind; source?: IdentitySource; defend?: boolean } = {},
): IdentityRow =>
  Object.freeze({
    names: Object.freeze([...names]),
    kind: o.kind ?? "aws",
    source: o.source ?? "release",
    defend: o.defend ?? false,
    who,
    read,
    write,
    never,
  });

/**
 * Who uses Wardensec-Deploy, and when it holds a grant, in short: the full deploy window words stand once, under Who
 * can change Warden.
 */
export const EKS_TAGGING_DISCLOSURE =
  " EKS access entries, EKS add-ons and EKS node groups no other install has tagged can take the install tag, including ones owned by others, and those carrying it can be changed or removed. It holds no Pod Identity permission and cannot change the pod roles: the administrator creates the scanner's and the console's pod roles and associations, and only the administrator removes them";

const DEPLOY_WHO = `${DEPLOY_WINDOW_PARTS.lead} The applier applies signed changes after founding. The approved setup session applies the initial stacks before founding. Retirement uses the role for signed deletions of Warden stacks.`;

export const SBOM_KEY_DISCLOSURE =
  "Setup creates a billed KMS key only for SBOM export. Signed approval lets Inspector use it.";
export function sbomExportDisclosure(source: string, region: string, hub: string): string {
  return `Inspector SBOM exports from ${source} in ${region} can write to any bucket in ${hub} whose bucket and key policies admit Inspector. ${SBOM_WRITE_SCOPE}`;
}

export const MODEL_LANE_ROLES = Object.freeze(LANES.map(templateModelLaneRoleName));

/** The installer's reads of the whole account, by the AWS APIs its boundary allows on every resource. */
export const INSTALLER_ACCOUNT_READS =
  "Across the account: CloudFormation stacks, stack sets and change sets; log groups and log resource policies; load balancers, listeners, rules and target health; the caller's identity; EKS clusters, versions, add-ons and node groups; ECS clusters, services and tasks; EC2 networks, security groups, subnets, route tables, NAT gateways, endpoints, interfaces, instances, addresses, internet gateways, prefix lists, Regions, account attributes and the default EBS key; IAM roles, users, groups and policies; the organization, its roots, accounts, service access, delegated administrators and policies; Route 53 hosted zones and records; CloudTrail trails and event history; CloudWatch metric data; certificates; Lambda account settings; user pools and their users; SNS topics and subscriptions; and web ACLs";

/** What the install service's head reads beyond its own stores, by the AWS APIs it calls and the check that uses each. */
export const GATE_ACCOUNT_READS =
  "Account-wide, by API: the account's Regions (account:ListRegions), to place regional stacks; a cluster's endpoint and settings (eks:DescribeCluster), for the cluster checks; task definitions and the tasks of Warden's ECS cluster (ecs:DescribeTaskDefinition, ecs:ListTasks), for the ECS checks; every role and user and their simulated permissions (iam:ListRoles, iam:ListUsers, iam:SimulatePrincipalPolicy) and EC2 network interfaces, endpoints, subnets, instances, prefix lists, route tables and NAT gateways (ec2:Describe calls), to find who can reach and change the deployment; and load balancer target groups and attributes in its Region (elasticloadbalancing:DescribeTargetGroups, elasticloadbalancing:DescribeLoadBalancerAttributes), to read back the console's load balancer";

/** The ceiling four of the install service's roles share, and what it means for each. */
export const GATE_SHARED_BOUNDARY =
  "Its boundary, Wardensec-Boundary-Gate, is shared by the head, the executor, the cluster uninstall and the scheduler, so it admits the union of their duties; each role can do only what its own policy grants within it";

/** The secrets the cluster's secrets reader may read: exactly those its role's policy names in the hub template. */
export const SECRETS_READER_READS =
  "Three of Warden's secrets: the scanner's keys, the decoy identifiers and the push step's staged values";

export const IDENTITY_ROWS: readonly IdentityRow[] = Object.freeze([
  row(
    ["Wardensec-Hub-ReadOnly"],
    `The scanner and the console's reads, in Warden's account; on ECS the scan task and the ${and(ecsTasksBesideScan)} ${ecsTasksBesideScan.length === 1 ? "task run" : "tasks run"} as it`,
    `AWS configuration and activity: AWS's SecurityAudit and ViewOnlyAccess, and ${F.read_extras.name}'s ${F.read_extras.reads.length} extra reads: ${and(F.read_extras.reads)}. It denies ${and(F.hub_readonly.inline_denies)}. ListFunctions returns Lambda environment values; Warden drops them before anything is stored. CodeBuild BatchGetProjects returns build environment variable values and buildspec text, and ECS DescribeTasks returns container settings: Warden keeps only counts of variables by type and each container's image and digest. Every version of the signed records; with the flow-log sensor on, the flow-log bucket and its query results, only through Athena`,
    `Its own state, ledger and spool objects, written once; the notice topic; the live-event queue's messages, received and deleted. In all: ${and(F.read_extras.writes)}`,
    "Secret values, or any other object contents or data; any change to your resources; Bedrock directly",
  ),
  row(
    ["wardensec-pod-scanner", "wardensec-pod-console"],
    "Pod Identity, for the scanner's and the console's pods on embedded EKS; the administrator creates and removes them",
    "Nothing",
    WRITES_NOTHING,
    "Anything but becoming its own role: the scanner's pod role only Wardensec-Hub-ReadOnly and the console's only Wardensec-Console, each held there by its own boundary",
  ),
  row(
    ["Wardensec-Validate"],
    "The scanner's validation probe",
    "The account summary only",
    WRITES_NOTHING,
    "Anything else",
  ),
  row(
    ["Wardensec-Spoke-ReadOnly"],
    "The scanner, in each watched account",
    "As Warden's read role",
    `Nothing in a member account. In Warden's account it also attaches ${F.read_extras.name}, so there it may do what that policy allows: ${and(F.read_extras.writes)}`,
    "Any change in the account; secret values or data",
  ),
  row(
    ["Wardensec-Agent-Invoke"],
    "The agents, inside the scanner",
    "Nothing of yours",
    "Calls to the Bedrock models you allowed",
    "Anything else",
  ),
  row(
    MODEL_LANE_ROLES,
    "The scanner, using a separate role for each investigation lane's signed revision",
    "Nothing of yours",
    "Bedrock calls on the exact resources approved for that lane",
    "Run another lane's model, assume another role or change anything in your account",
  ),
  row(
    ["Wardensec-Trail-Forward"],
    "EventBridge, in each watched account",
    "Nothing",
    "Write events onto Warden's event bus",
    "Anything else",
  ),
  row(
    ["Wardensec-Console"],
    "The console pods",
    "Warden's records and the ledger",
    "Its drafts and run requests; it asks the ledger writer and the checks function",
    "Any AWS or Kubernetes write",
  ),
  row(
    ["Wardensec-Authority-Notary"],
    "The ledger writer function",
    "Signed records",
    "The ledger, after checking every signature",
    "Anything else",
  ),
  row(
    ["Wardensec-Checks"],
    "The console's Check buttons",
    "A fixed list of read-only checks and Bedrock's model lists",
    "Its claim objects",
    "Run a model or write anything else",
  ),
  row(
    ["Wardensec-Advisories-Fetch"],
    "The advisory fetch function",
    "The signed advisory feed, from wardensec.ai/feed only, and the release it verifies it with",
    "Verified feed files, in its own advisories bucket",
    "Anything else",
  ),
  row(
    ["Wardensec-Sbom-Export"],
    "The optional SBOM export, off unless approvers turn it on",
    "Inspector export status and sbom/report-state.json",
    `Exports to the advisories bucket, updates sbom/report-state.json and writes function logs. ${sbomExportDisclosure("the configured Inspector account", "the install Region", "Warden's account")}`,
    "Anything else",
  ),
  row(
    ["wardensec-secrets-reader"],
    "The External Secrets store in the cluster",
    `${SECRETS_READER_READS}, and nothing more`,
    WRITES_NOTHING,
    "Any other secret, the people key included",
  ),
  row(
    ["wardensec-signer"],
    "The signing page",
    "Only the verifier's heartbeat object, including during activation",
    "Its own log",
    "Everything else, by an explicit deny",
  ),
  row(
    ["Wardensec-Gate"],
    "The install service's head",
    `The release store and the ledger. ${GATE_ACCOUNT_READS}`,
    "Its own plans and their progress records, console sign-ins and pager notices. Sends signed deployment requests to the applier",
    `CloudFormation mutations or passing the deploy role. ${GATE_SHARED_BOUNDARY}`,
  ),
  row(
    ["Wardensec-Applier"],
    "The administrator's deployment function",
    "Signed ledger, protected release store and deployment state",
    "Approved changes via the specified deploy role and a retained record of outcomes. Its own function log in CloudWatch Logs",
    "Its stack, role, boundary, code, or protected artifacts",
  ),
  row(
    ["Wardensec-Applier-Read"],
    "The administrator's deployment function",
    "Signed archives and their original versions, signing jobs and pager subscriptions",
    "Nothing",
    "Change a stack or write an object",
  ),
  row(
    ["Wardensec-Applier-Fuse"],
    "The administrator's deploy deadline clock",
    "Deploy deadline policy and its versions",
    "Adds and prunes deny-only deadlines on that policy. Its own function log in CloudWatch Logs",
    "Attach policies, restore older defaults, change other policies or stacks",
  ),
  row(
    ["Wardensec-BootstrapDeployment"],
    "The account administrator's setup session, before founding and within the approved AWS time window",
    "The pinned template version in the protected store",
    "Apply one named initial stack from the approved plan through CloudFormation",
    "Use a template outside the protected store or pass another role",
  ),
  row(
    ["IAM"],
    "Install reader /wardensec/IAM with /wardensec/InventoryRead and /wardensec/InventoryBoundary",
    "IAM users, roles and simulated permissions, EC2 networks, Defend confirmation and pager subscriptions",
    WRITES_NOTHING,
    "Change any resource or assume another role",
  ),
  row(
    ["Wardensec-Gate-Kube"],
    "The install service's executor, in the cluster's network",
    "The plans the install service wrote and the release they name",
    "A server-side apply of a gate-written plan in Warden's namespace",
    `Any object the plan does not hold; anything another delivery owns. ${GATE_SHARED_BOUNDARY}`,
  ),
  row(
    ["Wardensec-Gate-Retire", "Wardensec-Gate-Retire-Kube"],
    "The uninstall",
    "The signed decommission and the inventory",
    "Delete Warden's own stacks and objects, only under an effective, unexpired signed decommission",
    `The base stack or the install service itself; anything not Warden's. Wardensec-Gate-Retire has its own boundary, Wardensec-Boundary-Gate-Retire. For Wardensec-Gate-Retire-Kube: ${GATE_SHARED_BOUNDARY.charAt(0).toLowerCase()}${GATE_SHARED_BOUNDARY.slice(1)}`,
  ),
  row(
    ["Wardensec-Gate-Scheduler"],
    "The schedule of the install service's hourly install check",
    "Nothing",
    "Invoke the install service's head",
    `Anything else. ${GATE_SHARED_BOUNDARY}`,
  ),
  row(
    ["Wardensec-Deploy", "Wardensec-DeployV2"],
    DEPLOY_WHO,
    DEPLOY_UNCONDITIONED_READS,
    `Only the calls the released templates' resources need, generated from them. It may pass ${and(defendPasses)} whether or not Defend is on: IAM on Warden's own roles and policies (a role with no boundary takes only the AWS policies its template names); function, log group, rule, topic, queue and schedule writes on Warden's names; bucket and secret calls on Warden's own; key material only through Secrets Manager; passing only the roles the templates name. Network, key, cluster, load balancer, sign-in and firewall writes only on resources that carry this install's tag or a wardensec- name, and DNS records only on the console's and signing page's own names. ${DEPLOY_STAYS_WIDER}.${EKS_TAGGING_DISCLOSURE}`,
    `${DEPLOY_BOUNDARY_DENIES}. So: a Warden role without a Warden boundary, or under its own; any other role, policy, bucket, secret, function, log group, rule, topic, queue or schedule; a network, key, cluster, front-door or firewall write on a resource with neither this install's tag nor a wardensec- name, beyond those named; a change or removal of a resource's wardensec:install tag`,
  ),
  row(
    ["AWSCloudFormationStackSetAdministrationRole"],
    "CloudFormation StackSets, in Warden's account when Warden watches an organization; trusted like Wardensec-Deploy",
    "Nothing of Warden's",
    "Becomes AWSCloudFormationStackSetExecutionRole in every member account, a role Defend's containment policy exempts. Whoever may drive Warden's self-managed StackSets, or change or assume this role, changes what runs as AWSCloudFormationStackSetExecutionRole in every member account; each such change by anyone but the install service and CloudFormation pages; every StackSet call AWS accepts in Warden's account pages, a customer's own StackSets there included. A Region your accounts do not enable has no forwarder, so a StackSet made or an assumption there is seen only once it acts in an enabled Region",
    "Warden never makes or assumes it",
    { source: "estate" },
  ),
  row(
    ["Wardensec-Ecs-Exec"],
    "ECS for wardensec-console and wardensec-egress. Limit iam:PassRole to approved callers",
    "Warden's image for ECS in any cluster in this account and Region",
    "Streams and events in Warden's ECS log groups",
    "Secrets, other images or logs, or changes to your resources",
  ),
  row(
    ["Wardensec-Ecs-Exec-Scanner"],
    "ECS for wardensec-scanner. Restrict iam:PassRole to protect the scanner and staged push secrets",
    "Warden's image, fingerprint keys and staged push values for tasks in any cluster in this account and Region",
    "Streams and events in Warden's ECS log groups",
    "Other secrets, images or logs, or changes to your resources",
  ),
  row(
    ["Wardensec-Ecs-Exec-Worker"],
    "ECS for wardensec-lane and wardensec-preview. Limit iam:PassRole to approved callers",
    "Warden's image and fingerprint keys for tasks in any cluster in this account and Region",
    "Streams and events in Warden's ECS log groups",
    "Staged push values, other secrets, images or logs, or changes to your resources",
  ),
  row(
    ["Wardensec-Ecs-Preview"],
    "The ECS rule preview worker",
    "Pinned config, install settings, preview requests and results, snapshots, events, lane receipts and the ledger head",
    "New preview results for this installation",
    "Reading secrets, assuming roles or writing other state",
  ),
  row(
    ["Wardensec-Ecs-Egress"],
    "The egress proxy task, only when Warden is hosted on ECS",
    "Runtime configuration and the latest approved webhook hosts in this installation's release store",
    WRITES_NOTHING,
    "Any other object, any secret, any change to your resources; only tasks in Warden's cluster may take it",
  ),
  row(
    ["Wardensec-Ecs-Schedule"],
    "EventBridge Scheduler, only when Warden is hosted on ECS, from Warden's one schedule group",
    "Nothing",
    "Starts the scan task, only that task and only in Warden's cluster, and tags the task it starts",
    "Starting any other task; passing any role but the scan task's two",
  ),
  row(
    ["Wardensec-MemberAdmin"],
    "CloudFormation in Warden's account",
    "The named member execution role",
    "Assumes that role for enrolled Defend stacks",
    "Change the member executor or session cutoff policy",
    { defend: true },
  ),
  row(
    ["Wardensec-MemberExec"],
    "CloudFormation in an enrolled member account",
    "The member Defend stack and its dependencies",
    "Maintains the member Defend resources within its administrator-owned boundary",
    "Edit its own boundary or the retained session cutoff policy",
    { defend: true },
  ),
  row(
    ["Wardensec-Installer"],
    "Named principals with MFA, for every setup command once the base is sealed",
    `Its boundary's reads. ${INSTALLER_ACCOUNT_READS}. For setup it reads the physical trail and EKS audit log groups with logs:DescribeLogGroups and checks your console endpoint. On Warden's resources it reads the release store, the ledger by version, the tags on Warden's read-only role that setup reads back to start Defend (${and(F.installer.hub_read_role_actions)}), and every version of the install service's four functions with its whole configuration, their environment (the owner's address, install ids, bucket names) included`,
    "Release store objects; invoke the install service; sign the release's zips with this install's profile into the signed-code bucket; termination protection on wardensec- stacks",
    "Change a stack directly; any other IAM write or tag key; write the ledger or the state bucket",
  ),
  row(
    ["Wardensec-Defend-Verifier"],
    "The verifier in a Defend deployment",
    "The signed records and the evidence each act cites",
    "Its own Defend records; one act's credentials into the act role",
    "Anything unsigned",
    { defend: true },
  ),
  row(
    ["Wardensec-Defend-Act", "Wardensec-Defend-K8s"],
    "The act, in each account Defend covers",
    "What each act checks first",
    "One signed, reversible act on one target, time-boxed",
    "Anything unsigned; anything destructive",
    { defend: true },
  ),
  row(
    ["Wardensec-Defend-FenceWriter"],
    "Defend's containment",
    "What it checks",
    "The containment writer's own records",
    "Anything else",
    { defend: true },
  ),
  row(
    ["wardensec-node"],
    "Warden's node group",
    "Nothing of yours",
    "What an EKS node needs: its network interfaces and pulling images",
    "Anything else",
  ),
  row(
    ["wardensec-iac-deploy"],
    "Your people who deploy Warden's own infrastructure code, only through your Identity Center",
    WRITES_NOTHING,
    WRITES_NOTHING,
    "Any sign-in outside your Identity Center",
  ),
  row(
    ["wardensec-analyst", "wardensec-operator"],
    "Your people using the configured sign-in method: the analyst and the secrets role",
    "Both read the installation stack configuration. The analyst also reads Warden's records",
    "The secrets role hands the ledger writer a record",
    "Direct writes to the signed records",
  ),
  row(
    ["wardensec-auditor"],
    "Auditors in the approved Identity Center permission sets or the named IAM user with MFA",
    "Signed records, run records, the run log group and CloudFormation descriptions of wardensec-base and wardensec-hub",
    WRITES_NOTHING,
    "Writes and secret values",
  ),
  row(
    ["wardensec-policy-check"],
    "One repository's one branch, through GitHub's token, when you name that repository",
    WRITES_NOTHING,
    WRITES_NOTHING,
    "Any other repository or branch",
  ),
  row(
    // The hub's AnalystRoleName and OperatorRoleName; the console says "secrets role" (keepers, not operators).
    ["Your analyst role", "Your secrets role"],
    "Your people, when you name an analyst role or a secrets role at install",
    "Analyst: Warden's records. Secrets role: the two secrets, with MFA",
    "Secrets role: hands the ledger writer a record",
    "Anything else",
    { source: "named_at_install" },
  ),
  row(
    ["k8s:wardensec"],
    "The scanner's pods",
    "Kubernetes objects through the reader role, never secrets or exec",
    "Through Warden's read role only",
    "Any Kubernetes write",
    { kind: "k8s" },
  ),
  row(
    ["k8s:wardensec-console"],
    "The console's pods",
    "Warden's own jobs and schedule",
    "Through the console's role only",
    "Any Kubernetes write",
    { kind: "k8s" },
  ),
  row(
    ["k8s:wardensec-egress"],
    "The egress pod, the only pod with an internet route",
    WRITES_NOTHING,
    WRITES_NOTHING,
    "Any Kubernetes or AWS call",
    { kind: "k8s" },
  ),
  row(
    ["k8s:wardensec-secrets-reader"],
    "The External Secrets store",
    `${SECRETS_READER_READS}, through its IAM role`,
    WRITES_NOTHING,
    "Any other secret",
    { kind: "k8s" },
  ),
  row(
    ["k8s:default"],
    "Nothing: the namespace's default account, with no token mounted",
    WRITES_NOTHING,
    WRITES_NOTHING,
    "Everything",
    { kind: "k8s" },
  ),
]);

/** The row that speaks for an identity, or null. */
export function identityRowFor(name: string): IdentityRow | null {
  const lane = LANES.find((l) => new RegExp(`^Wardensec-Model-${l}-[a-f0-9]{39}$`).test(name));
  const declared = lane === undefined ? name : templateModelLaneRoleName(lane);
  return IDENTITY_ROWS.find((r) => r.names.includes(declared)) ?? null;
}
