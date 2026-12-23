// Calls to a paged AWS operation that read the first page and stop, each with why the first page is the whole answer
// here. tools/paging-calls.test.ts holds every call in src to this list or to a loop that reads every page
// (callAllPages, callAllListed, collectPages, a loop on `.next`): a call that is on neither fails the test.
//
// An entry covers every first-page call of its operation in its file, and the test checks it for four things: it still
// covers a call, the reason and the bound are written out, no covered call reads every page now, and, where `inputs`
// is given, every covered call's input names one of them, so the bound is in the call and not in the caller's hope.

export interface PagingAllow {
  readonly file: string;
  /** `<service>:<Operation>` for the install's door, `client:<method>` for a typed client, `s3:<method>` for S3. */
  readonly op: string;
  /** Why a first page is the whole answer here. */
  readonly reason: string;
  /** The limit that bounds it, with where the limit is documented. */
  readonly bound: string;
  /**
   * At least one of these is in every covered call's input: a property of the input object for the install's door (or
   * `Property=literal` for one set to a literal), a property of the first-argument object or `arg0` (a first argument
   * that is not null) for a typed client.
   */
  readonly inputs?: readonly string[];
}

type Group = Omit<PagingAllow, "file">;
const each = (files: readonly string[], g: Group): PagingAllow[] => files.map((file) => ({ file, ...g }));

// ---- reads of one named thing ----------------------------------------------------------------------------------------

const ONE_STACK_BY_NAME: Group = {
  op: "cloudformation:DescribeStacks",
  reason:
    "reads one stack by its name, to learn its status, parameters or outputs; a name selects at most one stack, so no second page exists",
  bound:
    "DescribeStacks with StackName answers that stack alone (API reference: StackName, 'the name or the unique stack ID')",
  inputs: ["StackName"],
};
const ONE_STACK_BY_NAME_TYPED: Group = {
  op: "client:describeStacks",
  reason:
    "reads one stack by its name, to learn its status, parameters or outputs; a name selects at most one stack, so no second page exists",
  bound: "DescribeStacks with a stack name answers that stack alone; the awslite client refuses a null name here",
  inputs: ["arg0"],
};
const ONE_VPC_OR_SUBNET: Group = {
  op: "ec2:DescribeVpcs",
  reason:
    "reads VPCs by the ids the stack or the cluster named; an id selects one VPC, so the answer holds those ids and no more",
  bound:
    "DescribeVpcs with VpcIds answers at most the ids given (a cluster names one VPC); EC2 takes MaxResults and ids exclusively",
  inputs: ["VpcIds"],
};
const SUBNETS_BY_ID: Group = {
  op: "ec2:DescribeSubnets",
  reason: "reads the subnets a cluster or a node group names by id; the answer holds those subnets and no more",
  bound:
    "DescribeSubnets with SubnetIds answers at most the ids given (an EKS cluster names at most sixteen); EC2 takes MaxResults and ids exclusively",
  inputs: ["SubnetIds"],
};
const ONE_ACTION_ONE_RESULT: Group = {
  op: "iam:SimulatePrincipalPolicy",
  reason:
    "asks IAM's simulator about one action, so it answers one evaluation result per resource named; the question is a yes or no",
  bound:
    "a simulation answers one result per action and resource asked (a hundred to a page); one action on one resource is one result",
  inputs: ["ActionNames"],
};

export const PAGING_ALLOW: readonly PagingAllow[] = [
  // DescribeStacks, a stack by its name.
  ...each(
    [
      "src/install/estate.ts",
      "src/install/stack-removal.ts",
      "src/setup/a06c.ts",
      "src/setup/door.ts",
      "src/setup/doors.ts",
      "src/setup/edge-door.ts",
      "src/setup/execute.ts",
      "src/setup/gate-client.ts",
      "src/setup/install-id.ts",
      "src/setup/operator-roles.ts",
      "src/setup/org/admin-door.ts",
      "src/setup/preflight.ts",
      "src/setup/release.ts",
      "src/setup/resolve.ts",
      "src/setup/stack-reads.ts",
      "src/setup/verify.ts",
      "src/setup/walk.ts",
      "src/setup/watch.ts",
    ],
    ONE_STACK_BY_NAME,
  ),
  ...each(
    [
      "src/applier/handler.ts",
      "src/applier/rollback.ts",
      "src/applier/starting-state.ts",
      "src/checks/aws.ts",
      "src/console/authority/channel-deployment.ts",
      "src/gate/apply/cfn-port.ts",
      "src/gate/apply/create-receipt.ts",
      "src/gate/original-create-evidence.ts",
      "src/gate/head-wiring.ts",
      "src/gate/recover/aws.ts",
      "src/gate/retire/wiring.ts",
      "src/gate/stack-outputs.ts",
      "src/gate/value-reads.ts",
      "src/gate/window-port.ts",
      "src/run/agents/ports.ts",
      "src/run/s3-path-check.ts",
      "src/proof/drill/aws.ts",
      "src/setup/bootstrap/deployment.ts",
    ],
    ONE_STACK_BY_NAME_TYPED,
  ),

  {
    file: "src/setup/dispatch.ts",
    op: "s3:ListObjectsV2",
    reason:
      "Checks whether the upgrade has a review object under its release digest prefix before offering a new review.",
    bound: "MaxKeys is one because existence of a review is the only question.",
    inputs: ["Prefix", "MaxKeys=1"],
  },

  // DescribeStackEvents, the newest event.
  {
    file: "src/gate/head-wiring.ts",
    op: "client:describeStackEvents",
    reason:
      "after the readback's hub update failed, reads the newest events for the hub role's UPDATE_FAILED reason; events answer newest first",
    bound: "the update that just failed is the newest operation, so its failed event is on the first page",
    inputs: ["arg0"],
  },
  {
    file: "src/gate/window-port.ts",
    op: "client:describeStackEvents",
    reason:
      "stackOperation reads only the newest event's request token and reports an empty first page with a next token as unread",
    bound: "CloudFormation DescribeStackEvents returns newest first, so only the first event of one stack is needed",
    inputs: ["arg0"],
  },
  {
    file: "src/install/checks/r06-hub.ts",
    op: "cloudformation:DescribeStackEvents",
    reason:
      "names the cause of a failure the row has already found, from the newest events; with none found the row still says problem, so a cut history costs a sentence and decides nothing",
    bound: "the first page of a newest-first listing: the hundred newest events of one stack",
    inputs: ["StackName"],
  },

  // The change set's first page is read for its status; its changes are read page by page by allChangeRows.
  {
    file: "src/setup/execute.ts",
    op: "cloudformation:DescribeChangeSet",
    reason:
      "waits for the change set to leave CREATE_PENDING and reads its status; the changes on the pages after the first are read by allChangeRows, which follows NextToken to the end or refuses the act",
    bound: "allChangeRows reads every page up to MAX_CHANGE_SET_PAGES and stops the act past it (changes_unread)",
    inputs: ["ChangeSetName"],
  },

  {
    file: "src/setup/uninstall/retire-release-store.ts",
    op: "cloudformation:DescribeChangeSet",
    reason:
      "checks each release preview page for unidentified changes before readChangeSet reads its rows and follows its NextToken",
    bound: "readChangeSet follows the cursor for up to MAX_CHANGE_SET_PAGES and refuses an incomplete preview",
    inputs: ["ChangeSetName"],
  },

  {
    file: "src/setup/bootstrap/index.ts",
    op: "cloudformation:DescribeChangeSet",
    reason: "Finds only the ID of the previously submitted administrator change set on the exact stack.",
    bound: "readChangeSet subsequently checks every change before the administrator session executes it.",
    inputs: ["StackName", "ChangeSetName"],
  },

  // A lost create reply is settled from the change set's own identity fields, which the first page always carries;
  // the change rows after them are read in full by the door's own paged reader before anything executes.
  ...each(
    [
      "src/setup/a06c.ts",
      "src/setup/bootstrap/base-update.ts",
      "src/setup/bootstrap/door.ts",
      "src/setup/doors.ts",
      "src/setup/bootstrap/gate-code.ts",
      "src/setup/edge-door.ts",
      "src/setup/execute-recovery.ts",
      "src/setup/org/admin-door.ts",
    ],
    {
      op: "cloudformation:DescribeChangeSet",
      reason:
        "settles a lost change-set reply from the change set's name, id, stack id and execution status alone; those identity fields are on the first page and the change rows are never read here",
      bound: "one named change set on one named stack: its identity fields answer with the first page",
      inputs: ["ChangeSetName"],
    },
  ),

  {
    file: "src/setup/org/admin-door.ts",
    op: "cloudformation:DescribeStackEvents",
    reason:
      "settles a lost ExecuteChangeSet reply from the newest stack event's own request token; events answer newest first, so the operation just started is the first event",
    bound: "the first page of a newest-first listing: only its first event is read",
    inputs: ["StackName"],
  },

  {
    file: "src/applier/handler.ts",
    op: "client:describeStackEvents",
    reason: "After a lost preparation response, reads only the newest events of the exact immutable Defend stack.",
    bound: "The original CREATE_COMPLETE with the recorded client token must be present in the first page.",
    inputs: ["arg0"],
  },

  // The one resource of a stack by its logical id.
  ...each(["src/setup/stack-reads.ts"], {
    op: "cloudformation:DescribeStackResources",
    reason:
      "asks for one resource of a stack by its logical id; DescribeStackResources has no next page and answers a stack's first hundred resources only, so it is never asked for a stack's resources whole",
    bound: "with LogicalResourceId the answer is that one resource, wherever it sits among the stack's 208",
    inputs: ["LogicalResourceId"],
  }),

  // EC2 reads by the ids named.
  ...each(
    ["src/install/checks/r11-deploy.ts", "src/install/checks/r11-ecs.ts", "src/launch/address.ts"],
    ONE_VPC_OR_SUBNET,
  ),
  ...each(["src/install/checks/r09-cluster.ts", "src/setup/resolve-defend.ts", "src/setup/resolve.ts"], SUBNETS_BY_ID),
  {
    file: "src/launch/address.ts",
    op: "ec2:DescribeNatGateways",
    reason: "reads the NAT gateways a route names by id; the answer holds those gateways and no more",
    bound:
      "DescribeNatGateways with NatGatewayIds answers at most the ids given; EC2 takes MaxResults and ids exclusively",
    inputs: ["NatGatewayIds"],
  },
  {
    file: "src/launch/address.ts",
    op: "ec2:DescribeInternetGateways",
    reason: "reads the internet gateway attached to one VPC",
    bound: "a VPC has at most one internet gateway attached (VPC quotas: internet gateways per VPC is one)",
    inputs: ["Filters"],
  },
  {
    file: "src/setup/s3-path.ts",
    op: "ec2:DescribeInstances",
    reason: "reads the tags of instances by id, a hundred ids a call",
    bound:
      "DescribeInstances with InstanceIds answers at most the ids given (BATCH = 100); EC2 takes MaxResults and ids exclusively",
    inputs: ["InstanceIds"],
  },
  {
    file: "src/run/tick-describe.ts",
    op: "client:describeInstances",
    reason: "asks whether one instance named by id still exists",
    bound: "an instance id selects at most one instance",
    inputs: ["arg0"],
  },
  {
    file: "src/run/tick-describe.ts",
    op: "client:describeSecurityGroups",
    reason: "asks whether one security group named by id still exists",
    bound: "a security group id selects at most one group",
    inputs: ["ids"],
  },
  {
    file: "src/verifier/hands/ec2.ts",
    op: "client:describeInstances",
    reason: "reads the one instance a hand acts on, by its id",
    bound: "an instance id selects at most one instance",
    inputs: ["arg0"],
  },
  {
    file: "src/verifier/hands/ec2.ts",
    op: "client:describeNetworkInterfaces",
    reason: "reads the one interface a hand is isolating, by its id",
    bound: "an interface id selects at most one interface",
    inputs: ["ids"],
  },

  // IAM's simulator, one action.
  ...each(
    ["src/install/checks/r09-cluster.ts", "src/setup/embers/index.ts", "src/setup/org/door.ts"],
    ONE_ACTION_ONE_RESULT,
  ),
  {
    file: "src/proof/simulate-aws.ts",
    op: "iam:SimulateCustomPolicy",
    reason: "puts one question to IAM's simulator for the Proof run, and its schema accepts exactly one result",
    bound:
      "the output schema is EvaluationResults.length(1): an answer with more than one result is refused as malformed",
  },
  {
    file: "src/setup/a17-walk.ts",
    op: "iam:ListRoleTags",
    reason:
      "reads the tags of the hub's read-only role for A17's readback; an answer marked IsTruncated is refused (RangeError), never read as the whole",
    bound: "IAM allows at most 50 tags on a role, below a page of 100, and a truncated answer throws",
    inputs: ["RoleName"],
  },

  // Organizations: what the organization has one of.
  {
    file: "src/install/checks/r08-org.ts",
    op: "organizations:ListRoots",
    reason: "reads the organization's root, to see which policy types are enabled on it",
    bound: "an organization has exactly one root (Organizations quotas: one root)",
  },
  {
    file: "src/setup/preflight.ts",
    op: "organizations:ListRoots",
    reason: "reads the organization's root, to see which policy types are enabled on it",
    bound: "an organization has exactly one root (Organizations quotas: one root)",
  },
  {
    file: "src/install/checks/r08-org.ts",
    op: "organizations:ListPoliciesForTarget",
    reason: "reads the policies of one type attached to one target (the root, a unit or an account)",
    bound:
      "at most five service control policies, and five resource control policies, attach to a target (Organizations quotas)",
    inputs: ["TargetId"],
  },
  {
    file: "src/setup/preflight.ts",
    op: "organizations:ListDelegatedAdministrators",
    reason:
      "reads the delegated administrators of one service principal (StackSets), to see whether this account is one",
    bound: "a service principal has at most a few delegated administrators (StackSets allows at most five)",
    inputs: ["ServicePrincipal"],
  },

  // EKS: one association per service account.
  {
    file: "src/install/checks/r06-hub.ts",
    op: "eks:ListPodIdentityAssociations",
    reason:
      "reads the Pod Identity association of one service account (namespace and name given), to see that it exists",
    bound: "a service account has at most one Pod Identity association (EKS: one IAM role per service account)",
  },

  // The edge's own load balancer.
  {
    file: "src/install/context.ts",
    op: "elasticloadbalancing:DescribeListeners",
    reason: "reads the listeners of Warden's own console endpoint load balancer, which the edge stack made with two",
    bound:
      "an Application Load Balancer has at most 50 listeners (Elastic Load Balancing quotas), below the call's page",
    inputs: ["LoadBalancerArn"],
  },
  {
    file: "src/install/context.ts",
    op: "elasticloadbalancing:DescribeRules",
    reason: "reads the rules of Warden's own HTTPS listener, which the edge stack made with a handful",
    bound: "a listener has at most 100 rules by default (Elastic Load Balancing quotas), below the call's page",
    inputs: ["ListenerArn"],
  },

  // Samples and measurements that are bounded by what they ask for.
  {
    file: "src/install/context.ts",
    op: "cloudtrail:LookupEvents",
    reason:
      "reads a sample of the newest CloudTrail events for one attribute, to show the person what happened lately; it is not a census and says 'up to 50'",
    bound:
      "MaxResults is TRAIL_PAGE (50), the API's own maximum for LookupEvents, and the caller reads that many at most",
    inputs: ["MaxResults"],
  },
  {
    file: "src/install/context.ts",
    op: "cloudwatch:GetMetricData",
    reason: "reads two run counters over the last 48 hours at one-minute periods",
    bound: "2 queries x 2,880 points = 5,760 data points, under the 100,800 GetMetricData returns before it pages",
    inputs: ["MetricDataQueries"],
  },
  {
    file: "src/install/estate.ts",
    op: "cloudwatch:GetMetricData",
    reason: "reads the trail bucket's size at a daily period over the days the estate screen looks back",
    bound: "one query at a daily period: tens of points, under the 100,800 GetMetricData returns before it pages",
    inputs: ["MetricDataQueries"],
  },
  {
    file: "src/selfcheck/observe.ts",
    op: "client:getMetricData",
    reason: "reads the sizes of two buckets over the self-check's window",
    bound:
      "two queries over BUCKET_WINDOW_MS at a daily period: tens of points, under the 100,800 GetMetricData returns",
    inputs: ["queries"],
  },
  {
    file: "src/selfcheck/deadman.ts",
    op: "client:describeAlarms",
    reason:
      "reads the run's own dead-man alarm and the plane's other alarms, each asked for by its fixed name, for their configuration and state",
    bound:
      "AlarmNames lists the 17 names of the telemetry's closed alarm set: at most 17 alarms, under DescribeAlarms' default page of 50",
    inputs: ["alarmNames"],
  },
  {
    file: "src/notary/store.ts",
    op: "client:getLogEvents",
    reason: "reads the first event of one log stream, for the run ledger's first fact",
    bound: "limit 1 from the head of the stream: one event is the whole question",
    inputs: ["arg0"],
  },

  // Route 53 record-set reads bounded by exact name/type.
  {
    file: "src/launch/address.ts",
    op: "route53:ListResourceRecordSets",
    reason: "lists the records of a zone from one name, to find whether that name already holds a record",
    bound: "MaxItems 20 from StartRecordName: the records at that one name come first, and a name holds at most a few",
    inputs: ["MaxItems"],
  },

  {
    file: "src/setup/edge-alias.ts",
    op: "route53:ListResourceRecordSets",
    reason: "asks at the exact name and type to prove one simple alias or read the singleton apex SOA",
    bound: "the first two records reveal a duplicate alias and a zone has one apex SOA",
    inputs: ["StartRecordName", "StartRecordType", "MaxItems"],
  },

  {
    file: "src/runtime/ecs-boot.ts",
    op: "s3:listObjects",
    reason:
      "The gate writes inverse sequence keys in the webhook prefix. Only the first key is current. Reading past a revocation could restore a superseded grant.",
    bound: "One key under the gate's webhook prefix. A missing, malformed or unreadable head grants nothing.",
    inputs: ["maxKeys=1"],
  },

  // The newest page of a key's versions, by design; and the exact-key listings that refuse a truncated answer.
  {
    file: "src/verifier/store.ts",
    op: "s3:listObjectVersions",
    reason:
      "reads the head from the newest page of its versions only: a delete marker there is tamper, and one buried deeper is the full scan's to find",
    bound: "maxKeys 1000 from the newest, by design (see the comment above readHead); the full scan reads every page",
    inputs: ["prefix"],
  },
  {
    file: "src/setup/code-signing.ts",
    op: "s3:ListObjectVersions",
    reason:
      "reads the versions of one exact key the signing job just wrote, and refuses an answer marked IsTruncated (the caller returns unread)",
    bound: "MaxKeys 10 on one exact key, which holds exactly one version; a truncated answer is refused, not read",
    inputs: ["MaxKeys=10"],
  },
  {
    file: "src/install/uninstall-ports.ts",
    op: "route53:ListResourceRecordSets",
    reason:
      "asks only whether a hosted zone still exists: the records are not read, and the zone is gone when the call answers NoSuchHostedZone",
    bound: "MaxItems 1: the answer's content is discarded, so no later page could change the outcome",
    inputs: ["MaxItems"],
  },

  // The wrapper and the single-version paths.
  {
    file: "src/verifier/ports.ts",
    op: "client:listInstanceProfilesForRole",
    reason: "asks which instance profiles hold a role, to count its consumers; a second page is refused (unread)",
    bound: "a role is in at most one instance profile (IAM quotas), and the caller returns null if a next page exists",
    inputs: ["arg0"],
  },
];

// These adapter methods return the requested page to the caller that owns the pagination loop.
export const FORWARDED_PAGES = {
  "src/setup/uninstall/read-report.ts": ["s3:ListObjectsV2", "s3:ListObjectVersions", "iam:ListRoleTags"],
  "src/setup/uninstall-gate.ts": ["s3:ListObjectVersions", "iam:ListRoleTags"],
} as const;

/** Files that call the install's door with a computed service and operation, and pass whatever they are given on. */
export const DYNAMIC_DOOR_CALLS: readonly { file: string; reason: string }[] = [
  {
    file: "src/install/removal-evidence.ts",
    reason:
      "Checks the signed deadline before mutations and forwards reads through the uninstall caller, preserving each request and response.",
  },
  {
    file: "src/install/aws-call.ts",
    reason: "callAllPages hands the caller's service and operation to the door; its table names the paged operations",
  },
  {
    file: "src/install/aws.ts",
    reason: "the door's own regional wrapper hands the service and operation it is given to the door",
  },
  {
    file: "src/proof/reach-sim.ts",
    reason: "the Proof run's simulated reach hands its recorded service and operation to a fake door",
  },
  {
    file: "src/setup/org/door.ts",
    reason: "the organization door checks the action against its own allow list, then hands it to the door",
  },
  {
    file: "src/setup/preflight.ts",
    reason:
      "observeSourceReads records denials while forwarding the caller's service, operation, input, options and response unchanged.",
  },
];

/** Door operations that do not answer in parts, so the paged table need not name them. */
export const NOT_PAGED: Readonly<Record<string, string>> = {
  "ecr:ListTagsForResource": "Returns the tags of one repository ARN without a continuation token.",
  "route53:ListTagsForResource": "Returns the one tag set of the named hosted zone without a continuation token.",
  "acm:DescribeCertificate": "describes one certificate by its ARN",
  "acm:ListTagsForCertificate": "returns the full tag set of one certificate by its ARN without a continuation token",
  "cloudformation:DescribeStackResource": "describes one resource of a stack by its logical id",
  "cloudformation:DescribeStackInstance": "describes one specified account and Region instance of one StackSet",
  "cloudformation:DescribeStackSet": "describes one StackSet by its name",
  "cloudtrail:DescribeTrails": "answers every trail visible to the caller in one list; the API has no next page",
  "cognito-idp:DescribeUserPool": "describes one user pool by its id",
  "ec2:DescribeAccountAttributes": "answers the attributes named in the call; the API has no next page",
  "ec2:DescribeAddresses": "answers every Elastic IP of the Region in one list; the API has no next page",
  "ec2:DescribeSecurityGroupReferences":
    "returns the referencing VPCs for the supplied security group IDs without a continuation token",
  "ec2:DescribeRegions": "answers every Region enabled for the account in one list; the API has no next page",
  "eks:DescribeAddon": "describes one add-on by its name",
  "eks:DescribeCluster": "describes one cluster by its name",
  "eks:DescribeNodegroup": "describes one node group by its name",
  "eks:DescribePodIdentityAssociation": "describes one association by its cluster name and association ID",
  "wafv2:ListResourcesForWebACL":
    "WAF's API returns the full ResourceArns array without a continuation token (AWS API Reference, ListResourcesForWebACL).",
  "elasticloadbalancing:DescribeLoadBalancerAttributes":
    "answers the attributes of one load balancer by its ARN; the API has no next page",
  "elasticloadbalancing:DescribeTargetHealth": "answers the targets of one target group; the API has no next page",
  "organizations:DescribeOrganization": "describes the one organization",
  "organizations:DescribePolicy": "describes one policy by its id",
  "secretsmanager:DescribeSecret": "describes one secret by its id",
  "signer:DescribeSigningJob": "describes one signing job by its id",
};
