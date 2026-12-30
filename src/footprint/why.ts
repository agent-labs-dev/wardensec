// Why each resource exists, in one plain sentence. tools/footprint-why.test.ts fails the build when a template or chart
// object has no sentence, when a sentence outlives its resource, or when a sentence is not one plain sentence: a
// release cannot grow a resource without saying why.

const DEPLOY_POLICY_WHY = {
  DeployPolicy1: "Grants the deploy role the first share of the calls the released templates' resources need.",
  DeployPolicy2: "Grants the deploy role the second share of the calls the released templates' resources need.",
  DeployPolicy3: "Grants the deploy role the third share of the calls the released templates' resources need.",
  DeployPolicy4: "Grants the deploy role the fourth share of the calls the released templates' resources need.",
  DeployPolicy5: "Grants the deploy role the fifth share of the calls the released templates' resources need.",
  DeployPolicy6: "Grants the deploy role the sixth share of the calls the released templates' resources need.",
  DeployFusePolicy:
    "Denies the deploy role every call after a deploy window's deadline, even if nothing closes the window.",
  DeployPolicyDefend1:
    "Grants the deploy role the first share of Defend calls, attached only when Defend is installed.",
} as const;

const TEMPLATE_WHY = {
  address: {
    NothingToCreate: "Lets the stack exist when Route 53 already serves the name and nothing else is needed.",
  },
  base: {
    ModelLaneBoundary: "Caps each signed model lane role at invoking Bedrock.",
    GateMeasurementBoundary: "Limits the install service reader to IAM, EC2 network and subscription reads.",
    GateMeasurementRole: "Reads which users and roles can change the resources named at setup.",
    GateMeasurementPolicy:
      "Reads IAM deployment access, EC2 network facts and subscriptions on the two installation topics.",
    MemberAdminBoundary:
      "Caps the StackSet administration role at assuming this install's exact member execution role.",
    MemberStackSetAdministrator: "CloudFormation uses this role for the named member Defend StackSet.",

    FenceDenyPolicy: "Warden keeps its session cutoff policy while an IAM identity still uses it.",
    K8sBoundary: "Caps Defend's Kubernetes role at reaching the cluster API for its acts.",
    SbomReadPolicy: "Lets the scanner decrypt SBOM exports through S3 with the reserved key when export is enabled.",
    SecretsKeyAlias: "Names the secrets key so it can still be found after an uninstall.",
    SecretsKey: "Encrypts Warden's secrets with a key the install owns.",
    SbomKey: "A KMS key created only for SBOM export.",
    UserPool: "Holds the console's sign-in accounts, created by admins only and always with MFA.",
    UserPoolDomain: "Serves the console's sign-in pages.",
    UserPoolClient: "Lets the load balancer sign people in through the user pool.",
    PublicZone: "Keeps the public delegation for the product domain after removal.",
    LedgerKeyAlias: "Names the ledger key so it can still be found after an uninstall leaves it behind.",
    LedgerKey: "Encrypts the ledger and the state bucket with a key the install owns.",
    OwnVpc: "The private network Warden's ECS tasks run in, made for Warden alone so no other workload shares it.",
    TrailForwardBoundary: "Caps this account’s forward role at putting events on the trail bus.",
    SecretsReaderBoundary:
      "Lets the cluster secret reader fetch and decrypt only this install’s scanner and setup secrets.",
    NodeBoundary: "Limits the dedicated node role to its networking, cluster and image operations.",
    InstallerBoundary: "Caps every installer session at the install's own door, whatever is attached later.",
    InstallerRole: "The role a person assumes to install or upgrade Warden.",
    DeployBoundary: "Caps the deploy role at creating and changing Warden's own resources.",
    DeployRole: "The role CloudFormation uses to build and change every Warden stack.",
    IacDeployRole:
      "The deploy role people use for Warden's own infrastructure code, assumable only from your account's Identity Center.",
    AnalystRole:
      "The read-only analyst role the state bucket admits, assumable only from your account's Identity Center.",
    OperatorRole:
      "The operator role that may change the two secrets and hand the ledger writer a record, only from your account's Identity Center.",
    GitHubOidcProvider: "Lets the policy-check workflow's GitHub token be exchanged for the policy-check role.",
    PolicyCheckRole:
      "The role the policy check assumes from one repository's one branch, holding no permission itself.",
  },
  release: {
    ReleaseBucket: "Holds the signed public release files the install is built from.",
    ReleaseBucketPolicy: "Limits who may change the release store to the install's own deploy path.",
    ImageRepository: "Holds Warden's container image by digest, with tags that never move.",
    ChartRepository: "Holds Warden's Kubernetes install package by digest, with tags that never move.",
  },
  "release-foundation": {
    ReleaseBucket: "Holds the signed release and deployment record until all deployment stacks are removed.",
    ReleaseBucketPolicy: "Keeps deployment evidence immutable and controls the final removal drain.",
  },
  applier: {
    DeploymentArtifacts: "Holds verified deployment templates and archives under their digests.",
    DeploymentArtifactCustody: "Reserves artifact writes and custody for the administrator.",
    BootstrapDeployment: "Lets the administrator issue a short session for one approved initial stack.",
    BootstrapDeploymentBoundary: "Limits initial setup to approved stack operations and the protected templates.",
    ApplierFunction: "Applies approved stack changes and reports outcomes to the console.",
    ApplierRole: "Lets the applier read approval and release evidence and request changes.",
    ApplierBoundary: "Limits the applier to its approved deployment paths.",
    ApplierGrants: "Grants the applier its deployment actions under the boundary.",
    ApplierLogGroup: "Keeps the deployment function’s diagnostic logs for 30 days.",
    FuseClockLogGroup: "Keeps the deploy deadline function’s diagnostic logs for 30 days.",
    ApplierReadRole: "Lets the deployment function check signing evidence and pager subscriptions.",
    ApplierReadBoundary: "Limits those checks to signed archives, their sources, signing jobs and the pager.",
    ApplierReadGrants: "Grants the applier its evidence reads under the boundary.",
    ApplierArtifactPins: "Pins each stack to its own template path in the protected store.",
    ApplierJournal: "Retains one-use deployment claims and the applier’s per-request outcomes.",
    ApplierJournalCustody:
      "Limits claims to the applier and keeps custody of its deployment record for the administrator.",
    FuseClockBoundary: "Limits the fuse clock to versioning the hosting's single deploy-window fuse policy.",
    FuseClockRole: "Lets the fuse clock update only the hosting's deploy-window fuse deadline.",
    FuseClockFunction: "Sets deadlines on the deploy-window fuse policy.",
  },
  "base-sign-in": {
    LogsKey: "Encrypts the install service and DNS query log groups with an installation key.",
    AuditorRole: "Reads signed records and run history for independent verification.",
    ScannerPodBoundary: "Limits the scanner's pod role to becoming Warden's scanner role, and nothing else.",
    ConsolePodBoundary: "Limits the console's pod role to becoming the console role, and nothing else.",
    ScannerPodRole:
      "The role Pod Identity gives the scanner's pods, whose one permission is to become Warden's scanner role.",
    ConsolePodRole:
      "The role Pod Identity gives the console's pods, whose one permission is to become the console role.",
    ScannerPodIdentity:
      "Links the scanner's pods to their pod role and Warden's scanner role, created untagged by the administrator, who alone removes it.",
    ConsolePodIdentity:
      "Links the console's pods to their pod role and the console role, created untagged by the administrator, who alone removes it.",
    SignerBoundary: "Limits the signing function role to its log group, environment key and verifier heartbeat.",
    WebAcl: "The web firewall on the load balancer and the sign-in pages.",
    ManagedLoginBranding: "Styles the console's sign-in pages.",
  },
  boundaries: {
    DnsQueryLogGroup: "Receives the VPC's DNS query log for the exfiltration alarms.",
    DnsQueryLoggingConfig: "Defines where the VPC's DNS query log is written.",
    DnsQueryLoggingAssociation: "Records DNS queries from Warden's dedicated network for one day.",
    ConfirmKeyAlias: "Names the confirmation key.",
    ConfirmKey:
      "Produces the four words in Defend confirmation mail and stays pending deletion until the date shown in KMS after a creation rollback.",
    WebAclPoolAssociation: "Puts the web firewall in front of the sign-in pages.",
    WafLogGroup: "Receives the web firewall's request log.",
    WafLogging: "Sends the web firewall's decisions to its log group.",
    TrailBusDenyOtherWriters: "Refuses other local principals permission to send events to the Warden trail bus.",
    TrailBusPermission:
      "Admits the approved forwarders to the dedicated trail bus under one installation statement ID.",
    DeliveryPolicy: "Lets AWS deliver logs to the Warden firewall and DNS log groups.",
    TrailBus:
      "Receives every watched account's CloudTrail write events and each assumption of Warden's StackSets administration role, for the live events and the watchers.",
    TrailForwardRole: "Lets EventBridge carry Warden's account's own CloudTrail write events onto the trail bus.",
    RunsByStateQuery: "A saved Logs Insights query listing runs by their final state.",
    CoverageByRunQuery: "A saved Logs Insights query showing coverage run by run.",
    SelfCriticalNewQuery: "A saved Logs Insights query listing new critical findings about Warden.",
    NoticesQuery: "A saved Logs Insights query listing operations notices.",
    Boundary:
      "Caps everything Warden's read role can ever be granted, whatever is later attached; its stack reads reach Warden's stacks alone.",
    AgentInvokeBoundary: "Limits the optional model role to the models approved by the administrator.",
    NotaryBoundary: "Caps the ledger writer at writing signed records and nothing else.",
    ChecksBoundary: "Caps the checks function at reading, and at writing its own claim records and nothing else.",
    AdvisoriesBoundary: "Caps the fetch function at its own bucket, the release it verifies with, and its log.",
    SbomBoundary: "Caps the SBOM export function at starting and reading Inspector exports, and its log.",
    ConsoleBoundary: "Limits Console to its existing work and read-only deployment evidence.",
    GateBoundary: "Caps the install service, cluster helper and scheduler roles, whatever is attached later.",
    RetireBoundary:
      "Caps the retirement function’s role to its install’s removal operations and the reads that support them.",
    EcsBoundary: "Limits image pulls, task logs, secret injection, proxy configuration and scan starts on ECS.",
    VerifierBoundary: "Caps the verifier at exactly what its acts and checks need.",
    ActBoundary: "Caps Defend's act role at the small, reversible acts it is built for.",
    FenceWriterBoundary:
      "Limits the containment writer to attaching or detaching this installation’s session cutoff policy and recording its work.",
  },
  "base-deploy": {
    ...DEPLOY_POLICY_WHY,
    DeployPolicyDefend2:
      "Grants the deploy role the second share of Defend calls, attached only when Defend is installed.",
  },
  "base-deploy-ecs": {
    ...DEPLOY_POLICY_WHY,
    EcsPreviewBoundary:
      "Limits the preview worker to reading its pinned config, install settings, queued requests and history, and writing new preview results.",
  },
  cluster: {
    NodeRole: "A fresh, minimal identity for Warden's dedicated nodes.",
    NodeLaunchTemplate: "Sets the node metadata hop limit so pods cannot borrow the node's identity.",
    OidcProvider:
      "Lets the cluster's service accounts take AWS roles, and is kept on uninstall because others may rely on it.",
    NodeGroup: "Runs Warden's pods on their own node, in the subnets the check chose.",
    PodIdentityAgent: "Installs the Pod Identity agent so pods can take their AWS roles.",
    DefendAccessEntry: "Gives Defend's sessions named access to the cluster, so the audit log names each act.",
  },
  "defend-cluster": {
    DefendAccessEntry: "Gives Defend's sessions named access to the cluster, so the audit log names each act.",
  },
  defend: {
    DefendVpc: "The isolated network's own network, where only the Defend verifier runs.",
    PrivateSubnetA: "The verifier's first private subnet.",
    PrivateSubnetB: "The verifier's second private subnet, in another zone.",
    PublicSubnet: "Holds only the NAT gateway, with no addresses assigned on launch.",
    InternetGateway:
      "Provides the verifier's public IPv4 route on port 443 through NAT, with no private route to customer networks on ECS.",
    InternetGatewayAttachment: "Attaches the internet gateway to the isolated network.",
    NatAddress: "The one fixed address every Defend act leaves from, which the act guard checks.",
    NatGateway: "Sends the verifier's calls out from the isolated network's one fixed address.",
    PublicRouteTable: "Routes the NAT gateway's subnet to the internet gateway.",
    PublicDefaultRoute: "Sends the public subnet's traffic to the internet gateway.",
    PublicSubnetRoutes: "Attaches the public route table to the NAT gateway's subnet.",
    PrivateRouteTable: "Routes the verifier's subnets through the NAT gateway and the S3 gateway endpoint.",
    PrivateDefaultRoute: "Sends the verifier's outbound traffic through the NAT gateway.",
    PrivateSubnetARoutes: "Attaches the private route table to the first private subnet.",
    PrivateSubnetBRoutes: "Attaches the private route table to the second private subnet.",
    VerifierSecurityGroup: "Gives the verifier no inbound access and outbound HTTPS only.",
    StsEndpointSecurityGroup: "Admits only the verifier to the isolated network's STS endpoint.",
    StsEndpoint: "Lets the verifier reach STS privately, addressed by name so nothing reaches it by accident.",
    S3Endpoint: "Carries the isolated network's S3 requests to the state bucket without leaving AWS.",
    HubPeering: "Connects the isolated network to Warden's network so the verifier can reach the cluster's API.",
    ClusterRoute1: "Routes the isolated network to the first subnet holding the cluster's control plane.",
    ClusterRoute2: "Routes the isolated network to the second subnet holding the cluster's control plane.",
    ClusterRoute3: "Routes the isolated network to the third subnet holding the cluster's control plane.",
    ClusterRoute4: "Routes the isolated network to the fourth subnet holding the cluster's control plane.",
    ReturnRoute1: "Lets the cluster's replies reach the isolated network through Warden's first route table.",
    ReturnRoute2: "Lets the cluster's replies reach the isolated network through Warden's second route table.",
    ReturnRoute3: "Lets the cluster's replies reach the isolated network through Warden's third route table.",
    ReturnRoute4: "Lets the cluster's replies reach the isolated network through Warden's fourth route table.",
    VerifierRole: "The verifier's identity, trusted by Lambda for this one function only.",
    ConfirmTopic: "Mails each approver the words that confirm a Defend act.",
    ConfirmTopicPolicy: "Lets only the verifier publish confirmation mail.",
    VerifierLogGroup: "Receives the verifier's own log.",
    LedgerDefendLogGroup: "Receives the echo of the undo ledger and the verifier's tick, one entry per line.",
    VerifierFunction: "The verifier applies, checks and undoes Defend's acts from inside the isolated network.",
    VerifierVersion: "Pins the verifier to the adopted release's code, published only when its digest matches.",
    VerifierAlias: "The one name every wake source calls the pinned verifier by.",
    InvokeByStateBucket: "Lets a new object in the state bucket wake the verifier to look.",
    SweepRule: "Wakes the verifier on a schedule to check the live acts.",
    InvokeBySweep: "Lets the verifier's schedule wake it.",
    TrailQueue: "Holds AWS-delivered events for the verifier's fast path for one hour, encrypted.",
    TrailQueuePolicy: "Lets only the trail rule send events to the verifier's queue.",
    TrailRule: "Sends the account's relevant write events to the verifier's queue.",
    OrderQueue: "Holds the standing orders' named-event fast-path events for the verifier for one hour, encrypted.",
    OrderQueuePolicy: "Lets only the order rule send to the verifier's order queue and only the verifier read it.",
    OrderRule:
      "Routes the named events a standing order can fire on to the verifier's order queue, and wakes the orders function.",
    InvokeOrdersByRule: "Lets the order rule wake the standing orders' function.",
    InvokeIntakeByOrders: "Lets the order rule wake the verifier's intake, so a trigger is indexed at once.",
    OrdersLogGroup: "Receives the standing orders' function's own log.",
    OrdersFunction: "Judges a standing order's events as they arrive and acts only inside an order a person signed.",
    OrdersVersion: "Pins the orders function to the adopted release's code, published only when its digest matches.",
    OrdersAlias: "The one name the order rule calls the pinned orders function by.",
    OrdersInvokeConfig: "Drops a wake of the orders function that waited more than a minute, and never retries one.",
    OrdersWakesAlarm: "Pages when the order rule matches more than 600 events in an hour.",
    OrderWideQueue: "Holds the standing orders' any-write fast-path events for the verifier for one hour, encrypted.",
    OrderWideQueuePolicy:
      "Lets only the wide order rule send to the verifier's wide order queue and only the verifier read it.",
    OrderWideRule:
      "Routes the any-write events a standing order can fire on from Warden's trail bus to the verifier's wide order queue.",
    OrderQueueStalledAlarm:
      "Pages when the oldest event in either of the verifier's order queues waits more than fifteen minutes.",
    IntakeQueue:
      "Holds a second copy of every live-event event for the verifier, one the scanner can never read or delete.",
    IntakeQueuePolicy: "Lets only the intake rule send to the verifier's intake queue and only the verifier read it.",
    IntakeRule: "Copies every event on Warden's trail bus to the verifier's intake queue.",
    InvokeByTrail: "Lets the trail path wake the verifier's intake.",
    IntakeLogGroup: "Receives the verifier intake's own log.",
    IntakeFunction:
      "The verifier's intake keeps Defend's own index of AWS events and notices a live-event reader that drops them.",
    IntakeVersion: "Pins the intake to the adopted release's code, published only when its digest matches.",
    IntakeAlias: "The one name the intake's schedule calls the pinned intake by.",
    IntakeScheduleRule: "Wakes the verifier's intake every minute to read its queue.",
    InvokeIntakeBySchedule: "Lets the intake's schedule wake it.",
    IntakeBacklogAlarm: "Pages when the intake falls behind its queue, read from AWS's own metrics.",
    CreatorHistoryGapAlarm:
      "Pages when Defend's IAM creation history is missing, stale or disputed, or its reads keep failing.",
    PlanLogGroup: "Receives verifier-plan's own log.",
    PlanFunction:
      "Verifier-plan rebuilds expired unsigned response plans and builds remainders, apart from the act function.",
    PlanVersion: "Pins verifier-plan to the adopted release's code, published only when its digest matches.",
    PlanAlias: "The one name verifier-plan's schedule calls the pinned function by.",
    PlanScheduleRule: "Wakes verifier-plan every minute to rebuild stale plans.",
    InvokePlanBySchedule: "Lets verifier-plan's schedule wake it.",
    TickFilter: "Counts the verifier's completed checks, its heartbeat.",
    AppliedFilter: "Counts the acts applied, for the dashboard.",
    RevertedFilter: "Counts the acts undone, for the dashboard.",
    RefusedFilter: "Counts the acts refused, for the dashboard.",
    RevertFailedFilter: "Counts the undos that failed, for the dashboard.",
    DeviationFilter: "Counts deviations from an act's recorded state, for the dashboard.",
    SweepMsFilter: "Records how long each of the verifier's checks takes, for the dashboard.",
    ConfirmLatencyFilter: "Records how long mailed confirmations take, for the dashboard.",
    ConfirmFailedFilter: "Counts the mailed confirmations that failed, for the dashboard.",
    HoldsPendingFilter: "Counts the held acts still waiting for their hold to end, for the dashboard.",
    DeadmanAlarm: "Pages when the verifier's checks stop, so a silenced Defend is loud.",
    InvocationsAlarm: "Pages when the verifier stops being invoked, read from AWS's own metrics.",
    ErrorsAlarm: "Pages when the verifier's invocations fail.",
    DefendWatcherRule: "Pages on any change to the verifier, its rules, its triggers or the isolated network.",
    ConfirmWatcherRule: "Pages on any write to the confirmation key, its alias or the confirmation topic.",
    ActedPageRule:
      "Pages on every write a Defend session makes in an account of Defend's scope, from any Region, as it arrives on the trail bus.",
    SpokeWatcherRule:
      "Pages on any change to the function that writes Defend's deny policies in an account, or to the fixed policies Defend attaches.",
  },
  ecs: {
    AppSubnetA:
      "The first private subnet for the console, scanner and live-events tasks, with no route to the internet.",
    AppSubnetB: "The second private subnet for those tasks, in another zone, so the console can run in two zones.",
    ProxySubnet:
      "The one private subnet for the egress proxy, the only subnet whose route leads on to the NAT gateway.",
    PublicSubnet:
      "Holds only the NAT gateway and the load balancer's public side, with no addresses assigned on launch.",
    InternetGateway:
      "The network's way out to the internet, used through the NAT gateway and by the load balancer only.",
    GatewayAttachment: "Attaches the internet gateway to Warden's ECS network.",
    PublicRoutes: "Routes the public subnet to the internet gateway.",
    PublicDefaultRoute: "Sends the public subnet's outbound traffic to the internet gateway.",
    PublicSubnetRoutes: "Attaches the public route table to the public subnet.",
    NatAddress:
      "The one fixed address every call from the egress proxy leaves from, which Warden's network checks name.",
    NatGateway: "Lets the egress proxy, and nothing else, reach the internet from one fixed address.",
    ProxyRoutes: "Routes the egress proxy's subnet through the NAT gateway and the S3 gateway endpoint.",
    ProxyDefaultRoute: "Sends the egress proxy subnet's outbound traffic through the NAT gateway.",
    ProxySubnetRoutes: "Attaches the proxy route table to the egress proxy's subnet.",
    AppRoutes: "Routes the task subnets to the S3 gateway endpoint only, with no default route.",
    AppSubnetARoutes: "Attaches the task route table to the first task subnet.",
    AppSubnetBRoutes: "Attaches the task route table to the second task subnet.",
    S3Endpoint: "Carries the tasks' S3 requests, including image layers and config objects, without leaving AWS.",
    ConsoleGroup:
      "Limits the console task's outbound access to the endpoints, S3 and the proxy, and admits only the load balancer, by a rule the console endpoint stack adds.",
    WorkersGroup:
      "Gives the scanner and live-events tasks no inbound access and outbound access only to the endpoints, S3 and the proxy.",
    ProxyGroup: "Admits only the console, scanner and live-events tasks to the egress proxy, on its one port.",
    EndpointsGroup: "Admits only Warden's tasks and the proxy to the private AWS endpoints, on HTTPS.",
    ConsoleToEndpoints: "Lets the console task reach the private AWS endpoints on HTTPS.",
    ConsoleToProxy: "Lets the console task reach the egress proxy on its one port.",
    WorkersToEndpoints: "Lets the scanner and live-events tasks reach the private AWS endpoints on HTTPS.",
    WorkersToProxy: "Lets the scanner and live-events tasks reach the egress proxy on its one port.",
    ProxyFromConsole: "Lets the egress proxy accept the console task's connections on its one port.",
    ProxyFromWorkers: "Lets the egress proxy accept the scanner and live-events tasks' connections on its one port.",
    EndpointsFromConsole: "Lets the private AWS endpoints accept the console task's HTTPS calls.",
    EndpointsFromWorkers: "Lets the private AWS endpoints accept the scanner and live-events tasks' HTTPS calls.",
    EndpointsFromProxy: "Lets the private AWS endpoints accept the egress proxy's HTTPS calls.",
    ProxyNamespace:
      "A private name space inside the network, so the tasks find the egress proxy by name and nothing outside can.",
    ProxyDiscovery: "Registers the egress proxy's tasks under the one name the other tasks send their traffic to.",
    Cluster:
      "The ECS cluster Warden's tasks run in, named wardensec, with no instances of its own and no remote shell into a task.",
    ExecRole: "Lets ECS pull Warden's image and write logs for the console and egress tasks.",
    ExecScannerRole:
      "Lets ECS pull the scanner image, write logs and inject the fingerprint keys and staged push values.",
    ExecWorkerRole:
      "Lets ECS pull the image, write logs and inject fingerprint keys for the live-event and preview tasks.",
    PreviewTaskRole:
      "Reads preview requests, history and the deployment generation and writes only new preview results.",
    PreviewService: "Runs one rule preview worker and stops it before starting a replacement.",
    PreviewLogGroup: "Keeps the preview worker's logs for thirty days.",
    PreviewTaskDefinition: "Runs the bounded preview worker on the signed image with its own task role.",
    EgressTaskRole:
      "The egress proxy's own identity, which may read its allowlist from the release store and nothing else.",
    ScheduleRole:
      "Lets the schedule start the scan task, only that task and only in Warden's cluster, and pass it only its two roles.",
    EcrApiEndpoint:
      "Lets the tasks ask the image repository for a pull token privately, with no route to the internet.",
    EcrDkrEndpoint: "Lets the tasks pull Warden's image manifest privately, with no route to the internet.",
    LogsEndpoint: "Lets the tasks write their logs privately, with no route to the internet.",
    SecretsmanagerEndpoint: "Lets ECS deliver task secrets privately, with no route to the internet.",
    ConsoleLogGroup: "Receives the console task's log and deletes it after thirty days.",
    ConsoleTaskDefinition:
      "Describes the console task: the signed image by digest, a read-only root, no extra privileges and its set size.",
    ConsoleService:
      "Keeps the console task running behind the load balancer and rolls back a release that does not become healthy.",
    ScannerLogGroup: "Receives the scan task's log and deletes it after thirty days.",
    ScannerTaskDefinition:
      "Describes the scan task: the signed image by digest, a read-only root, no extra privileges and its set size.",
    ScheduleGroup: "Holds Warden's one schedule, so the schedule role can be trusted for this group alone.",
    ScannerSchedule:
      "Starts one scan task every five minutes with no retries, and the task stops at once if another scan is running.",
    EgressLogGroup: "Receives the egress proxy's log and deletes it after thirty days.",
    EgressTaskDefinition:
      "Describes the egress proxy task: the signed image by digest, a read-only root, no extra privileges and its set size.",
    EgressService:
      "Keeps the egress proxy running under its private name and rolls back a release that does not become healthy.",
    LaneLogGroup: "Receives the live-events task's log and deletes it after thirty days.",
    LaneTaskDefinition:
      "Describes the live-events task: the signed image by digest, a read-only root, no extra privileges and its set size.",
    LaneService: "Keeps the one live-events task running and replaces it only after the old one has stopped.",
  },
  edge: {
    EdgeSubnetA: "The load balancer's first public subnet.",
    EdgeSubnetB: "The load balancer's second public subnet, in another zone.",
    EdgeRouteTable: "Routes the load balancer's subnets to the internet.",
    EdgeDefaultRoute: "Sends the console endpoint subnets' traffic to the internet gateway.",
    EdgeSubnetARouteTableAssociation: "Attaches the console endpoint route table to the first console endpoint subnet.",
    EdgeSubnetBRouteTableAssociation:
      "Attaches the console endpoint route table to the second console endpoint subnet.",
    AlbSecurityGroup: "Admits HTTPS to the load balancer and lets it reach only the console's pods.",
    ClusterSgIngress: "Lets the load balancer reach the console's pods, on Warden's console security group.",
    CaaRecords: "Lets only Amazon's certificate authority issue certificates for the console's name.",
    SignerCaaRecords: "Lets only Amazon's certificate authority issue certificates for the signer's name.",
    Certificate: "The TLS certificate for the console and signer names.",
    EdgeLogBucket: "Holds the load balancer's access logs.",
    EdgeLogBucketPolicy: "Lets only the load balancer's log delivery write to the log bucket.",
    Alb: "The console endpoint, the only way in from outside.",
    ConsoleTargetGroup: "Sends signed-in console requests to the console's pods.",
    SignerTargetGroup: "Sends signer requests to the pinned signer function.",
    HttpListener: "Redirects plain HTTP to HTTPS.",
    HttpsListener: "Accepts HTTPS for the console and signer names.",
    FirstOperator: "The first operator's sign-in account, created only while setup is open.",
    SignedOutRule: "Answers the signed-out page directly, without signing anyone in.",
    ConsoleSignInRestartRule: "Shows how to restart sign-in when the console receives a recovery request.",
    SignInHelpRule: "Forwards sign-in help requests without requiring sign-in.",
    ConsoleRule: "Forwards signed-in requests for the console name to the console.",
    SignerSignOutRule: "Clears signer cookies without starting another sign-in.",
    SignerSignOutThirdRangeRule: "Allows sign-out from the third signing network.",
    SignerRule: "Forwards signed-in requests for the signer name to the signer.",
    WebAclAlbAssociation: "Puts the web firewall in front of the load balancer.",
    EdgeTopic: "Carries the console endpoint's change alerts when Warden's pager topic is not used.",
    EdgeTopicPolicy: "Lets only the console endpoint's watchers publish to its topic.",
    EdgeTopicSubscription: "Delivers the console endpoint's alerts to the pager address.",
    ConsoleNoHealthyTargetsAlarm: "Pages when the console has no healthy pod behind the load balancer.",
    ConsoleUnhealthyTargetsAlarm: "Pages when a console pod behind the load balancer is unhealthy.",
    SignerNoHealthyTargetsAlarm: "Pages when the signer cannot be reached through the load balancer.",
    SignerUnhealthyTargetsAlarm: "Pages when the signer's target is unhealthy.",
    CertificateExpiryAlarm: "Pages before the console's certificate expires.",
    EdgeLoadBalancerWatcherRule: "Pages on any change to the load balancer, its listeners, rules or target groups.",
    EdgeRegistrationWatcherRule: "Pages when anyone but the controller registers a target with a Warden target group.",
    EdgeRegistrationNoSessionWatcherRule:
      "Pages when a target is registered by a caller with no role session, which the other rule cannot match.",
    EdgePoolWatcherRule: "Pages on any change to the user pool's settings, clients, domain or MFA, or to its users.",
    EdgeFirewallWatcherRule: "Pages on any change to the web firewall or its logging.",
    EdgeCertificateWatcherRule: "Pages on any change to the console's certificate.",
    EdgeSecurityGroupWatcherRule: "Pages on any change to the console endpoint's security group rules.",
    EdgeRouteWatcherRule: "Pages on any change to the console endpoint's route tables.",
    EdgeSignerWatcherRule: "Pages on any change to the signer function, its versions, its alias or who may call it.",
    SignerLogGroup: "Receives the signer's log.",
    SignerRole: "The signer function's identity.",
    SignerFunction: "Serves the page where an approver signs a decision with a passkey.",
    SignerVersion: "Pins the signer's code as one version that cannot change.",
    SignerAlias: "The live name the load balancer calls the pinned signer by.",
    SignerInvokePermission: "Lets only the signer's target group invoke the live signer.",
    ConsoleAddress: "Points the console's name at the load balancer, created last.",
    SignerAddress: "Points the signer's name at the load balancer, created last.",
  },
  flowlogs: {
    ResultsBucket: "Holds Athena's flow-log query results, readable by Warden's scanner role alone.",
    ResultsBucketPolicy: "Lets only Warden's scanner role read and write the query results.",
    WorkGroup: "Forces every flow-log query to write encrypted results to the results bucket.",
    Database: "Holds the flow-log table definition in the Glue catalog.",
    Table: "Describes the VPC flow-log records so Athena can query them by date.",
  },
  "hub-global": {
    HubTrailGlobalAudit: "Forwards IAM writes and console sign-ins to the home Region.",
    HubTrailGlobalRecon:
      "Forwards selected management reads from the global Region to Warden's account, once you opt in.",
    GlobalPagerTopic: "Carries the pages the global watchers raise in us-east-1.",
    GlobalPagerTopicPolicy: "Lets only the global watchers publish to the global pager topic.",
    GlobalPagerSubscription: "Delivers the global watchers' pages to the pager address.",
    DeployAttachmentsWatcherRule:
      "Pages if the install service attaches or detaches a policy outside the expected deployment sets.",
    IamRoleWatcherRule: "Pages on any change to Warden's IAM roles or Warden's StackSets administration role.",
    IamPolicyWatcherRule: "Pages on any change to Warden's IAM policies.",
    IamServiceRoleWatcherRule: "Pages on any change to the roles of the install service, setup, Defend and the rest.",
    IamBoundaryWatcherRule: "Pages on any change to the permission boundaries that limit Warden's roles.",
    DeployFuseWatcherRule: "Pages on any non-window change or deletion of the deploy window's fuse policies.",
    GlobalInstallerNoticeRule: "Sends a notice when an installer session makes global IAM calls.",
    EdgeZoneWatcherRule: "Pages on any change to the console's DNS records.",
    EdgeDomainWatcherRule: "Pages on a transfer, contact, lock or name-server change to the console's domain.",
    ForwarderWatcherRule: "Pages when someone edits, disables or deletes one of an account's trail forwarder rules.",
  },
  gate: {
    GateMeasurementAccess: "Lets the install service assume only its read-only role.",
    GateRegionalAuditPolicy: "Lets the install service plan forwarding stacks in approved Regions.",
    PagerTopic: "Carries alarm mail from the install service and Warden's main stack.",
    PagerTopicPolicy: "Scopes the services that can publish and the roles that can subscribe.",
    PagerSubscription: "Requests email confirmation for the Pager address chosen at setup.",
    GateLogGroup: "Receives the install service's log, kept in its own group so no other identity writes to it.",
    GateRole:
      "The install service's identity, not Warden's own and the only one applying signed records; it judges the S3 path again on its own reads.",
    GateFunction: "Checks each signed install record and applies it, and refuses anything the signatures do not cover.",
    GateVersion: "Pins the exact gate code that was released, so a change must be a new signed release.",
    GateAlias: "The stable name the installer and the schedule call, moved only to a pinned gate version.",
    GateInvokedByInstaller: "Lets the installer role call the install service and no other caller.",
    GateInvokedBySchedule: "Lets the hourly schedule call the install service and no other caller.",
    HandsRole: "The identity the install service's cluster helper runs as, which may only reach the cluster.",
    HandsFunction: "Applies the cluster side of a signed install record on the install service's behalf.",
    HandsVersion: "Pins the exact cluster helper code that was released.",
    HandsAlias: "The stable name the install service calls the cluster helper by.",
    HandsInvokedByHead: "Lets the install service call the cluster helper and no other caller.",
    RetireRole: "Lets the retirement function read removal evidence, record progress and remove Warden’s resources.",
    RetireFunction: "Checks removal eligibility and carries out the retirement steps for this install.",
    RetireVersion: "Pins the exact retirement code that was released.",
    UninstallAlias: "The uninstall session invokes this released version of the retirement function.",
    RetireAlias: "The stable name for the released version of the retirement function.",
    RetireKubeRole: "The identity the cluster retirement helper runs as, which may only reach the cluster.",
    RetireKubeFunction: "Removes Warden's own objects from the cluster when retirement asks for it.",
    RetireKubeVersion: "Pins the exact cluster retirement code that was released.",
    RetireKubeAlias: "The stable name the retirement function calls the cluster retirement helper by.",
    RetireKubeInvokedByRetire: "Lets the retirement function call the cluster retirement helper and no other caller.",
    HandsAccessEntry: "Gives the install service's cluster helper the cluster access its signed work needs.",
    RetireKubeAccessEntry: "Gives the cluster retirement helper the cluster access removal needs.",
    InstallerAccessEntry: "Gives the installer role the cluster access an install needs.",
    Breakglass1AccessEntry:
      "Keeps the first named person able to reach the cluster if the install service cannot be used.",
    Breakglass2AccessEntry:
      "Keeps the second named person able to reach the cluster if the install service cannot be used.",
    Breakglass3AccessEntry:
      "Keeps the third named person able to reach the cluster if the install service cannot be used.",
    SchedulerRole: "The identity the schedule uses to call the install service, allowed that one call.",
    SweepScheduleGroup: "Holds the hourly install check's schedule so its own invocation count can be watched.",
    SweepSchedule: "Calls the install service every hour to check the install against its signed records.",
    BellOnRecord: "Wakes the install service when an approver's signed record lands, without passing it anything.",
    GateInvokedByBell: "Lets that one rule call the install service, and only to bring the install up to its records.",
    BellScheduleGroup:
      "Holds the 15-minute reconcile trigger apart from the hourly install check, so each one's invocations are counted alone.",
    BellSchedule: "Calls the install service every 15 minutes to apply what approvers signed, if a ring was missed.",
    GateDriftAlarm: "Pages when the install no longer matches its signed records.",
    GateReconcileDriftAlarm:
      "Pages when the install service had to reset a setting someone changed outside it, so a reverted change is never quiet.",
    GateBellRefusingAlarm:
      "Pages when the install service refused every reconcile for an hour, so nothing approvers signed is left waiting quietly.",
    GateFoldFailedAlarm:
      "Pages when an install service function refused because it could not read its setup or threw, so a broken gate is never quiet.",
    GateClusterRecordRefusedAlarm:
      "Pages when the release bucket refused the install service's cluster record, so its cluster steps never fail quietly.",
    GateBootstrapNarrowedAlarm:
      "Pages when the install service could not close the expired first-install window after the first signature.",
    GateBaseAdminPendingAlarm:
      "Pages when a signed base setting has waited a whole day for the AWS administrator, so it never waits quietly.",
    GateDeployWindowStaleAlarm:
      "Pages on an unleased, unmarked deploy attachment or a window that stays idle for more than an hour.",
    GateSweepRefusingAlarm:
      "Pages when the hourly install check keeps refusing, so a time-boxed grant never outlives its window quietly.",
    GateBellSilentAlarm:
      "Pages when the 15-minute reconcile stops running, so nothing changed outside the install service goes unreverted.",
    GateBellTargetErrorsAlarm:
      "Pages when the scheduler cannot invoke the reconcile, so a removed permission is never quiet.",
    GateBellRuleFailedAlarm:
      "Pages when an approver's record cannot ring the reconcile, so a lost ring is never quiet.",
    GateSweepSilentAlarm: "Pages when the hourly install check stops running, so a silenced gate is never quiet.",
    GateSweepTargetErrorsAlarm:
      "Pages when the scheduler cannot invoke the hourly install check, so a removed permission is never quiet.",
    GateHeadErrorsAlarm:
      "Pages when the install service's head fails an invocation, so a failing check is never quiet.",
    GateHeadUninvokedAlarm:
      "Pages when nothing invokes the install service's head for two hours, so a moved check is never quiet.",
  },
  hub: {
    FoundingAlias: "The installer's separate entry for approving the first record from the setup terminal.",
    ReadExtras: "Grants Warden's read role the reads the AWS managed read-only policies leave out.",
    ReadFlowLogs: "Lets the scanner query the flow-log bucket through Athena, only while the install names one.",
    EcsBootRead:
      "On ECS only: lets Warden's tasks read the start config the install service wrote for them, and nothing else of the release store.",
    ReadLedger:
      "Lets the scanner read Warden's own encrypted run ledger through CloudWatch Logs, and list Defend's undo ledger.",
    DenySecrets: "Explicitly denies Warden's read role any read of secret values and private key material.",
    DenyDataPlane:
      "Explicitly denies Warden's read role the data in your accounts, such as object contents, table items and every stack's outputs but Warden's own.",
    HubRole: "The identity the scanner runs as in Warden's account, read-only and never able to write.",
    ValidateRole:
      "Runs the install's policy check with a watched account role's exact trust, so each watched account is proven first.",
    HubSpoke: "The read role in Warden's account, so that account is watched like every member.",
    AgentInvokeRole: "The install service removes this unused model role when it reconciles an earlier grant.",
    ModelLaneLeadInvoke: "The scanner's Lead model session can invoke the exact signed route.",
    ModelLaneTriageInvoke: "The scanner's Triage model session can invoke the exact signed route.",
    ModelLaneHuntInvoke: "The scanner's Hunt model session can invoke the exact signed route.",
    ModelLaneRefuterInvoke: "The scanner's Second opinion model session can invoke the exact signed route.",
    SignedModelEndpoint: "Connects the scanner to Bedrock privately and checks the signed grant for each model role.",
    StateBucket: "Holds the run ledger, findings and inventories under Object Lock, so history cannot be rewritten.",
    StateBucketPolicy: "Limits who may read and write the state bucket to Warden's own roles.",
    AuthorityBucket: "Holds the signed records: approvers, policy changes and their signatures.",
    AuthorityBucketPolicy: "Lets only the ledger writer write signed records and keeps everyone else to reading them.",
    SpoolBucket:
      "Holds output that may carry text from your accounts, written once by Warden's scanner and read only by its readers.",
    FirstNoticeBucket: "Holds encrypted first-scan notices until replay, expiry or administrator removal.",
    FirstNoticeBucketPolicy: "Confines the scanner to the first-scan replay object.",
    SpoolBucketPolicy:
      "Lets Warden's scanner role write each spool prefix once and each reader read only its own prefix.",
    LedgerLogGroup:
      "Deletion protection keeps the run records used for health alarms until an administrator disables it.",
    CreatorHistoryGapFilter: "Counts scans that report a gap in Defend's IAM creation history.",
    RanFilter: "Counts finished runs so a missing run can raise the dead-man alarm.",
    DeadmanAlarm: "Pages when no full scan finishes in the alarm window, which is 25 hours by default.",
    LogRanFilter: "Counts the log profile's runs, its own heartbeat.",
    LogDeadmanAlarm: "Pages when the log profile's runs stop arriving.",
    AuthorityAlarmFilter: "Counts the runs whose signed-record check raised an alarm.",
    AuthorityAlarm: "Pages when a run finds a critical problem with the signed records.",
    ObservedFilter: "Counts the runs that wrote their observability block.",
    RunIncompleteFilter: "Counts the runs that ended without finishing every collector.",
    CoveragePctFilter: "Records each run's coverage share, skipping runs where the share is unknown.",
    SelfCriticalNewFilter: "Counts new critical findings about Warden itself.",
    NoticeNewFilter: "Counts new operations notices.",
    UndeliveredNewFilter:
      "Counts new delivery failures: a channel that received nothing, or a report not sent as built.",
    SelfCriticalNewAlarm: "Pages on a new critical finding about Warden itself.",
    ObsBlockMissingAlarm: "Pages when runs stop writing their observability block.",
    RunsIncompleteAlarm: "Pages when runs keep ending incomplete.",
    VerdictReadFailedAlarm: "Pages when the scanner cannot read the verdict left by a completed scan.",
    CoverageLowAlarm: "Pages when coverage falls under the signed line.",
    NoticeNewAlarm: "Pages when a new operations notice is raised.",
    UndeliveredNewAlarm: "Pages when a delivery channel stops receiving reports, without needing any channel.",
    HealthDashboard: "Shows run health, coverage and notices on one CloudWatch dashboard.",
    TrailUnexpectedWriteFilter: "Counts unexpected writes to Warden's resources in the trail's log group.",
    TrailUnexpectedWriteAlarm: "Pages on an unexpected write to Warden's resources seen in the trail.",
    TrailErrorBurstFilter: "Counts bursts of API errors in the trail's log group.",
    TrailErrorBurstAlarm: "Pages on a burst of API errors in the trail, a common sign of probing.",
    UnusedAccessAnalyzer: "Finds roles and users holding access they never use, for the findings on unused access.",
    PagerSubscription: "Delivers pages to the pager address given at install.",
    NoticeTopic: "Carries operations notices, which are read the next working day rather than paged.",
    NoticeTopicPolicy: "Lets only Warden's own sources publish operations notices.",
    NoticeSubscription: "Delivers operations notices to the address given at install.",
    OwnerSubscription: "Delivers readbacks and waiting-change notices to the owner address given at install.",
    AlertChannelSubscription1:
      "Delivers alarms to the first approver alarm address signed in the ledger, if there is one.",
    AlertChannelSubscription2:
      "Delivers alarms to the second approver alarm address signed in the ledger, if there is one.",
    AlertChannelSubscription3:
      "Delivers alarms to the third approver alarm address signed in the ledger, if there is one.",
    AlertChannelSubscription4:
      "Delivers alarms to the fourth approver alarm address signed in the ledger, if there is one.",
    NoticeChannelSubscription1:
      "Delivers notices to the first approver notice address signed in the ledger, if there is one.",
    NoticeChannelSubscription2:
      "Delivers notices to the second approver notice address signed in the ledger, if there is one.",
    NoticeChannelSubscription3:
      "Delivers notices to the third approver notice address signed in the ledger, if there is one.",
    NoticeChannelSubscription4:
      "Delivers notices to the fourth approver notice address signed in the ledger, if there is one.",
    NoticeChannelSubscription5:
      "Delivers notices to the fifth approver notice address signed in the ledger, if there is one.",
    NoticeChannelSubscription6:
      "Delivers notices to the sixth approver notice address signed in the ledger, if there is one.",
    NoticeChannelSubscription7:
      "Delivers notices to the seventh approver notice address signed in the ledger, if there is one.",
    NoticeChannelSubscription8:
      "Delivers notices to the eighth approver notice address signed in the ledger, if there is one.",
    ScannerSecret: "Holds the scanner's own credentials for the channels it sends notices to.",
    PeopleKeySecret: "Holds the key that hashes people's addresses in the ledger, so no address is stored plainly.",
    ScannerSecretPolicy: "Lets only the scanner read its secret.",
    EmbersSecret: "Holds the decoys' identifiers, written once when you plant them, so the scanner knows them.",
    EmbersSecretPolicy: "Lets only the scanner's secret reader read the decoys' identifiers.",
    PushStagedSecret:
      "Holds the chat and webhook addresses and the webhook signing key approvers staged, for the scanner.",
    PushStagedSecretPolicy:
      "Lets only the install service write the staged addresses and only the scanner's reader read them.",
    SecretsReaderRole: "Lets the in-cluster secret reader fetch Warden's secrets and nothing else.",
    ConsoleRole: "The console's own identity, the least trusted in the install, limited to what its pages need.",
    NotaryRole: "The ledger writer's identity, the one writer of the ledger bucket.",
    NotaryLogGroup: "Receives the ledger writer's writes and refusals as metrics for the dashboard.",
    NotaryFunction: "The ledger writer checks each signed record and writes it to the ledger bucket.",
    NotaryVersion: "Pins the ledger writer's code and settings as one version that cannot change.",
    NotaryAlias: "The live name callers use to reach the pinned ledger writer version.",
    NotaryInvokeByOperator: "Lets the operator role hand the ledger writer a record through the live alias.",
    NotaryInvokeByConsole: "Lets the console hand the ledger writer a signed record through the live alias.",
    PeopleKeySecretPolicy:
      "Lets only the console read the key that opens the people list, and refuses every other reader.",
    ChecksRole: "The checks function's identity, which reads the account and may write only its own claim records.",
    ChecksSecurityGroup: "Gives the checks function no inbound traffic and only the outbound calls its checks need.",
    ChecksLogGroup: "Receives the checks function's log and its counts as metrics for the dashboard.",
    ChecksFunction: "Runs the console's setup checks read-only and returns what it found.",
    ChecksVersion: "Pins the checks function's code and settings as one version that cannot change.",
    ChecksAlias: "The live name callers use to reach the pinned checks version.",
    ChecksInvokeByConsole: "Lets the console ask the checks function to run through the live alias, and nothing else.",
    // the advisory fetch function.
    AdvisoriesBucket:
      "Holds the advisory feed files the fetch function verified, which the scanner matches your software against.",
    AdvisoriesBucketPolicy: "Lets only the fetch function write the advisories bucket, and nobody delete from it.",
    AdvisoriesRole: "The fetch function's identity, the one writer of the advisories bucket.",
    AdvisoriesLogGroup: "Receives the fetch function's log, which names a failed check and never a file's bytes.",
    AdvisoriesFunction:
      "Reads the signed advisory feed from wardensec.ai/feed only, verifies it, and writes it for the scanner.",
    AdvisoriesVersion: "Pins the fetch function's code and settings as one version that cannot change.",
    AdvisoriesAlias: "The live name the schedule and Check now use to reach the pinned fetch version.",
    AdvisoriesScheduleRule:
      "Runs the fetch function at the cadence your policy chose: every 15 minutes, hourly or daily.",
    AdvisoriesInvokeBySchedule: "Lets the schedule start the fetch function through the live alias.",
    AdvisoriesInvokeByConsole: "Lets the console's Check now start the fetch function through the live alias.",
    // the optional SBOM export.
    SbomRole: "Starts and checks Inspector exports and records the pending report in this install’s bucket.",
    SbomLogGroup: "Receives the SBOM export function's log, which names an export and never its contents.",
    SbomFunction: "Starts one Inspector SBOM export a day to the advisories bucket; it reads no input.",
    SbomScheduleRule: "Starts the SBOM export once a day.",
    SbomInvokeBySchedule: "Lets the daily schedule start the SBOM export function.",
    SbomWatcherRule: "Pages when anyone changes the SBOM export function or its role.",
    HubTrailForwarder: "Forwards Warden's account's own CloudTrail write events in this region onto the trail bus.",
    HubTrailForwarderEcr:
      "Forwards Warden's account's own ECR image pushes and deletes in this region onto the trail bus.",
    HubTrailIntegrity:
      "Forwards edits of Warden's own rules and any trail stop in Warden's account onto the trail bus, so cutting the forwarder is seen.",
    HubTrailRecon: "Forwards ten selected management reads in Warden's home Region when you turn it on.",
    LaneReconInRule: "Delivers the selected management reads to the Watch live-event reader.",
    HubTrailDecoys: "Delivers decoy value reads and role assumptions in this Region to the live-event reader.",
    HubTrailStackSetAdmin:
      "Forwards every assumption of Warden's StackSets administration role in this region onto the trail bus.",
    LaneQueue: "Holds every event on the trail bus for the scanner's live-event reader for up to four days, encrypted.",
    LanePriorityQueue:
      "Holds the high-signal events, such as trail stops and new access keys, which the live-event reader drains first.",
    LaneEcrInRule:
      "Carries the watched accounts' ECR image pushes and deletes to the live-event reader, so new images are read soon.",
    LaneQueuePolicy:
      "Lets only the live-event reader rule send to the live-event reader queue and only the scanner take messages off it.",
    LanePriorityQueuePolicy:
      "Lets only the priority rule send to the priority queue and only the scanner take messages off it.",
    LaneInRule: "Carries trail writes and sign-ins to the live-event reader queue.",
    LanePriorityInRule: "Carries the high-signal events on the trail bus to the priority queue.",
    LaneStalledAlarm:
      "Pages when the oldest event on the live-event reader queue has waited more than fifteen minutes.",
    LanePriorityStalledAlarm: "Pages when the oldest event on the priority queue has waited more than fifteen minutes.",
    LaneUndeliveredAlarm:
      "Pages when the trail bus matches more events than reach the live-event reader queue, so a cut live-event reader is loud.",
    LaneWatcherRule: "Pages on any change to the trail bus, its live-event rules or the live-event reader queues.",
    CodeSigningProfile:
      "This account's own signing profile, which signs Defend's verifier code once setup has checked it.",
    CodeSigningConfig:
      "Makes Lambda refuse any code for Defend's verifier that this account's signing profile did not sign.",
    SignedCodeBucket: "Holds Defend's verifier code as this account's signing profile signed it.",
    SignedCodeBucketPolicy:
      "Keeps the signed code bucket to signed files, lets nobody delete them and only the deploy role change it.",
    CodeSigningWatcherRule:
      "Pages on any change to the signing profile, the code signing rule or the signed code bucket's policy.",
    NotaryDrainRule: "Wakes the ledger writer every five minutes to move the mailbox into the ledger.",
    NotaryInvokeBySchedule: "Lets the five-minute schedule wake the ledger writer.",
    NotaryRefusalsAlarm: "Pages when the ledger writer refuses records.",
    EndpointSecurityGroup: "Admits the cluster's traffic to Warden's private AWS endpoints and nothing else.",
    StsEndpoint: "Keeps the scanner's STS calls inside the VPC on a pinned private endpoint.",
    LogsEndpoint: "Keeps the scanner's CloudWatch Logs calls inside the VPC on a pinned private endpoint.",
    KmsEndpoint: "Keeps the scanner's KMS calls inside the VPC on a pinned private endpoint.",
    Ec2Endpoint: "Keeps the scanner's EC2 reads inside the VPC on a pinned private endpoint.",
    EksEndpoint: "Keeps the scanner's EKS reads inside the VPC on a pinned private endpoint.",
    RdsEndpoint: "Keeps the scanner's RDS reads inside the VPC on a pinned private endpoint.",
    CloudTrailEndpoint: "Keeps the scanner's CloudTrail reads inside the VPC on a pinned private endpoint.",
    GuardDutyEndpoint: "Keeps the scanner's GuardDuty reads inside the VPC on a pinned private endpoint.",
    MonitoringEndpoint: "Keeps the scanner's CloudWatch metric calls inside the VPC on a pinned private endpoint.",
    SnsEndpoint: "Keeps the scanner's notifications inside the VPC on a pinned private endpoint.",
    AccessAnalyzerEndpoint: "Keeps the scanner's Access Analyzer reads inside the VPC on a pinned private endpoint.",
    EventsEndpoint: "Keeps the scanner's EventBridge reads inside the VPC on a pinned private endpoint.",
    SecretsManagerEndpoint: "Keeps the scanner's secret reads inside the VPC on a pinned private endpoint.",
    IamEndpoint: "Keeps the scanner's IAM reads inside the VPC on a pinned private endpoint.",
    OrganizationsEndpoint: "Keeps the scanner's Organizations reads inside the VPC on a pinned private endpoint.",
    AccountEndpoint: "Keeps the scanner's account reads inside the VPC on a pinned private endpoint.",
    S3Endpoint:
      "Carries the cluster's S3 traffic under a pinned policy, checked again every run; a pod tolerating the node group's taint shares the node's interface.",
    BedrockRuntimeEndpoint:
      "The install service removes this unused model endpoint when it reconciles an earlier grant.",
    PodIdentityWatcherRule: "Pages on any change to the Pod Identity associations that give Warden its roles.",
    EcsChangeWatcherRule:
      "Pages when anybody but the install service or the scan schedule registers, changes, starts, stops or enters Warden's ECS tasks and services.",
    EcsRoleUseWatcherRule:
      "Pages when Warden's ECS execution roles are used by a task definition or task outside Warden's own.",
    EcsScheduleWatcherRule:
      "Pages when anybody but the install service makes, changes or deletes a schedule in Warden's ECS schedule group.",
    EcsOverrideWatcherRule:
      "Pages when anybody, Warden's own schedule included, starts a task of Warden's with its command, environment or roles overridden.",
    SecretPolicyWatcherRule: "Pages on any change to the policies on Warden's secrets.",
    EndpointWatcherRule: "Pages on any change to the private endpoints Warden created.",
    EndpointDeletionWatcherRule: "Pages when one of the private endpoints Warden uses is deleted.",
    ReusedS3EndpointNoticeRule:
      "Sends a notice when the reused S3 gateway endpoint is changed or deleted; its policy is also checked again every run.",
    AuthorityBucketWatcherRule: "Pages on any reconfiguration of the ledger bucket.",
    NotaryWatcherRule: "Pages on any change to the ledger writer function, its versions or who may call it.",
    AdmissionChangedFilter: "Counts changes to the cluster's admission policies in the audit log.",
    NamespaceDeletedFilter: "Counts deletions of Warden's namespace in the audit log.",
    NamespaceEnteredFilter: "Counts shells and tunnels opened into Warden's namespace in the audit log.",
    AuditHeartbeatFilter: "Counts every cluster audit event, so a silent audit stream can be noticed.",
    AdmissionChangedAlarm: "Pages on any change to the cluster's admission policies.",
    NamespaceDeletedAlarm: "Pages when Warden's namespace is deleted.",
    NamespaceEnteredAlarm: "Pages when someone opens a shell or a tunnel into Warden's namespace.",
    AuditSilentAlarm: "Pages when the cluster's audit log goes quiet, so turning it off is loud.",
    StackWatcherRule: "Pages on any change to Warden's stacks by anyone but the deploy role.",
    ReleaseWatcherRule: "Pages on any change to the release store or to replication into Warden's buckets.",
    InstallWatcherRule: "Pages on changes to the install's own levers, such as cluster access and audit log settings.",
    LedgerProtectionRule:
      "Pages when the ledger log group's protection stops a deletion, or when someone deletes it or changes that protection.",
    InstallerNoticeRule: "Sends a notice whenever an installer session starts, naming who started it.",
    StackSetWatcherRule:
      "The watch-stacksets notice pages on StackSet changes in Warden's account by anyone but the install service, even for StackSets outside Warden.",
    StackSetAdminRoleWatcherRule:
      "Pages when anyone but CloudFormation assumes Warden's StackSets administration role, which reaches every held account.",
    StackCallWatcherRule:
      "Pages at the call when anyone but the install service or retire operates a Warden stack, runs an install service change set or refactors stacks.",
    DnsNxdomainFilter: "Counts DNS lookups for names that do not exist, a sign of tunnelling.",
    DnsNxdomainAlarm: "Pages on a surge of lookups for names that do not exist.",
    DnsLongQnameFilter: "Counts DNS lookups with very long or deep names, where data can be hidden.",
    DnsLongQnameAlarm: "Pages on a surge of very long DNS names, which can carry data out.",
  },
  member: {
    Boundary: "Caps everything the member read role can ever be granted.",
    ReadExtras: "Grants the member read role the reads the AWS managed read-only policies leave out.",
    DenySecrets: "Explicitly denies the member read role any read of secret values and private key material.",
    DenyDataPlane:
      "Explicitly denies the member read role the data in your accounts, such as object contents, table items and stack outputs.",
    SpokeRole: "The read role the scanner assumes in this member account, never able to write.",
    TrailForwardBoundary: "Caps the forward role at putting events on Warden's trail bus.",
    TrailForwardRole: "Lets EventBridge carry this account's own CloudTrail write events to Warden's trail bus.",
    TrailForwarder: "Forwards this account's CloudTrail write events in this region to Warden's trail bus.",
    TrailForwarderEcr:
      "Forwards this account's ECR image pushes and deletes in this region to Warden's trail bus, so the scanner reads only new images between full scans.",
    TrailIntegrity:
      "Forwards edits of Warden's own rules and any trail stop to Warden's account, so cutting the live-event reader is seen.",
    TrailRecon:
      "Forwards ten named read calls that often come before an attack to Warden's account, when you turn it on.",
    // only in Warden's account.
    TrailStackSetAdmin: "Forwards every assumption of Warden's StackSets administration role to Warden's trail bus.",
    // only in the account that administers Inspector, only with the SBOM export on.
    SbomBoundary: "Caps the SBOM export role in this account at starting and reading Inspector exports.",
    SbomRole: "Lets Warden's SBOM export function start Inspector's export here, where Inspector is administered.",
  },
  "member-fence-admin": {
    MemberExecutionRole: "Deploys the named member Defend resources under the administrator's custody boundary.",
    ExecutionBoundary: "Keeps the executor off its own authority and the administrator-owned session cutoff policy.",
    FenceSigningConfig: "Holds the required signing profile for the member's session cutoff writer.",
    MemberActBoundary: "The member administrator sets the act role's ceiling.",
    MemberK8sBoundary: "The member administrator sets the Kubernetes role's read ceiling.",
    MemberWriterBoundary: "The member administrator caps the writer at Warden's exact deny policy.",

    FenceDenyPolicy: "The member administrator keeps this policy while it denies access to an IAM identity.",
  },
  "member-defend": {
    Anchor: "Lets the stack exist where Defend is off, or in a Region that holds nothing else of Defend's.",
    DenyAll: "The deny-all policy Defend attaches to contain a role or user, removed again on undo.",
    DenyAllBoundary: "The deny-all boundary Defend sets to contain a principal, removed again on undo.",
    ActBoundary: "Caps Defend's act role at the small, reversible acts it is built for.",
    ActGuard: "Refuses any act-role call made outside a signed Defend session.",
    ActActions1: "Grants the act role the first share of its reversible actions.",
    ActActions2: "Grants the act role the second share of its reversible actions.",
    ActActions3: "Grants the act role the third share of its reversible actions.",
    ActActions4:
      "Grants the act role the fourth share of its reversible actions: block sets, the perimeter and containment policies.",
    ActActions5:
      "Grants the act role the fifth share of its reversible actions: restoring a suspended cluster access entry.",
    FenceWriterCodeSigningConfig:
      "Makes Lambda refuse any containment writer code that the install's own signing profile did not sign.",
    FenceWriterRole:
      "The one role that may write a containment policy, held by the containment writer function and nothing else.",
    FenceWriterLogGroup: "Keeps the containment writer's own log lines, for a short while.",
    FenceWriterFunction: "The small function that writes a containment policy on a principal, the only code that does.",
    FenceWriterVersion: "Publishes the containment writer only if its code hashes to the value the release records.",
    FenceWriterAlias: "Names the published containment writer version that Defend's acts are allowed to invoke.",
    FenceWriterReadyAlias:
      "Lets an act first ask the containment writer whether it speaks the same request shape, before any write.",
    FenceWriterRecoveryAlias:
      "Names the containment writer version that removes a containment policy, and only when an act is being undone.",
    BlockSetV4:
      "An empty regional list of IPv4 addresses Defend may block, which blocks nothing until a signed act fills it.",
    BlockSetV6:
      "An empty regional list of IPv6 addresses Defend may block, which blocks nothing until a signed act fills it.",
    BlockSetCloudFrontV4:
      "An empty CloudFront-scope list of IPv4 addresses Defend may block, unused until a signed act fills it.",
    BlockSetCloudFrontV6:
      "An empty CloudFront-scope list of IPv6 addresses Defend may block, unused until a signed act fills it.",
    ActRole: "The role Defend's signed sessions use to apply and undo acts in this account.",
    K8sBoundary: "Caps Defend's Kubernetes role at reaching the cluster API for its acts.",
    K8sRole: "The role Defend's signed sessions use to act in the cluster.",
    Perimeter: "Keeps Defend's roles usable only from the isolated network's own address and network.",
  },
  org: {
    GuardHubPolicy:
      "The service control policy on Warden's account that keeps its identities from being changed except through the signed install.",
    GuardMemberPolicy:
      "The service control policy on each member account that keeps Warden's read role and its safeguards from being changed.",
    InstallGuardPolicy:
      "The service control policy that allows only the named install and retire identities to change the install itself.",
    NoDataPolicy:
      "The resource control policy that refuses every Warden identity the contents of your data, whatever else is granted.",
    Delegation: "Lets Warden's account manage the member StackSet, so the management account needs no standing role.",
    MemberStackSet:
      "Rolls the member template out to every account in the chosen organizational units, and removes it with them.",
  },
  spoke: {
    Boundary: "Caps everything the watched account read role can ever be granted.",
    ReadExtras: "Grants the watched account read role the reads the AWS managed read-only policies leave out.",
    DenySecrets: "Explicitly denies the watched account read role any read of secret values and private key material.",
    DenyDataPlane:
      "Explicitly denies the watched account read role the data in your accounts, such as object contents and table items.",
    SpokeRole: "The read role the scanner assumes in this watched account, never able to write.",
  },
} as const satisfies Record<string, Record<string, string>>;

/** By `<Kind>/<name>`; a content-addressed ConfigMap by its name without the 16-hex suffix. */
const K8S_WHY = {
  "Namespace/wardensec": "Holds every namespaced Warden object.",
  "ResourceQuota/wardensec": "Caps the pods, CPU and memory Warden's namespace may use.",
  "ValidatingAdmissionPolicy/wardensec-guard":
    "Refuses changes to Warden's objects by anyone but the install service, the break-glass group and the uninstall function.",
  "ValidatingAdmissionPolicy/wardensec-guard-connect":
    "Refuses exec, attach and port-forward into Warden's namespace for everyone outside break-glass.",
  "ValidatingAdmissionPolicy/wardensec-namespace":
    "Limits Warden namespace updates to the approved release selection and console target.",
  "ValidatingAdmissionPolicyBinding/wardensec-namespace":
    "Applies the namespace selection policy to Warden identities.",
  "ValidatingAdmissionPolicy/wardensec-guard-shared":
    "Protects Warden role bindings and the console target on a shared cluster.",
  "ValidatingAdmissionPolicyBinding/wardensec-guard-shared": "Applies the administrator's shared-resource protections.",
  "ValidatingAdmissionPolicy/wardensec-images": "Admits only the signed release's image digests in Warden's namespace.",
  "ValidatingAdmissionPolicyBinding/wardensec-guard": "Applies the workload guard inside Warden’s namespace.",
  "ValidatingAdmissionPolicyBinding/wardensec-guard-connect": "Applies the connect guard to Warden's namespace.",
  "ValidatingAdmissionPolicyBinding/wardensec-images": "Applies the images policy to Warden's namespace.",
  "Deployment/wardensec-console": "Runs the console, where approvers see findings and sign decisions.",
  "Deployment/wardensec-lane":
    "Runs the live-event reader, which reads the live AWS events within about a minute and drafts plans at once.",
  "Deployment/wardensec-egress": "Runs the egress proxy, the scanner's only way to hosts outside AWS.",
  "CronJob/wardensec":
    "Starts the scanner every 5 minutes to look at what changed, run a change check on anything new, and run the hourly check and full scan when due.",
  "Deployment/wardensec-preview": "Keeps one worker ready to answer queued rule previews from stored events.",
  "TargetGroupBinding/wardensec-console":
    "Registers the console's pods with the console endpoint load balancer's target group.",
  "ExternalSecret/wardensec-secrets": "Copies the scanner's secret from Secrets Manager into the cluster.",
  "ExternalSecret/wardensec-embers":
    "Copies the decoys' identifiers from Secrets Manager to the scanner, and to no one else.",
  "ExternalSecret/wardensec-push-staged":
    "Copies the staged chat and webhook addresses and the signing key from Secrets Manager to the scanner alone.",
  "SecretStore/wardensec-sm":
    "Tells the external secrets reader where Warden's secrets live and which identity reads them.",
  "NetworkPolicy/wardensec-console": "Limits the console's pods to the traffic the console needs.",
  "NetworkPolicy/wardensec-default-deny": "Denies all traffic in Warden's namespace unless another policy allows it.",
  "NetworkPolicy/wardensec-egress": "Limits the egress proxy to Warden's own pods and the hosts on its allowlist.",
  "NetworkPolicy/wardensec-lane": "Gives the live-event reader the scanner's outbound reach and no inbound traffic.",
  "NetworkPolicy/wardensec-preview":
    "Gives the rule preview job the live-event reader's outbound reach and no inbound traffic.",
  "NetworkPolicy/wardensec-scanner": "Limits the scanner's pods to the AWS endpoints and the egress proxy.",
  "PodDisruptionBudget/wardensec-console": "Keeps one console pod up through node maintenance.",
  "PodDisruptionBudget/wardensec-egress": "Keeps one egress proxy pod up through node maintenance.",
  "ClusterRole/wardensec-gate":
    "The install service's rights to create and update the chart's objects, with no delete anywhere.",
  "ClusterRole/wardensec-installer-read": "Lets installers read Warden's objects, never a Secret.",
  "ClusterRole/wardensec-retire":
    "Lets the uninstall function read the namespace and its named cluster access objects.",
  "ClusterRole/wardensec-reader": "What the scanner may read of the cluster, get and list only and never a Secret.",
  "ClusterRoleBinding/wardensec-breakglass": "Gives a signed, time-boxed person the install service's rights.",
  "ClusterRoleBinding/wardensec-gate": "Binds the install service's cluster rights to the install service's group.",
  "ClusterRoleBinding/wardensec-installer-read": "Binds the installer read rights to the installers' group.",
  "ClusterRoleBinding/wardensec-retire": "Binds the uninstall rights to the uninstall function's group.",
  "ClusterRoleBinding/wardensec-reader": "Binds the scanner's cluster read rights to its account.",
  "Role/gate": "The install service's rights inside Warden's namespace.",
  "Role/installer-read": "The installers' read rights inside Warden's namespace.",
  "Role/retire": "The uninstall function's delete rights inside Warden's namespace.",
  "Role/scanner-runs": "Lets the scanner list its own Jobs to clean up stopped runs.",
  "Role/console-reads": "Lets the console read the scan schedule and the active Jobs for its status bar.",
  "RoleBinding/gate": "Binds the install service's namespace rights to the install service's group.",
  "RoleBinding/installer-read": "Binds the installers' namespace read rights to their group.",
  "RoleBinding/retire": "Binds the uninstall function's namespace rights to its group.",
  "RoleBinding/scanner-runs": "Binds the scanner's Job reads to the scanner's account.",
  "RoleBinding/console-reads": "Binds the console's schedule reads to the console's account.",
  "ConfigMap/wardensec-config": "Carries the scanner's wiring, named by its content so each release reads its own.",
  "ConfigMap/wardensec-egress-config": "Carries the egress proxy's allowlist, named by its content.",
  "ConfigMap/wardensec-log-config": "Carries the log profile's wiring, named by its content.",
  "ConfigMap/wardensec-release": "Carries the signed release as the cluster sees it, named by its content.",
  "Service/wardensec-console": "Gives the console's pods one address inside the cluster.",
  "Service/wardensec-egress": "Gives the egress proxy one address inside the cluster.",
  "ServiceAccount/default": "Replaces the namespace's default account with one that mounts no token.",
  "ServiceAccount/wardensec":
    "The scanner's Kubernetes identity, which becomes Warden's scanner role through Pod Identity.",
  "ServiceAccount/wardensec-console":
    "The console's Kubernetes identity, which takes the console role through Pod Identity.",
  "ServiceAccount/wardensec-egress": "The egress proxy's Kubernetes identity, which holds no AWS role.",
  "ServiceAccount/wardensec-secrets-reader": "The identity the external secrets reader uses to fetch Warden's secrets.",
} as const satisfies Record<string, string>;

// What an ECS install reads instead, for the resources it has whose sentence above speaks of a cluster, pods or the
// chart. Every other sentence is true on both.
const ECS_WHY: ReadonlyMap<string, string> = new Map<string, string>([
  [
    "release/ChartRepository",
    "Holds nothing on ECS, where the install service reads the signed release package from the release store's bucket.",
  ],
  ["boundaries/GateBoundary", "Caps the install service and scheduler roles, whatever is attached later."],
  ["gate/GateClusterRecordRefusedAlarm", "Does not apply on ECS, where the install service writes no cluster record."],
  ["hub/InstallWatcherRule", "Pages on changes to the install service's functions by anybody but the deploy role."],
  ["edge/AlbSecurityGroup", "Admits HTTPS to the load balancer and lets it reach only the console's tasks."],
  [
    "edge/ClusterSgIngress",
    "Lets the load balancer reach the console's tasks, the one rule this stack adds to their security group.",
  ],
  ["edge/ConsoleTargetGroup", "Sends signed-in console requests to the console's tasks."],
  ["edge/ConsoleNoHealthyTargetsAlarm", "Pages when the console has no healthy task behind the load balancer."],
  ["edge/ConsoleUnhealthyTargetsAlarm", "Pages when a console task behind the load balancer is unhealthy."],
]);

/** What Defend's acts put in an account or a cluster. No inventory row is made for them yet. */
const ACTS_WHY = {
  IsolationGroup:
    "The wardensec-isolation security group Defend made in a VPC to isolate an instance, which stays until an administrator deletes it.",
  QuarantinePolicy:
    "A wardensec-quarantine network policy Defend made to cut a pod off, deleted when the act is undone or with its pod.",
  FencePolicy: "A policy Defend attached to block a principal for a time-boxed act, detached when the act ends.",
  BlockSetAddress: "An address Defend added to its web firewall block set, taken out when the act ends.",
} as const satisfies Record<string, string>;

type TemplateWhy = typeof TEMPLATE_WHY;
export type TemplateName = keyof TemplateWhy;
type TemplateWhyId = { [T in TemplateName]: `${T}/${keyof TemplateWhy[T] & string}` }[TemplateName];
export type WhyId = TemplateWhyId | `k8s/${keyof typeof K8S_WHY}` | `acts/${keyof typeof ACTS_WHY}`;

/** The templates the catalogue covers, by file name without `wardensec-` and `.yaml`. */
export const TEMPLATE_NAMES: readonly TemplateName[] = Object.freeze(Object.keys(TEMPLATE_WHY) as TemplateName[]);

export const DEFEND_CREATED: readonly WhyId[] = Object.freeze(Object.keys(ACTS_WHY).map((k) => `acts/${k}` as WhyId));

const SENTENCES: ReadonlyMap<string, string> = new Map<string, string>([
  ...Object.entries(TEMPLATE_WHY).flatMap(([t, ids]) =>
    Object.entries(ids).map(([id, s]): [string, string] => [`${t}/${id}`, s]),
  ),
  ...Object.entries(K8S_WHY).map(([k, s]): [string, string] => [`k8s/${k}`, s]),
  ...Object.entries(ACTS_WHY).map(([k, s]): [string, string] => [`acts/${k}`, s]),
]);

export function whyIds(): WhyId[] {
  return [...SENTENCES.keys()] as WhyId[];
}

/** The ids v0.1.0 does not know. record.ts never saves one: v0.1.0 would refuse the whole inventory. */
export const WHY_SINCE_V010: readonly WhyId[] = Object.freeze([
  "hub-global/IamServiceRoleWatcherRule",
  "hub-global/IamBoundaryWatcherRule",
  "hub/EndpointDeletionWatcherRule",
] as const);

/** The ids that read differently on ECS. */
export function ecsWhyIds(): WhyId[] {
  return [...ECS_WHY.keys()] as WhyId[];
}

export function whySentence(id: WhyId, hosting?: "ecs"): string {
  const s = SENTENCES.get(id);
  if (s === undefined) throw new RangeError("not a WhyId");
  return hosting === "ecs" ? (ECS_WHY.get(id) ?? s) : s;
}

export function templateWhyId(template: string, logicalId: string): WhyId | null {
  if (!Object.hasOwn(TEMPLATE_WHY, template)) return null;
  const ids = TEMPLATE_WHY[template as TemplateName];
  return Object.hasOwn(ids, logicalId) ? (`${template}/${logicalId}` as WhyId) : null;
}

const CONTENT_ADDRESSED = /^(.+)-[0-9a-f]{16}$/;

export function k8sWhyId(kind: string, name: string): WhyId | null {
  const at = (n: string) => (Object.hasOwn(K8S_WHY, `${kind}/${n}`) ? (`k8s/${kind}/${n}` as WhyId) : null);
  const exact = at(name);
  if (exact !== null) return exact;
  const base = kind === "ConfigMap" ? CONTENT_ADDRESSED.exec(name)?.[1] : undefined;
  return base === undefined ? null : at(base);
}

const MAX_SENTENCE = 160;

/** What keeps `s` from being one plain sentence; empty when it is one. */
export function sentenceIssues(s: string): string[] {
  const issues: string[] = [];
  if (s.trim().length === 0) return ["empty"];
  if (!/^[A-Z]/.test(s)) issues.push("does not start with a capital");
  if (!/[^.]\.$/.test(s)) issues.push("does not end with one full stop");
  if (/[.!?;:]\s+[A-Z]/.test(s.slice(0, -1)) || /[!?]/.test(s)) issues.push("more than one sentence");
  if (/[\r\n\t]/.test(s)) issues.push("not one line");
  if (/§|\.md\b|\b[A-Z]{1,4}-[A-Z]?\d+\b/.test(s)) issues.push("names a design reference");
  if (s.length > MAX_SENTENCE) issues.push(`longer than ${MAX_SENTENCE} characters`);
  return issues;
}
