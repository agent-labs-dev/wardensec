import type { FoldState } from "../authority/kernel/fold.js";
import { enabledModelChoices } from "../authority/scanner-ai.js";
import { wrapLines } from "../cli/terminal.js";
import { modelLaneRoleName } from "../model/scanner-route.js";
import { INSTALLED_MODEL_CHOICE } from "../model/scanner-words.js";
import {
  DEPLOY_STAYS_WIDER,
  DEPLOY_STAYS_WIDER_ECS,
  EKS_TAGGING_DISCLOSURE,
  IDENTITY_ROWS,
  type IdentityRow,
  MODEL_LANE_ROLES,
} from "./identities.js";
import { ROLE_FACTS } from "./role-facts.generated.js";
import { deployWindowPolicyWords, stackExecutionFor } from "./who-can-change.js";

/** The release store's row, from its bucket policy (role-facts): what only the deploy role may change, and what IAM decides. */
export const RELEASE_STORE_WHAT = `The release store: the bucket and the image and chart repositories the installer stocks. Its bucket policy leaves ${ROLE_FACTS.release_bucket.deploy_only_actions.length} bucket settings to the deploy role alone (${ROLE_FACTS.release_bucket.deploy_only_actions.join(", ")}) and refuses deleting objects under ${ROLE_FACTS.release_bucket.object_delete_denied.map((p) => p.replace(/^\*\//, "")).join(", ")} to all but the uninstall; who may delete its other objects is left to IAM. Only the deploy role can change a repository's policy or delete a repository. Other operations follow your account's IAM.`;

// Where it lives, plainly: the static half of Install › Where it lives, the text `warden footprint --plain`
// prints, and the release file where-it-lives.json the website reads (tools/release/where-it-lives.ts). One object, so
// the three cannot disagree.

export type Place = "hub" | "hub_global" | "cluster" | "member";

export const PLACE_WORDS: Readonly<Record<Place, string>> = Object.freeze({
  hub: "Warden's account, home region",
  hub_global: "Warden's account, us-east-1",
  cluster: "Your EKS cluster, namespace wardensec",
  member: "Every other watched account, each enabled region",
});

export interface StackRow {
  /** The stack's name, wardensec-<template>. */
  readonly stack: string;
  /** The released template it runs. */
  readonly template: string;
  readonly place: Place;
  readonly what: string;
  /** The IAM roles the template declares (held equal by the test). */
  readonly runs_as: readonly string[];
  readonly execution: string;
  readonly recovery: string;
  readonly uninstall: string;
  /** Only while Defend is on, or only when you install it. */
  readonly when: "always" | "defend" | "optional" | "domain_elsewhere";
}

export interface WorkloadRow {
  readonly name: string;
  readonly kind: "CronJob" | "Deployment";
  readonly what: string;
  /** The ServiceAccount it runs as (held equal to the chart by the test). */
  readonly service_account: string;
}

const stack = (
  template: string,
  place: Place,
  what: string,
  runs_as: readonly string[],
  uninstall: string,
  when: StackRow["when"] = "always",
): StackRow =>
  Object.freeze({
    stack: template.replace(/\.yaml$/, ""),
    template,
    place,
    what,
    runs_as: Object.freeze([...runs_as]),
    execution: stackExecutionFor(template).role,
    recovery: stackExecutionFor(template).recovery,
    uninstall,
    when,
  });

export const STACK_ROWS: readonly StackRow[] = Object.freeze([
  stack(
    "wardensec-release-foundation.yaml",
    "hub",
    "On a fresh installation, the administrator creates the protected release bucket and deployment record before the deploy role and image repositories.",
    [],
    "Uninstall freezes the deployment record after the repositories are removed and deletes this stack last.",
    "optional",
  ),
  stack(
    "wardensec-base.yaml",
    "hub",
    "The installer and deploy roles and their boundaries, and the analyst, secrets and deploy roles for your people unless your account already held them, the ledger, secrets and optional SBOM keys, and the sign-in pool and client. The administrator removes it after the workloads and deploy role use have settled.",
    [
      "IAM",
      "Wardensec-Installer",
      "Wardensec-MemberAdmin",
      "Wardensec-Deploy",
      "Wardensec-DeployV2",
      "wardensec-iac-deploy",
      "wardensec-analyst",
      "wardensec-operator",
      "wardensec-policy-check",
    ],
    "After deleting the base, remove the retained sign-in pool by its recorded ID.",
  ),
  stack(
    "wardensec-base-sign-in.yaml",
    "hub",
    "The administrator creates the regional web firewall, sign-in branding, the operational logs key, the scoped auditor role (when the base creates the roles for your people) and the permissions boundary for the signing function. On embedded EKS it also creates the scanner and console pod roles, their boundaries and Pod Identity associations.",
    ["wardensec-auditor", "wardensec-pod-scanner", "wardensec-pod-console"],
    "Remove it after the boundaries and before the base.",
  ),
  stack(
    "wardensec-boundaries.yaml",
    "hub",
    "The administrator provisions workload boundaries, saved queries, the trail bus and its logging permissions, firewall logging and the pool firewall association. On Fargate it also enables one day of DNS query logging for the VPC created by this install. A Defend installation also includes its confirmation key.",
    ["Wardensec-Trail-Forward"],
    "You delete it after the workloads and before the base.",
  ),
  stack(
    "wardensec-base-deploy.yaml",
    "hub",
    "The deploy role's managed policies, Wardensec-Deploy-1 onward, and the deploy window's time limit policy (Wardensec-Deploy-Fuse, Wardensec-Deploy-Ecs-Fuse on ECS), held to the base's values and attached to the role only while a deploy runs.",
    [],
    "You delete it after the install service and the release store, once the deploy windows are closed.",
  ),
  stack(
    "wardensec-release.yaml",
    "hub",
    RELEASE_STORE_WHAT,
    [],
    "Wardensec-Gate-Retire deletes the protected receipt versions before the install service is removed. Uninstall empties the remaining bucket versions and uses Wardensec-Deploy to prepare both repositories to empty on stack deletion.",
  ),
  stack(
    "wardensec-applier.yaml",
    "hub",
    "The deployment applier, its bounded execution and evidence roles, the deployment and fuse logs, the protected release store, the setup deployment role and the kept record of deployments it applied.",
    ["Wardensec-Applier", "Wardensec-Applier-Fuse", "Wardensec-Applier-Read", "Wardensec-BootstrapDeployment"],
    "Your AWS administrator deletes it after Gate and before the release and base stacks.",
  ),
  stack(
    "wardensec-gate.yaml",
    "hub",
    "The install service reads the installed environment, prepares plans and sends signed deployments to the applier.",
    [
      "Wardensec-Gate",
      "Wardensec-Gate-Kube",
      "Wardensec-Gate-Retire",
      "Wardensec-Gate-Retire-Kube",
      "Wardensec-Gate-Scheduler",
    ],
    "Deleted by the uninstall, last of all but the base.",
  ),
  stack(
    "wardensec-hub.yaml",
    "hub",
    "The read-only watcher's identity and records: read roles, the validation probe, the state and authority buckets, alarms, private AWS endpoints, the ledger writer, checks and advisory fetch functions, the console's role and secrets, and wardensec-unused-access when enabled.",
    [
      "Wardensec-Hub-ReadOnly",
      "Wardensec-Validate",
      "Wardensec-Spoke-ReadOnly",
      "Wardensec-Agent-Invoke",
      ...MODEL_LANE_ROLES,
      "wardensec-secrets-reader",
      "Wardensec-Console",
      "Wardensec-Authority-Notary",
      "Wardensec-Checks",
      "Wardensec-Advisories-Fetch",
      "Wardensec-Sbom-Export",
    ],
    "Removed; the state bucket and its key stay until their retention ends. Your own endpoints are left as they are.",
  ),
  stack(
    "wardensec-edge.yaml",
    "hub",
    "The console endpoint: a load balancer that signs every request in with Amazon Cognito, its certificate, firewall association, alarms and the signing page.",
    ["wardensec-signer"],
    "Uninstall turns off deletion protection on the load balancer through CloudFormation before deleting the stack. Access logs and certificate validation records stay.",
  ),
  stack(
    "wardensec-address.yaml",
    "hub",
    "Sets up console DNS if a new zone is needed.",
    [],
    "Uninstall deletes the zone once the parent DNS owner has removed its delegation, checked at the parent's servers and public resolvers.",
    "domain_elsewhere",
  ),
  stack(
    "wardensec-cluster.yaml",
    "hub",
    "Warden's node group. The stack reuses an existing Pod Identity agent or OIDC provider and adds one only if missing.",
    ["wardensec-node"],
    "Warden's node group is removed. An existing Pod Identity agent and the OIDC provider are kept. Uninstall stops first while a Warden node is a target of your load balancers.",
  ),
  stack(
    "wardensec-ecs.yaml",
    "hub",
    "Only when Warden is hosted on ECS instead of EKS: its own network, the cluster named wardensec, the console, scanner, live-event, preview and egress tasks, the scan schedule and the roles those tasks run under.",
    [
      "Wardensec-Ecs-Exec",
      "Wardensec-Ecs-Exec-Scanner",
      "Wardensec-Ecs-Exec-Worker",
      "Wardensec-Ecs-Preview",
      "Wardensec-Ecs-Egress",
      "Wardensec-Ecs-Schedule",
    ],
    "Removed by the uninstall, after the console endpoint and Defend and before Warden's main stack.",
    "optional",
  ),
  stack(
    "wardensec-defend.yaml",
    "hub",
    "Part of a Defend deployment: an isolated network and the one function that carries out a signed act.",
    ["Wardensec-Defend-Verifier"],
    "Removed, only after every Defend action is undone.",
    "defend",
  ),
  stack(
    "wardensec-defend-cluster.yaml",
    "hub",
    "Part of a Defend deployment: the cluster half of Defend's guard.",
    [],
    "Removed with Defend.",
    "defend",
  ),
  stack(
    "wardensec-flowlogs.yaml",
    "hub",
    "Optional: flow-log queries Warden's read role runs, capped by your budget.",
    [],
    "Removed.",
    "optional",
  ),
  stack(
    "wardensec-hub-global.yaml",
    "hub_global",
    "Event rules for changes to Warden's IAM roles, policies and event forwarding send to a topic that needs a subscriber. The global watchers step adds the DNS event rules when you supply the console zone IDs.",
    [],
    "Removed.",
  ),
  stack(
    "wardensec-org.yaml",
    "hub",
    "With an organization only: the guard and the StackSet that puts the member roles in each account.",
    [],
    "Removed.",
    "optional",
  ),
  stack(
    "wardensec-member.yaml",
    "member",
    "One read-only role and one event forwarder in each watched account, and the optional SBOM export's role in the one that administers Inspector.",
    ["Wardensec-Spoke-ReadOnly", "Wardensec-Trail-Forward", "Wardensec-Sbom-Export"],
    "Removed; outside an organization, an approver task with its link.",
  ),
  stack(
    "wardensec-spoke.yaml",
    "member",
    "The read-only role in an account watched before the member template.",
    ["Wardensec-Spoke-ReadOnly"],
    "Removed.",
    "optional",
  ),
  stack(
    "wardensec-member-fence-admin.yaml",
    "member",
    "The member administrator owns the execution role, signing configuration and retained session cutoff policy.",
    ["Wardensec-MemberExec"],
    "The member administrator removes it after checking which identities still use the session cutoff policy.",
    "defend",
  ),
  stack(
    "wardensec-member-defend.yaml",
    "member",
    "Only in the accounts Defend covers: the roles Defend uses to act.",
    ["Wardensec-Defend-Act", "Wardensec-Defend-K8s", "Wardensec-Defend-FenceWriter"],
    "Removed after every Defend action has ended.",
    "defend",
  ),
]);

export const WORKLOAD_ROWS: readonly WorkloadRow[] = Object.freeze([
  Object.freeze({
    name: "wardensec",
    kind: "CronJob",
    what: "The scanner, up to 288 pods per day: a quick look at what changed, a change check when that finds something new, the hourly change check, the daily full scan when due. Fixed rules decide every finding and case.",
    service_account: "wardensec",
  }),
  Object.freeze({
    name: "wardensec-console",
    kind: "Deployment",
    what: "The console, reachable only through the console endpoint. No write to AWS or Kubernetes.",
    service_account: "wardensec-console",
  }),
  Object.freeze({
    name: "wardensec-egress",
    kind: "Deployment",
    what: "The egress proxy: the pods' only way to hosts outside the cluster that no AWS endpoint serves. It reaches only the hosts on its list, on 443, and holds no identity and no secret.",
    service_account: "wardensec-egress",
  }),
  Object.freeze({
    name: "wardensec-lane",
    kind: "Deployment",
    what: "The live-event reader, one pod. It reads forwarded AWS events. Settings shows which sources have recent receipts. Same identity as the scanner.",
    service_account: "wardensec",
  }),
  Object.freeze({
    name: "wardensec-preview",
    kind: "Deployment",
    what: "One pod serves queued rule previews from stored events. Same identity as the scanner.",
    service_account: "wardensec",
  }),
] as const);

export interface ClusterObjectRow {
  readonly kind: string;
  readonly names: readonly string[];
  readonly what: string;
}

/** Warden's cluster-wide objects and add-on, held equal to the chart and cluster template by the test, and what each grants or guards. */
export const CLUSTER_OBJECT_ROWS: readonly ClusterObjectRow[] = Object.freeze([
  { kind: "Namespace", names: ["wardensec"], what: "Holds every namespaced object above." },
  {
    kind: "ClusterRole",
    names: ["wardensec-gate"],
    what: "The install service: change namespace wardensec, read Warden's named roles, bindings and admission policies, and cluster-wide get on services and discovery.k8s.io endpointslices named kubernetes.",
  },
  {
    kind: "ClusterRole",
    names: ["wardensec-retire"],
    what: "Removal: read Warden's named cluster objects.",
  },
  {
    kind: "ClusterRole",
    names: ["wardensec-installer-read"],
    what: "Installers: read Warden's named cluster objects.",
  },
  {
    kind: "ClusterRole",
    names: ["wardensec-reader"],
    what: "The scanner: get and list cluster resources, never a Secret or a subresource.",
  },
  {
    kind: "ClusterRoleBinding",
    names: ["wardensec-gate", "wardensec-breakglass", "wardensec-retire", "wardensec-installer-read"],
    what: "Bind the roles above to groups wardensec-gate and wardensec-breakglass (both to wardensec-gate), wardensec-retire and wardensec-installers.",
  },
  {
    kind: "ClusterRoleBinding",
    names: ["wardensec-reader"],
    what: "Binds wardensec-reader to ServiceAccount wardensec/wardensec, the scanner's only cluster-wide grant.",
  },
  {
    kind: "ValidatingAdmissionPolicy",
    names: ["wardensec-guard", "wardensec-guard-connect", "wardensec-images", "wardensec-namespace"],
    what: "Guard namespace wardensec and its own Namespace object only.",
  },
  {
    kind: "ValidatingAdmissionPolicy",
    names: ["wardensec-guard-shared"],
    what: "Cluster-wide: protects Warden grants, identities, secret paths and target groups outside wardensec, prevents the console from starting workloads and protects the self-test namespace. It admits a request it cannot evaluate.",
  },
  {
    kind: "ValidatingAdmissionPolicyBinding",
    names: [
      "wardensec-guard",
      "wardensec-guard-connect",
      "wardensec-images",
      "wardensec-namespace",
      "wardensec-guard-shared",
    ],
    what: "One for each policy above, with the same scope.",
  },
  {
    kind: "EKS add-on",
    names: ["eks-pod-identity-agent"],
    what: "EKS Pod Identity agent: the scanner's and the console's AWS credentials; added only if the cluster has none.",
  },
] as const);

/** What the embedded install uses in the cluster and does not install. */
export const CLUSTER_DEPENDENCIES: readonly string[] = Object.freeze([
  "AWS Load Balancer Controller (kube-system/aws-load-balancer-controller): registers the console's pods through TargetGroupBinding wardensec-console.",
  "External Secrets controller (ESO): copies wardensec/* secrets into namespace wardensec through its SecretStore and ExternalSecrets.",
  "Amazon VPC CNI with pod security groups: the console pods' own network interfaces.",
]);

export interface AnswerLine {
  readonly title: string;
  readonly text: string;
}

/** The straight answer on permissions, with who else can change Warden read live beside it. */
export const SHORT_ANSWER: readonly AnswerLine[] = Object.freeze([
  {
    title: "To watch",
    text: "AWS's own read-only policies SecurityAudit and ViewOnlyAccess, a short list of extra reads, and explicit denies on secret values, object contents and other data. The watcher writes only its own records. It never writes to your resources.",
  },
  {
    title: "The AI agents",
    text: INSTALLED_MODEL_CHOICE,
  },
  {
    title: "To defend (optional)",
    text: "Defend uses a separate role for a fixed list of reversible actions. It acts on one target for a limited time, only after a person signs that action or a standing order with a passkey. It acts automatically only within the limits of that order. Most actions undo themselves when their time ends unless a person renews them; removed snapshot or image sharing stays off.",
  },
  {
    title: "Who else can change Warden",
    text: "In a single account, your administrators and anyone allowed to update Warden's stacks or functions (AWS's PowerUserAccess allows both). Warden records the changes it detects.",
  },
  {
    title: "Sent to the vendor",
    text: "Nothing. The only outside contacts are downloads: a signed release or rule pack when a person asks and, unless an approver turned it off, the public advisory feed every 15 minutes: the same files every install downloads. The hosts that serve them see the address, from your AWS region's shared pool, and the time.",
  },
]);

export interface WhereItLives {
  readonly v: 1;
  readonly places: readonly { readonly place: Place; readonly words: string }[];
  readonly answer: readonly AnswerLine[];
  readonly stacks: readonly StackRow[];
  readonly workloads: readonly WorkloadRow[];
  readonly cluster_objects: readonly ClusterObjectRow[];
  readonly cluster_dependencies: readonly string[];
  readonly identities: readonly IdentityRow[];
}

/** The release store as an ECS install uses it: setup stocks the image, and no chart. */
export const ECS_RELEASE_STORE = RELEASE_STORE_WHAT.replace(
  "the bucket and the image and chart repositories the installer stocks",
  "the bucket and the image repository the installer stocks, and a second repository that stays empty on ECS",
);

/** Whether an inventory is an ECS install's: it lists the wardensec-ecs stack's resources. */
export function inventoryHosting(inv: { readonly rows: readonly { readonly origin: string }[] }): "ecs" | undefined {
  return inv.rows.some((r) => r.origin === "stack:wardensec-ecs") ? "ecs" : undefined;
}

// These roles are conditional on EKS in the hub, gate and cluster templates.
const EKS_ROLES = new Set([
  "wardensec-node",
  "wardensec-secrets-reader",
  "Wardensec-Gate-Kube",
  "Wardensec-Gate-Retire-Kube",
  "Wardensec-Defend-K8s",
  "wardensec-pod-scanner",
  "wardensec-pod-console",
]);

/** The placement data shared by the page, plain text and release file. */
export function whereItLives(installedScanner = true, hosting?: "ecs", state?: FoldState | null): WhereItLives {
  const signed = enabledModelChoices(state);
  const access = signed
    .map(
      ({ ref, target }) =>
        `${modelLaneRoleName(ref.lane, ref.revision)} · ${target.grants.map((g) => `${g.action} on ${g.resources.join(", ")}${g.profileArn ? ` only through ${g.profileArn}` : ""}${g.requestedRegion ? ` when aws:RequestedRegion is ${g.requestedRegion}` : ""}`).join(". ")}`,
    )
    .join(". ");
  const ecs = hosting === "ecs";
  const available = (name: string) =>
    (!installedScanner || (name !== "Wardensec-Agent-Invoke" && !MODEL_LANE_ROLES.includes(name))) &&
    (!ecs || !EKS_ROLES.has(name));
  return {
    v: 1,
    places: (Object.keys(PLACE_WORDS) as Place[]).map((place) => ({ place, words: PLACE_WORDS[place] })),
    answer: access
      ? SHORT_ANSWER.map((row) =>
          row.text === INSTALLED_MODEL_CHOICE
            ? { ...row, text: `Signed access through the private Bedrock endpoint. ${access}` }
            : row,
        )
      : SHORT_ANSWER,
    stacks: STACK_ROWS.filter(
      (row) => !ecs || (row.stack !== "wardensec-cluster" && row.stack !== "wardensec-defend-cluster"),
    ).map((row) => ({
      ...row,
      what:
        row.stack === "wardensec-base-deploy"
          ? deployWindowPolicyWords(ecs ? "ecs" : "eks")
          : ecs && row.stack === "wardensec-release"
            ? ECS_RELEASE_STORE
            : row.what,
      runs_as: row.runs_as.filter(available),
      template: stackExecutionFor(row.template, hosting).template,
    })),
    workloads: ecs ? [] : WORKLOAD_ROWS,
    cluster_objects: ecs ? [] : CLUSTER_OBJECT_ROWS,
    cluster_dependencies: ecs ? [] : CLUSTER_DEPENDENCIES,
    identities: IDENTITY_ROWS.flatMap((row) => {
      const names = row.names.filter(available);
      if (names.length === 0 || (ecs && row.kind === "k8s")) return [];
      const who = ecs && names.includes("Wardensec-Console") ? "The console tasks" : row.who;
      const write = ecs
        ? row.write.replace(DEPLOY_STAYS_WIDER, DEPLOY_STAYS_WIDER_ECS).replace(EKS_TAGGING_DISCLOSURE, "")
        : row.write;
      return [{ ...row, names, who, write }];
    }),
  };
}

/** The same data as plain text lines, for `warden footprint --plain`. */
export function whereItLivesLines(w: WhereItLives = whereItLives(), columns = 100): string[] {
  const out: string[] = ["WHERE IT LIVES", ""];
  for (const a of w.answer) out.push(`${a.title}: ${a.text}`);
  for (const p of w.places) {
    const rows = w.stacks.filter((s) => s.place === p.place);
    const work = p.place === "cluster" ? w.workloads : [];
    const objects = p.place === "cluster" ? w.cluster_objects : [];
    const deps = p.place === "cluster" ? w.cluster_dependencies : [];
    if (rows.length === 0 && work.length === 0 && objects.length === 0 && deps.length === 0) continue;
    out.push("", p.words.toUpperCase());
    for (const s of rows) {
      out.push(
        `  ${s.stack}  ${s.what} CloudFormation execution: ${s.execution}. Roles created by the stack: ${s.runs_as.join(", ") || "none"}. Recovery: ${s.recovery} Uninstall: ${s.uninstall}`,
      );
    }
    for (const k of work) out.push(`  ${k.kind} ${k.name}  ${k.what} Runs as: ServiceAccount ${k.service_account}.`);
    if (objects.length > 0) {
      out.push("", "CLUSTER-WIDE OBJECTS");
      for (const o of objects) out.push(`  ${o.kind} ${o.names.join(", ")}  ${o.what}`);
    }
    if (deps.length > 0) {
      out.push("", "USES, NOT INSTALLED BY WARDEN", ...deps.map((line) => `  ${line}`));
    }
  }
  // One block per identity: the name, then its four facts under fixed labels, each wrapped beside its label.
  const identities = w.identities.flatMap((row) => [
    "",
    row.names.join(", "),
    ...(
      [
        ["Used by", row.who],
        ["Reads", row.read],
        ["Writes", row.write],
        ["Never", row.never],
      ] as const
    ).map(([label, text]) => `  ${label.padEnd(7)}  ${text}`),
  ]);
  return wrapLines([...out, "", "IDENTITIES", ...identities], columns);
}
