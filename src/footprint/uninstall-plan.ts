import { ACTION_WORDS, undoTodayWords } from "../defend/words.js";
import { FENCE_POLICY_KIND, FENCE_POLICY_LOGICAL_ID } from "../verifier/actions/fence.js";
import { RETAINED_STORAGE_BASIS, retainedStorageReference } from "./list-prices.js";
import { withheldIdWords } from "./physical-id-words.js";
import { fenceAttachmentWords } from "./uninstall-words.js";
// The uninstall plan (and 4.4; 2.7): the install inventory turned into an ordered removal, with what stays said before
// anything starts.

import { isWithheldId } from "../awslite/svc/physical-id.js";
import { GATE_STACK_NAMES } from "../gate/api.js";
import { RELEASE_FOUNDATION_STACK, STACK_NAMES } from "../install/contract.js";
import { defendAccessIndex, KUBE_CLUSTER, KUBE_UID } from "../install/kube/identity.js";
import { memberAuditRegion } from "../install/regional-audit.js";
import { RETIRING_PARAMETERS, SERIAL_RETIRING_PARAMETERS } from "../install/release-parameters.js";
import type { RemovalTargets } from "../install/removal-target.js";
import { displayNameOf } from "../normalise/handles.js";
import { displayName } from "../render/escape.js";
import { elsewhereOwned } from "./after-uninstall-scope.js";
import { stackSetOf, templateOfStack } from "./expected.js";
import { inventoryPriceBasis } from "./list-prices.js";
import {
  type OrganizationHandoff,
  type OrganizationState,
  organizationEndLines,
  organizationHandoffLines,
} from "./organization-words.js";
import { type FootprintRow, type InstallInventory, isAwsPlace, type Place } from "./record.js";
import {
  AWS_KEEPS,
  EDGE_LOGS,
  edgeLogsOfHub,
  inventoryTrail,
  KEEPER_DECIDES,
  LEFT_BY_DELETE,
  STACK_RETAINS,
  type Survivor,
  type SurvivorReason,
  survivorsOf,
  type TrailChoice,
  type TrailFacts,
  type TrailOutcome,
  taskRevisionLines,
  templateKey,
} from "./survivors.js";
import { KEEP_CONTROLLERS } from "./uninstall-controllers.js";
import type { NamespaceInventory } from "./uninstall-namespace.js";
import {
  APPLIER_CUSTODY_AFTER_REMOVAL,
  AUTHORITY_ACCESS_AFTER_HUB,
  AUTHORITY_LOCK_PLAN,
  AUTHORITY_NOTIFICATION,
  BUCKET_CONTENTS,
  clusterGrantsStay,
  clusterSettingsStay,
  DECOYS_MAY_STAY,
  DEFEND_EMPTY,
  defendLeftovers,
  FINDINGS_ACCESS_AFTER_HUB,
  INCOMPLETE_SCAN,
  KEPT_IN_CLUSTER_COMMANDS,
  keptResourceText,
  namespacedGrantsStay,
  namespaceStays,
  nodeAccessEntryStays,
  retiringLine,
  SCANNER_STOP_STEP,
  STATE_NOTIFICATION,
  uncheckedStays,
  VERIFY_INCOMPLETE,
  validationRecordStays,
  validationRecordsStay,
} from "./uninstall-words.js";
import type { TemplateName } from "./why.js";

/** Where each template's stack falls in the removal, lowest first: the reverse of install order. */
export const REMOVAL_ORDER: Readonly<Record<TemplateName, number>> = Object.freeze({
  org: 0,
  "member-defend": 1,
  "member-fence-admin": 2,
  member: 2,
  flowlogs: 3,
  spoke: 4,
  "defend-cluster": 5,
  edge: 6,
  address: 7,
  cluster: 8,
  defend: 9,
  "hub-global": 10,
  hub: 11,
  // The ECS stack goes after the hub (RETIRE_STACK_ORDER): the hub's checks function and security group stand in its VPC.
  ecs: 12,
  gate: 13,
  applier: 13.5,
  release: 14,
  "base-deploy": 15,
  "base-deploy-ecs": 15,
  boundaries: 16,
  "base-sign-in": 17,
  base: 18,
  "release-foundation": 20,
});

/** The management account's stack: its administrator removes it, so the plan hands it off instead of numbering it. */
const ORG_STACK_PART: TemplateName = "org";
/** The template wardensec-org deploys by StackSet to the member accounts, which goes with that stack. */
const MEMBER_PART: TemplateName = "member";
/**
 * The deploy role's policies, beside the base: the administrator deletes them after the gate and the release store, once
 * no deploy window is open (every delete under the role closes its own, and the release store's is the last).
 * The release foundation keeps the fuse available until the role in the base is gone.
 */
const BASE_DEPLOY_PART: TemplateName = "base-deploy";
/**
 * The release store's bucket is emptied and its repositories are prepared before the gate goes.
 * The administrator then deletes the store as Wardensec-Deploy before removing the deploy role's policies.
 */
const RELEASE_PART: TemplateName = "release";

/** The templates launched as StackSets: their instances go before the StackSet itself. */
const STACKSET_PARTS: ReadonlySet<string> = new Set(["member", "member-defend"]);

/** Resources whose deletion protection would fail their stack's delete: turned off first. */
export const DELETION_PROTECTED: ReadonlySet<string> = new Set(["edge/Alb", "base/UserPool"]);

/** Buckets and repositories CloudFormation cannot delete while they hold anything: emptied first. */
export const EMPTY_BEFORE_DELETE: ReadonlySet<string> = new Set([
  "release/ChartRepository",
  "release/ImageRepository",
  "release/ReleaseBucket",
  "release-foundation/ReleaseBucket",
]);

/** The label every chart object carries; the retire step deletes by it (src/gate/retire RETIRE_LABEL). */
export const WARDEN_LABEL = "app.kubernetes.io/part-of=wardensec";

const BASE_STACK = "wardensec-base";
const MEMBER_STACKSET = "wardensec-member";
/** What wardensec-org names its policies (wardensec-org.yaml), by their logical ids. */
const ORG_POLICY_NAMES: Readonly<Record<string, string>> = Object.freeze({
  GuardHubPolicy: "Wardensec-Guard-Hub",
  InstallGuardPolicy: "Wardensec-Install-Guard",
  GuardMemberPolicy: "Wardensec-Guard-Member",
  NoDataPolicy: "Wardensec-NoData",
});
const BASE_DEPLOY_STACK = "wardensec-base-deploy";
const RELEASE_STACK = "wardensec-release";

export interface DefendHolds {
  readonly on: boolean;
  /**
   * Defend items live now: acts holding something that has not been reverted, and plan tranches taken and not yet done,
   * whose next step may still start (plan-holds.ts defendHeldCount).
   */
  readonly live_items: number;
  readonly acts?: readonly { readonly act12: string; readonly action: string; readonly plan?: boolean }[];
}

export function holdInstructions(acts: DefendHolds["acts"]): string[] {
  const lines: string[] = [];
  const grouped = new Map<string, { effects: Set<string>; plan: boolean }>();
  for (const { act12, action, plan } of acts ?? []) {
    if (!/^[0-9a-f]{12}$/.test(act12)) continue;
    const words = Object.entries(ACTION_WORDS).find(([id]) => id === action)?.[1];
    const group = grouped.get(act12) ?? { effects: new Set<string>(), plan: false };
    group.effects.add(`(${words?.name ?? "active containment"}). ${words?.does ?? "Review the target in Defend."}`);
    group.plan ||= plan === true;
    grouped.set(act12, group);
  }
  for (const [act12, { effects, plan }] of grouped) {
    lines.push(`Defend is holding ${act12} ${[...effects].join(" ")}`, undoTodayWords(act12, plan));
  }
  if (!lines.length)
    lines.push(
      "Defend can hold access to a role, a user or an instance, or have an unfinished plan. Run warden verify --defend to review the active actions. Use Undo now in Defend for a signed release.",
    );
  lines.push("Once Defend confirms the release, run warden uninstall --wait again.");
  return lines;
}

export interface UninstallPlanInput {
  readonly inventory: InstallInventory;
  /** What Defend holds, or null when it was not read: the plan then refuses, it never assumes nothing is held. */
  readonly defend: DefendHolds | null;
  /** The hub account's wardensec-trail facts; undefined when the install created no trail, null when not read. */
  /** Live administrator read. Null or omitted means attachment use could not be verified. */
  readonly fence_attachments?: readonly string[] | null;
  readonly trail?: TrailFacts | null;
  readonly trail_choice?: TrailChoice;
  readonly stack_targets?: RemovalTargets;
  /**
   * Whether the hub stack's DefendEnabled is "yes", the template's own condition for the state bucket's notification
   * (wardensec-hub.yaml StateBucket): the same before and after Defend's stack is deleted. Undefined where the hub's
   * parameters are not read (the console's preview): the Defend stack's presence in the inventory stands in for it.
   */
  readonly state_notification?: boolean;
  /**
   * Whether the hub stack names an organization (its OrgId), whatever member rows the scan holds. Undefined where the
   * hub's parameters are not read: the organization's work is then said as possible.
   */
  readonly organization?: boolean;
  /**
   * Number the steps as v0.1.0 did, for a removal approved under it: wardensec-org and Watch's member stacks among
   * them, each stack by the name AWS gave it. Its approval and its progress are bound to that sequence.
   */
  readonly earlier_steps?: true;
}

/** The hub's OrgId as the plan takes it: empty is a single account, and a hub without the parameter says nothing. */
export const organizationOf = (parameters: Readonly<Record<string, string>>): { readonly organization?: boolean } =>
  parameters.OrgId === undefined ? {} : { organization: parameters.OrgId.trim() !== "" };

export type PlanPhase = "defend" | "decommission" | "kubernetes" | "lazy_aws" | "stacks" | "proof";

/** What a plan can ask for. Each has an act or a person behind it. */
export type PlannedAction =
  | "undo_defend_holds"
  | "sign_defend_disable"
  | "sign_decommission"
  | "confirm_decommission"
  | "remove_namespaced_objects"
  | "keep_cluster_scoped"
  | "delete_cluster_scoped"
  | "delete_stackset_instances"
  | "delete_stackset"
  | "turn_off_deletion_protection"
  | "empty_before_delete"
  | "delete_stack"
  | "delete_retained"
  | "schedule_key_deletion"
  | "delete_trail"
  | "after_uninstall_proof";

/** Verbs the saved progress format still names. No plan makes such a step, and nothing here could run one. */
export type UnplannedAction =
  | "delete_quarantine_policy"
  | "delete_isolation_group"
  | "delete_fence_policy"
  | "delete_block_set";

/** Every verb a saved progress record may name. */
export type PlanAction = PlannedAction | UnplannedAction;

/** Who does a step: a keeper signs, an AWS administrator acts in the console, the retire functions run the rest. */
export type StepBy = "keeper" | "administrator" | "retire";

export interface PlanStep {
  readonly n: number;
  readonly phase: PlanPhase;
  readonly action: PlannedAction;
  readonly by: StepBy;
  readonly place: Place | null;
  readonly target: string;
  /** The resource type, for the steps that act on one resource a stack declared; null otherwise. */
  readonly kind: string | null;
  /** The live id when the inventory has one (a physical id, a ledger id, an ARN). */
  readonly id: string | null;
  /** How many resources, accounts or items the step covers; null when not known. */
  readonly count: number | null;
  readonly usd_month: number | null;
  /** True when `id` (or a place's namespace) is estate text. */
  readonly quarantined: boolean;
  readonly release_parameters?: Readonly<Record<string, string>>;
  readonly kube_objects?: readonly string[];
}

export type PlanRefusal = "DEFEND_ITEMS_LIVE" | "DEFEND_NOT_READ" | "INVENTORY_INCOMPLETE";

const RECEIPT_CLEANUP = {
  action: "drain_create_receipts",
  by: "retire",
  role: "Wardensec-Gate-Retire",
  prefix: "gate/create-receipts/",
} as const;

export interface UninstallPlan {
  readonly v: 1;
  readonly install_id: string;
  readonly release: string;
  readonly inventory_at: string;
  /** Non-null: the run must not start; `offer` names the act that clears it. */
  readonly refusal: PlanRefusal | null;
  readonly offer: "defend.undo_all" | null;
  readonly held_acts?: DefendHolds["acts"];
  /** Preparation between numbered steps. Keep the existing approval hashes and progress numbers. */
  readonly receipt_cleanup?: typeof RECEIPT_CLEANUP & {
    readonly after_confirmation: number;
    readonly before_drain: number;
  };
  readonly steps: readonly PlanStep[];
  readonly survivors: readonly Survivor[];
  readonly fence_attachments?: readonly string[] | null;
  /** The kept state bucket keeps the notification the hub set on it (UninstallPlanInput.state_notification). */
  readonly state_notification?: boolean;
  /** The management account's work, beside the steps and never one of them. Absent for a single account. */
  readonly handoff?: OrganizationHandoff;
  readonly trail: TrailOutcome;
  /** Whether every place was read; when not, the plan cannot name what is in the places listed here. */
  readonly complete: boolean;
  readonly not_read: InstallInventory["unread"];
  readonly price_basis: string;
  readonly usd_month_removed: number;
  readonly usd_month_kept: number;
}

type Draft = Omit<PlanStep, "n" | "kind"> & { readonly kind?: string };

function utcWords(iso: string): string {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return iso;
  const d = new Date(t).toISOString();
  return `${d.slice(11, 16)} UTC on ${d.slice(0, 10)}`;
}

const sum = (rows: readonly { usd_month: number | null }[]): number | null => {
  const priced = rows.filter((r) => r.usd_month !== null);
  return priced.length === 0 ? null : priced.reduce((a, r) => a + (r.usd_month ?? 0), 0);
};

const placeKey = (p: Place): string =>
  isAwsPlace(p) ? `a|${p.account}|${p.region}` : `k|${p.cluster}|${p.namespace ?? ""}`;

function defendSteps(defend: DefendHolds | null): Draft[] {
  const out: Draft[] = [];
  const base = { phase: "defend" as const, id: null, usd_month: null, quarantined: false };
  if (defend === null || defend.live_items > 0) {
    out.push({
      ...base,
      action: "undo_defend_holds",
      by: "keeper",
      place: null,
      target: "defend.undo_all",
      count: defend === null ? null : defend.live_items,
    });
  }
  // Defend on or off, the one signature asked is the decommission: once it is in force the removal stops Defend's
  // stacks with the rest, so no `defend.disable` is asked first.
  return out;
}

/** The organization's own stack, policies and member accounts as the inventory shows them; undefined for one account. */
export function organizationHandoff(
  inv: InstallInventory,
  organization: boolean | undefined,
): OrganizationHandoff | undefined {
  const rows = inv.rows.filter((r) => r.origin.startsWith("stack:"));
  const org = rows.filter((r) => r.part === ORG_STACK_PART);
  const members = rows.filter((r) => {
    const name = r.origin.slice("stack:".length);
    return (stackSetOf(name) ?? name) === MEMBER_STACKSET && isAwsPlace(r.place);
  });
  const home = rows.find((r) => r.origin === `stack:${STACK_NAMES.hub}`)?.place;
  // Another administrator's stack in another account shows an organization, whatever the hub names.
  const beyond = home !== undefined && isAwsPlace(home) && rows.some((r) => elsewhereOwned(r, home.account));
  if (rows.length === 0 || (org.length === 0 && members.length === 0 && !beyond && organization === false))
    return undefined;
  const place = org.map((r) => r.place).find(isAwsPlace) ?? null;
  return {
    stack: org.length === 0 ? null : { place, resources: org.length },
    policies: org.flatMap((r) =>
      r.kind === "AWS::Organizations::Policy" && Object.hasOwn(ORG_POLICY_NAMES, r.name)
        ? [{ name: ORG_POLICY_NAMES[r.name] ?? r.name, id: r.id }]
        : [],
    ),
    member_accounts: [...new Set(members.flatMap((r) => (isAwsPlace(r.place) ? [r.place.account] : [])))].sort(),
  };
}

/** Whether the organization's work is among the plan's numbered steps, as only v0.1.0's sequence has it. */
const organizationNumbered = (plan: UninstallPlan): boolean =>
  plan.steps.some((s) => s.target === STACK_NAMES.org || (stackSetOf(s.target) ?? s.target) === MEMBER_STACKSET);

function decommissionSteps(inv: InstallInventory): Draft[] {
  const policies = inv.rows.filter(
    (r) =>
      r.origin === "stack:wardensec-org" &&
      r.name === "InstallGuardPolicy" &&
      r.kind === "AWS::Organizations::Policy" &&
      /^p-[a-z0-9]{8,128}$/.test(r.id),
  );
  const guard = policies.length === 1 ? (policies[0]?.id ?? null) : null;
  const base = {
    phase: "decommission" as const,
    place: null,
    id: null,
    count: null,
    usd_month: null,
    quarantined: false,
  };
  return [
    { ...base, action: "sign_decommission", by: "keeper", target: "install.decommission" },
    { ...base, action: "confirm_decommission", by: "administrator", target: "install.decommission", id: guard },
  ];
}

export function approvedKubeObjects(inv: InstallInventory, cluster: string): string[] {
  return inv.rows
    .flatMap((r) => {
      if (
        r.origin !== "chart" ||
        r.state !== "present" ||
        r.quarantined ||
        !KUBE_UID.test(r.id) ||
        !KUBE_CLUSTER.test(cluster) ||
        isAwsPlace(r.place) ||
        r.place.cluster !== cluster
      )
        return [];
      const kind = r.kind.split("/").at(-1);
      if (!kind || !/^[A-Za-z]{1,64}$/.test(kind) || !/^[a-z0-9][a-z0-9.-]{0,252}$/.test(r.name)) return [];
      if (
        r.place.namespace !== "wardensec" &&
        defendAccessIndex({ kind, name: r.name, namespace: r.place.namespace }) < 0
      )
        return [];
      if (
        kind === "Namespace" ||
        (r.place.namespace === "wardensec" && r.name === "retire" && (kind === "Role" || kind === "RoleBinding"))
      )
        return [];
      return [`${cluster}/${kind}/${r.place.namespace ?? ""}/${r.name}/${r.id}`];
    })
    .sort();
}

function kubernetesSteps(inv: InstallInventory): Draft[] {
  const out: Draft[] = [];
  const chart = [...inv.rows, ...inv.drift.missing].filter((r) => r.origin === "chart");
  const clusters = [...new Set(chart.flatMap((r) => (isAwsPlace(r.place) ? [] : [r.place.cluster])))].sort();
  for (const cluster of clusters) {
    const here = chart.filter((r) => !isAwsPlace(r.place) && r.place.cluster === cluster);
    const approved = approvedKubeObjects(inv, cluster);
    const namespaces = [
      ...new Set(here.flatMap((r) => (!isAwsPlace(r.place) && r.place.namespace !== null ? [r.place.namespace] : []))),
    ].sort();
    for (const ns of namespaces) {
      const objects = approved.filter((object) => object.split("/")[2] === ns);
      const inNs = inv.rows.filter(
        (r) =>
          r.origin === "chart" &&
          !isAwsPlace(r.place) &&
          r.place.cluster === cluster &&
          r.place.namespace === ns &&
          objects.includes(`${cluster}/${r.kind.split("/").at(-1)}/${ns}/${r.name}/${r.id}`),
      );
      out.push({
        phase: "kubernetes",
        action: "remove_namespaced_objects",
        by: "retire",
        place: { cluster, namespace: null },
        target: ns,
        id: null,
        count: inNs.length,
        kube_objects: objects,
        usd_month: sum(inNs),
        quarantined: false,
      });
    }
    const scoped = approved.filter((id) => id.split("/")[2] === "");
    out.push({
      phase: "kubernetes",
      action: scoped.length ? "delete_cluster_scoped" : "keep_cluster_scoped",
      by: "retire",
      place: { cluster, namespace: null },
      target: WARDEN_LABEL,
      id: null,
      count: scoped.length,
      kube_objects: scoped,
      usd_month: null,
      quarantined: false,
    });
  }
  return out;
}

interface StackGroup {
  /** The stack's own name, or the StackSet's for the instances AWS names after it. */
  readonly name: string;
  /** Instances of a StackSet: never the stack of the same name that Warden launches in its own account. */
  readonly instances: boolean;
  readonly part: TemplateName;
  readonly rows: FootprintRow[];
  readonly extra: FootprintRow[];
}

function groupOf(origin: string, earlier: boolean): { key: string; name: string; instances: boolean } {
  const physical = origin.slice("stack:".length);
  const set = earlier ? null : stackSetOf(physical);
  return set === null
    ? { key: physical, name: physical, instances: false }
    : { key: `StackSet ${set}`, name: set, instances: true };
}

function stackGroups(inv: InstallInventory, earlier: boolean): StackGroup[] {
  const groups = new Map<string, StackGroup>();
  for (const r of inv.rows) {
    if (r.state === "not_read" || !r.origin.startsWith("stack:")) continue;
    if (!Object.hasOwn(REMOVAL_ORDER, r.part)) throw new TypeError("a stack row of a part the plan cannot place");
    const { key, name, instances } = groupOf(r.origin, earlier);
    const g = groups.get(key) ?? { name, instances, part: r.part as TemplateName, rows: [], extra: [] };
    if (g.part !== r.part) throw new TypeError("one stack name launched from two templates");
    g.rows.push(r);
    groups.set(key, g);
  }
  // Undeclared resources inside a Warden stack go with the stack.
  for (const r of inv.drift.unexpected) {
    if (r.state === "not_read" || !r.origin.startsWith("stack:")) continue;
    groups.get(groupOf(r.origin, earlier).key)?.extra.push(r);
  }
  return [...groups.values()].sort(
    (a, b) => REMOVAL_ORDER[a.part] - REMOVAL_ORDER[b.part] || a.name.localeCompare(b.name),
  );
}

const firstPlace = (rows: readonly FootprintRow[]): Place | null => rows[0]?.place ?? null;
function stackIdPlace(id: string | null | undefined): Place | null {
  const parts = id?.split(":");
  return parts?.[3] && parts[4] ? { region: parts[3], account: parts[4] } : null;
}

const rowId = (r: FootprintRow): string | null => (r.id === "" ? null : r.id);

/**
 * The stack phase's steps. `only` restricts them to the stacks of those templates, every one the administrator's own
 * (the front door's removal: `warden edge remove`), with none of the steps that come before the gate's delete.
 */
function stackSteps(
  inv: InstallInventory,
  trail: TrailOutcome,
  only?: ReadonlySet<TemplateName>,
  targets?: RemovalTargets,
  earlier = false,
): Draft[] {
  const out: Draft[] = [];
  const fresh = !!targets?.[RELEASE_FOUNDATION_STACK];
  const step = (d: Omit<Draft, "phase" | "by"> & { by?: StepBy }): void => {
    out.push({ phase: "stacks", by: "retire", ...d, ...(only === undefined ? {} : { by: "administrator" }) });
  };
  const keyed = (g: StackGroup, set: ReadonlySet<string>) =>
    g.rows.filter((r) => {
      const k = templateKey(r);
      return k !== null && set.has(k);
    });
  const empties = (g: StackGroup): void => {
    for (const r of keyed(g, EMPTY_BEFORE_DELETE)) {
      if (fresh && g.part === RELEASE_PART && r.kind === "AWS::S3::Bucket") continue;
      step({
        action: "empty_before_delete",
        by: "administrator",
        ...(r.kind === "AWS::ECR::Repository"
          ? { release_parameters: fresh ? SERIAL_RETIRING_PARAMETERS : RETIRING_PARAMETERS }
          : {}),
        kind: r.kind,
        place: r.place,
        target: r.name,
        id: rowId(r),
        count: 1,
        usd_month: null,
        quarantined: r.quarantined,
      });
    }
  };
  // The scan can still record Defend's executor here after its stack went. The StackSet's own steps have its name, so
  // it is not numbered a second time: v0.1.0 numbers the two as one.
  const gone = (g: StackGroup, all: readonly StackGroup[]) =>
    !g.instances &&
    g.name === GATE_STACK_NAMES.memberDefend &&
    targets?.[g.name] === null &&
    all.some((other) => other.instances && other.name === g.name);
  const groups = stackGroups(inv, earlier).filter(
    (g, _, all) => (only === undefined || only.has(g.part)) && !gone(g, all),
  );
  for (const [name, id] of Object.entries(targets ?? {})) {
    const part = templateOfStack(name);
    if (id === null || part === null || !Object.hasOwn(REMOVAL_ORDER, part)) continue;
    const place = stackIdPlace(id);
    const seen = groups.find((g) => g.name === name && !g.instances);
    if (
      seen === undefined ||
      (part === "member-defend" &&
        seen.rows.some(
          (r) =>
            isAwsPlace(r.place) &&
            place !== null &&
            isAwsPlace(place) &&
            (r.place.account !== place.account || r.place.region !== place.region),
        ))
    )
      groups.push({ name, instances: false, part, rows: [], extra: [] });
  }
  const executorId = targets?.[GATE_STACK_NAMES.memberDefend];
  // Inventory-only previews can identify the local executor by the hub's account and Region.
  const executorPlace =
    executorId === undefined
      ? firstPlace(groups.find((g) => g.name === STACK_NAMES.hub)?.rows ?? [])
      : stackIdPlace(executorId);
  const executor = (g: StackGroup) =>
    g.part === "member-defend" &&
    !g.instances &&
    executorPlace !== null &&
    isAwsPlace(executorPlace) &&
    g.rows.every(
      (r) =>
        isAwsPlace(r.place) && r.place.account === executorPlace.account && r.place.region === executorPlace.region,
    );
  const order = (g: StackGroup) =>
    fresh && (g.part === "base-deploy" || g.part === "base-deploy-ecs")
      ? 19
      : executor(g)
        ? REMOVAL_ORDER.defend - 0.5
        : REMOVAL_ORDER[g.part];
  groups.sort((a, b) => order(a) - order(b) || a.name.localeCompare(b.name));
  const store = groups.find((g) => g.part === RELEASE_PART);
  const ecs = groups.find((g) => g.part === "ecs");
  const ecsPlace = ecs === undefined ? null : firstPlace(ecs.rows);
  // The bucket must be empty and the release repositories must be set to empty on delete before foundation removal.
  let hubDone = false;
  const beforeGate = (): void => {
    if (hubDone || only !== undefined) return;
    hubDone = true;
    if (trail.state === "removed") {
      step({
        action: "delete_trail",
        place: trail.place,
        target: "wardensec-trail",
        id: trail.arn,
        count: 1,
        usd_month: null,
        quarantined: false,
      });
    }
    if (store !== undefined) empties(store);
  };
  for (const g of groups) {
    // Only the member administrator reviews and removes this stack, with the enrollment command.
    if (g.part === "member-fence-admin") continue;
    // wardensec-org guards the hub, and the management account removes it after the hub is gone: organizationHandoff.
    if (g.part === ORG_STACK_PART && !earlier) continue;
    if (REMOVAL_ORDER[g.part] >= REMOVAL_ORDER.gate) beforeGate();
    const all = [...g.rows, ...g.extra];
    const usd = sum(all);
    const ecsHands =
      g.name === GATE_STACK_NAMES.memberDefend &&
      !g.instances &&
      ecsPlace !== null &&
      g.rows.every((r) => placeKey(r.place) === placeKey(ecsPlace));
    const regionalAudit = memberAuditRegion(g.name) !== null;
    if (STACKSET_PARTS.has(g.part) && !executor(g) && !ecsHands && !regionalAudit) {
      if (g.part === MEMBER_PART && !earlier) continue;
      const accounts = new Set(g.rows.flatMap((r) => (isAwsPlace(r.place) ? [r.place.account] : [])));
      step({
        action: "delete_stackset_instances",
        place: null,
        target: g.name,
        id: null,
        count: accounts.size,
        usd_month: usd,
        quarantined: false,
      });
      step({
        action: "delete_stackset",
        place: null,
        target: g.name,
        id: null,
        count: null,
        usd_month: null,
        quarantined: false,
      });
      continue;
    }
    for (const r of keyed(g, DELETION_PROTECTED)) {
      step({
        action: "turn_off_deletion_protection",
        place: r.place,
        target: r.name,
        id: rowId(r),
        count: 1,
        usd_month: null,
        quarantined: r.quarantined,
      });
    }
    if (g.part === "release-foundation" && keyed(g, EMPTY_BEFORE_DELETE).length === 0) {
      const place = stackIdPlace(targets?.[g.name]);
      if (place && isAwsPlace(place)) {
        const bucket = `wardensec-release-${place.account}-${inv.install_id}`;
        step({
          action: "empty_before_delete",
          by: "administrator",
          kind: "AWS::S3::Bucket",
          place,
          target: bucket,
          id: bucket,
          count: 1,
          usd_month: null,
          quarantined: false,
        });
      }
    } else if (g.part !== RELEASE_PART) empties(g);
    // The base holds the deploy role. With the release foundation, that role goes before its retained fuse.
    step({
      action: "delete_stack",
      by:
        g.name === BASE_STACK ||
        g.part === "applier" ||
        g.part === "base-sign-in" ||
        g.part === "boundaries" ||
        g.part === ORG_STACK_PART ||
        g.part === BASE_DEPLOY_PART ||
        g.part === "release-foundation" ||
        g.part === RELEASE_PART
          ? "administrator"
          : "retire",
      place: firstPlace(g.rows) ?? stackIdPlace(targets?.[g.name]),
      target: g.name,
      id: targets?.[g.name] ?? null,
      count: all.length,
      usd_month: usd,
      quarantined: false,
    });
    // What the stack retains, including ECS revisions removed by the administrator.
    for (const r of keyed(g, new Set([...STACK_RETAINS, ...LEFT_BY_DELETE]))) {
      const k = templateKey(r) ?? "";
      if (r.uninstall !== "removed" && r.uninstall !== "removed_when_unused") continue;
      if (k === EDGE_LOGS || KEEPER_DECIDES.has(k)) continue;
      step({
        action: r.kind === "AWS::KMS::Key" ? "schedule_key_deletion" : "delete_retained",
        ...(k === `base/${FENCE_POLICY_LOGICAL_ID}` || k === "hub/FirstNoticeBucket" ? { by: "administrator" } : {}),
        kind: r.kind,
        place: r.place,
        target: r.name,
        id: rowId(r),
        count: 1,
        usd_month: null,
        quarantined: r.quarantined,
      });
    }
  }
  beforeGate();
  // The first forwarder starts the whole retire pass, including the edge stack.
  const firstAudit = out.findIndex((s) => s.action === "delete_stack" && memberAuditRegion(s.target) !== null);
  const alb = out.findIndex((s) => s.action === "turn_off_deletion_protection" && s.target === "Alb");
  if (firstAudit >= 0 && alb > firstAudit) out.splice(firstAudit, 0, ...out.splice(alb, 1));
  return out;
}

/** The front door's parts: the edge stack, and with `--address` the delegated zone's stack after it. */
export type FrontDoorScope = "edge" | "address";

/**
 * The front door's removal, in the uninstall's own order and words, every step the administrator's: deletion
 * protection off on the load balancer and the user pool, then wardensec-edge; or, for `address`, wardensec-address
 * and then its retained zone. Numbered from 1.
 */
export function frontDoorSteps(inv: InstallInventory, scope: FrontDoorScope): PlanStep[] {
  return stackSteps(inv, { state: "none" }, new Set<TemplateName>([scope])).map((d, i) => ({
    n: i + 1,
    ...d,
    kind: d.kind ?? null,
  }));
}

export function uninstallPlan(input: UninstallPlanInput): UninstallPlan {
  const inv = input.inventory;
  const { defend } = input;
  const logs =
    input.stack_targets?.[STACK_NAMES.edge] === null
      ? edgeLogsOfHub(input.stack_targets[STACK_NAMES.hub], inv.install_id)
      : null;
  const kept = survivorsOf(
    inv,
    Object.hasOwn(input, "trail") ? input.trail : inventoryTrail(inv),
    input.trail_choice ?? "default",
    logs,
  );
  const fence = inv.rows.find(
    (row) => templateKey(row) === `base/${FENCE_POLICY_LOGICAL_ID}` && row.state === "present",
  );
  const keepFence = fence !== undefined && input.fence_attachments?.length !== 0;
  const survivors = [...kept.survivors];
  if (keepFence)
    survivors.push({
      place: fence.place,
      kind: FENCE_POLICY_KIND,
      name: fence.id.split("/").at(-1) ?? fence.id,
      id: fence.id,
      reason: "keeper_decides",
      usd_month: 0,
      quarantined: false,
    });
  const drafts: Draft[] = [
    ...defendSteps(defend),
    ...decommissionSteps(inv),
    ...kubernetesSteps(inv),
    ...stackSteps(inv, kept.trail, undefined, input.stack_targets, input.earlier_steps).filter(
      (step) => !keepFence || step.action !== "delete_retained" || step.target !== FENCE_POLICY_LOGICAL_ID,
    ),
    {
      phase: "proof",
      action: "after_uninstall_proof",
      by: "administrator",
      place: null,
      target: "warden footprint --after-uninstall",
      id: null,
      count: inv.unread.length || kept.trail.state === "not_read" ? null : survivors.length,
      usd_month: null,
      quarantined: false,
    },
  ];
  const refusal: PlanRefusal | null =
    defend === null
      ? "DEFEND_NOT_READ"
      : defend.live_items > 0
        ? "DEFEND_ITEMS_LIVE"
        : inv.unread.length > 0
          ? "INVENTORY_INCOMPLETE"
          : null;
  // What AWS keeps after a delete (an inactive record, a secret in its recovery window) is not billed: removed money.
  const keptRows = new Set(
    survivors.filter((s) => !AWS_KEEPS.has(s.reason)).map((s) => `${placeKey(s.place)}|${s.kind}|${s.name}`),
  );
  let removed = 0;
  let keptUsd = 0;
  for (const r of inv.rows) {
    if (r.state !== "present") continue;
    const usd = Math.round((r.usd_month ?? 0) * 100);
    if (keptRows.has(`${placeKey(r.place)}|${r.kind}|${r.name}`) || r.uninstall === "retained_ledger") keptUsd += usd;
    else removed += usd;
  }
  const handoff = organizationHandoff(inv, input.organization);
  const steps = drafts.map((d, i) => ({ n: i + 1, ...d, kind: d.kind ?? null }));
  const confirmation = steps.find((s) => s.action === "confirm_decommission");
  const drain = steps.find((s) => s.action === "empty_before_delete" && s.kind === "AWS::S3::Bucket");
  return {
    v: 1,
    install_id: inv.install_id,
    release: inv.release,
    inventory_at: inv.at,
    refusal,
    ...(defend?.live_items && defend.acts ? { held_acts: defend.acts } : {}),
    offer: defend === null || defend.live_items > 0 ? "defend.undo_all" : null,
    steps,
    ...(confirmation && drain && steps.some((s) => s.action === "delete_stack" && s.target === RELEASE_STACK)
      ? {
          receipt_cleanup: {
            ...RECEIPT_CLEANUP,
            after_confirmation: confirmation.n,
            before_drain: drain.n,
          },
        }
      : {}),
    survivors,
    ...(keepFence ? { fence_attachments: input.fence_attachments ?? null } : {}),
    state_notification:
      input.state_notification ??
      inv.rows.some((r) => r.origin === `stack:${STACK_NAMES.defend}` && r.state === "present"),
    ...(handoff === undefined ? {} : { handoff }),
    trail: kept.trail,
    complete: inv.unread.length === 0,
    not_read: inv.unread,
    price_basis: inventoryPriceBasis(inv.totals.usd_month_usage_note),
    usd_month_removed: removed / 100,
    usd_month_kept: keptUsd / 100,
  };
}

const OWN_NAME = /^[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,252}$/;
const shown = (s: string): string => displayName(displayNameOf(s));
const own = (s: string, quarantined: boolean): string => (quarantined || !OWN_NAME.test(s) ? shown(s) : s);

function placeText(p: Place | null): string {
  if (p === null) return "";
  if (isAwsPlace(p)) return p.region === "" ? ` in ${p.account}` : ` in ${p.account}/${p.region}`;
  return p.namespace === null
    ? ` in cluster ${own(p.cluster, false)}`
    : ` in ${own(p.cluster, false)}/${own(p.namespace, false)}`;
}

const money = (n: number | null): string => (n === null || n === 0 ? "" : ` ($${n.toFixed(2)} a month)`);
const idText = (s: PlanStep): string => (s.id === null ? "" : ` ${withheldIdWords(s.id) ?? own(s.id, s.quarantined)}`);

/** What the cluster stack's node group made, which goes with the group when the stack deletes it. */
const NODE_GROUP_CHILDREN =
  " Uninstall stops first while one of its nodes is a target of your load balancers. Its node group's instances, and the volumes and network interfaces they launched with, go with the group.";
const HUB_ENDPOINTS = " Uninstall stops first while an endpoint it created serves private DNS in your VPC.";

/** Watch's member StackSet, which only an earlier release's plan numbers: it goes with the stack that guards the hub. */
const watchMembersText = (s: PlanStep): string =>
  `Check that the StackSet ${stackSetOf(s.target) ?? s.target} is gone${s.count === null ? "" : ` from ${s.count} account${s.count === 1 ? "" : "s"}${money(s.usd_month)}`}. It goes with ${STACK_NAMES.org}, which stays in place while ${STACK_NAMES.hub} stands.`;

/** One step in the plan's own words. */
export function stepText(s: PlanStep): string {
  const at = placeText(s.place);
  switch (s.action) {
    case "undo_defend_holds":
      return s.count === null
        ? "Read what Defend is holding; if anything, undo everything Defend is holding (critical, 30-minute solo hold)."
        : `Undo everything Defend is holding: ${s.count} ${s.count === 1 ? "item" : "items"} (critical, 30-minute solo hold).`;
    case "sign_defend_disable":
      return "An approver signs defend.disable (one approver after a 1-hour wait, two at once), when Defend is on.";
    case "sign_decommission":
      return "An approver signs install.decommission (one approver after a 1-hour wait, two at once).";
    case "confirm_decommission":
      return s.id === null
        ? "Warden confirms the signed decommission is in force."
        : `Warden confirms the signed decommission is in force and detaches install policy${idText(s)}.`;
    case "remove_namespaced_objects":
      return `Delete the approved objects in namespace ${s.target}${at} by UID. Keep the namespace, Role/retire and RoleBinding/retire for readback.`;
    case "keep_cluster_scoped":
      return `Keep cluster access objects${at} for administrator cleanup by recorded UID.`;
    case "delete_cluster_scoped":
      return `Delete the approved cluster-scoped objects${at}. Keep the removal role and binding to verify what was removed.`;
    case "delete_stackset_instances":
      if ((stackSetOf(s.target) ?? s.target) !== STACK_NAMES.memberDefend) return watchMembersText(s);
      return `The administrator of the ${stackSetOf(s.target) ?? s.target} StackSet deletes its instances in ${s.count ?? 0} account${s.count === 1 ? "" : "s"}${money(s.usd_month)}. Warden checks that it is gone.`;
    case "delete_stackset":
      if ((stackSetOf(s.target) ?? s.target) !== STACK_NAMES.memberDefend) return watchMembersText(s);
      return `The same administrator then deletes the ${stackSetOf(s.target) ?? s.target} StackSet.`;
    case "turn_off_deletion_protection":
      return `Turn off deletion protection on ${s.target}${at}.`;
    case "empty_before_delete":
      return /Repository$/.test(s.target)
        ? `Prepare ${s.target}${at} to empty when the release stack is deleted.`
        : `Empty ${s.target}${at}. The administrator removes the remaining bucket contents, including every version and deletion record, only after the install service confirms the protected receipts are gone. Verify the bucket is empty before deleting its stack.`;
    case "delete_stack":
      if (s.target === STACK_NAMES.org)
        return `Leave stack ${s.target}${at} in place while ${STACK_NAMES.hub} stands: its policies guard it. This approval stops here. Its administrator deletes it after ${STACK_NAMES.hub} is gone, in the management account, where Warden holds no role.`;
      return `Delete stack ${s.target}${idText(s)}${at}${s.count === 0 && s.id !== null ? "" : `: ${s.count ?? 0} ${s.count === 1 ? "resource" : "resources"}${money(s.usd_month)}`}.${s.target === STACK_NAMES.cluster ? NODE_GROUP_CHILDREN : ""}${s.target === STACK_NAMES.hub ? HUB_ENDPOINTS : ""}${
        s.by !== "administrator"
          ? ""
          : s.target === BASE_STACK
            ? " An AWS administrator deletes the base, which removes the install service reader and both inventory policies."
            : s.target === "wardensec-applier"
              ? " An AWS administrator deletes it after Gate and before the release and base stacks."
              : s.target === RELEASE_STACK
                ? " An AWS administrator does this once wardensec-gate is deleted: it runs as Wardensec-Deploy, so the uninstall opens their deploy window for it."
                : s.target === BASE_DEPLOY_STACK
                  ? " An AWS administrator does this once wardensec-gate and wardensec-release are deleted and no deploy window is open."
                  : ""
      }`;
    case "delete_retained":
      if (s.kind === "AWS::ECS::TaskDefinition") {
        const family = /:task-definition\/(wardensec-[a-z]{1,20}):[0-9]+$/.exec(s.id ?? "")?.[1];
        return `Deregister and delete approved revisions of task definition ${family ?? s.target}${at}.`;
      }
      return `${s.kind === "AWS::S3::Bucket" ? "Empty and delete" : "Delete"} ${s.target}${idText(s)}${at}, which its stack keeps on deletion.${s.kind === "AWS::Route53::HostedZone" ? " The zone stays until the parent delegation has been withdrawn, cached answers have expired and only its default SOA and NS remain." : ""}`;
    case "schedule_key_deletion":
      return `Schedule ${s.target}${idText(s)}${at} for deletion (AWS waits at least 7 days).`;
    case "delete_trail":
      return `Delete trail wardensec-trail${idText(s)}${at}.`;
    case "after_uninstall_proof":
      return s.count === null ? VERIFY_INCOMPLETE : `Run ${s.target} to check what still carries the install's tag.`;
  }
}

/** One thing that stays, in the terms both uninstalls know it by: the signed one from its plan, the stopped one from its stacks. */
export interface StayItem {
  readonly logical?: string;
  readonly name: string;
  readonly kind: string;
  readonly reason: SurvivorReason;
  readonly place?: Place | null;
  readonly quarantined?: boolean;
  readonly if_present?: true;
  /** One more sentence about it: a setting it keeps. */
  readonly note?: string;
  /** The final search found it but could not read its state: the command that reads it. */
  readonly unchecked?: string;
}

/** One thing that stays, as its line in "What stays, and why". */
export const stayText = (s: StayItem): string => {
  const name = own(s.name, s.quarantined === true);
  if (s.unchecked !== undefined) return uncheckedStays(`${name} (${s.kind})${placeText(s.place ?? null)}`, s.unchecked);
  const line = keptResourceText(name, s.kind, placeText(s.place ?? null), s.reason, s.if_present, s.logical);
  return s.note === undefined ? line : `${line} ${s.note}`;
};

/**
 * The notification a kept ledger bucket's stack set on it, which stays with the bucket: the state bucket's uploads
 * name Defend's function (set by the hub on its DefendEnabled, `plan.state_notification`), the authority bucket's go
 * to EventBridge.
 */
function notificationNote(s: Survivor, plan: Pick<UninstallPlan, "state_notification">): string | undefined {
  if (s.kind !== "AWS::S3::Bucket" || s.reason !== "object_lock") return undefined;
  if (s.name === "AuthorityBucket") return AUTHORITY_NOTIFICATION;
  return s.name === "StateBucket" && plan.state_notification === true ? STATE_NOTIFICATION : undefined;
}

const stayOf = (s: Survivor, plan: Pick<UninstallPlan, "state_notification"> = {}): StayItem => {
  const note = notificationNote(s, plan);
  return {
    // The exact name AWS holds it under when the inventory has one (a bucket's name, a key's id), else the stack's own.
    name: s.id === "" || isWithheldId(s.id) ? s.name : s.id,
    logical: s.name,
    kind: s.kind,
    reason: s.reason,
    place: s.place,
    quarantined: s.quarantined,
    ...(s.if_present ? { if_present: true } : {}),
    ...(note === undefined ? {} : { note }),
  };
};

function survivorText(s: Survivor, plan: Pick<UninstallPlan, "state_notification">): string {
  const kept = stayText(stayOf(s, plan));
  const line =
    s.kind === "AWS::S3::Bucket" && s.reason === "object_lock" && s.name === "AuthorityBucket"
      ? `${kept} ${retainedStorageReference("authority")} ${RETAINED_STORAGE_BASIS} ${AUTHORITY_LOCK_PLAN} ${AUTHORITY_ACCESS_AFTER_HUB}`
      : s.kind === "AWS::S3::Bucket" && s.name === "StateBucket"
        ? `${kept} ${retainedStorageReference("findings")} ${FINDINGS_ACCESS_AFTER_HUB}`
        : s.name === "ApplierJournalCustody"
          ? `${kept} ${APPLIER_CUSTODY_AFTER_REMOVAL}`
          : kept;
  return s.usd_month !== null && s.usd_month > 0
    ? `${line} Fixed list price is $${s.usd_month.toFixed(2)} a month.`
    : line;
}

/**
 * What is left once an uninstall is done, by exact name and reason: the one renderer both uninstalls say it with (the
 * signed one over its plan's survivors, the stopped one over what its stacks kept), so the same install gets the same
 * sentences by either way. `usd_month` is the list-price cost of what stays when the caller has priced it; `unread`
 * names the kept resources AWS refused to list, which are therefore not named here.
 */
export function staysRendered(
  items: readonly StayItem[],
  o: { readonly usd_month?: number; readonly unread?: readonly string[]; readonly beside?: readonly string[] } = {},
): string[] {
  const unread = o.unread ?? [];
  const beside = o.beside ?? [];
  if (items.length === 0 && unread.length === 0 && beside.length === 0)
    return ["The plan identified no AWS resources to keep."];
  return [
    "What stays, and why:",
    ...items.map(stayText),
    ...beside,
    ...(unread.length === 0
      ? []
      : [
          `  ${unread.length} kept ${unread.length === 1 ? "resource" : "resources"} could not be listed because AWS refused the read (${unread.join(", ")}), so what stays is not fully named here. Run \`warden footprint --after-uninstall\` for a direct readback of what remains.`,
        ]),
    ...(o.usd_month !== undefined && o.usd_month > 0
      ? [`What stays keeps costing about $${o.usd_month.toFixed(2)} a month at list price.`]
      : []),
  ];
}

/** A certificate-validation record the install's certificate had AWS ask for, read from the certificate itself. */
export interface ValidationRecord {
  readonly name: string;
  readonly type: string;
  readonly zone: string;
  readonly value?: string;
}

/** One resource the final search found, as it reads it (src/cli/footprint-view.ts `Left`). */
interface Found {
  readonly arn: string;
  readonly record?: { readonly state: string; readonly until?: number };
  readonly unread?: string;
}

/** What a finished removal knows at its end, beside its plan: the final search, the namespace's last read, and the records in the zone. */
export interface StaysAfter {
  /** What the finished removal read of the organization's policies on this account. */
  readonly organization?: OrganizationState;
  /** The final search of a finished removal: what the install's tag still finds, each read from its own service. */
  readonly search?: { readonly left: readonly Found[] };
  /** The kept namespace as the removal last read it. */
  readonly namespace?: NamespaceInventory | null;
  /** The certificate's validation records by exact name; absent or null when not read. */
  readonly validation?: readonly ValidationRecord[] | null;
}

/**
 * A survivor as it stands at the end of a finished removal. A resource only the install's tag found is named while
 * the final search still finds it standing, and as not checked when that search could not read it; one the search
 * does not find, or finds only as AWS's record of a deleted resource, is gone and not named.
 */
function standsNow(s: Survivor, search: StaysAfter["search"]): StayItem[] {
  const item = stayOf(s);
  if (search === undefined) return [item];
  if (s.reason === "scheduled_secrets_key") {
    const found = search.left.find((l) => l.arn === s.id || l.arn.endsWith(`/${s.id}`));
    // A dated record is said by the final search's own line; anything else leaves the deletion date unread.
    if (found?.record?.until !== undefined) return [];
    const key = KMS_KEY.test(s.id) ? s.id : "<the key above>";
    const region = isAwsPlace(s.place) ? s.place.region : "<its Region>";
    return [{ ...item, unchecked: found?.unread ?? `aws kms describe-key --region ${region} --key-id ${key}` }];
  }
  if (s.reason !== "undeclared") return [item];
  const found = search.left.find((l) => l.arn === s.id);
  if (found === undefined || found.record !== undefined) return [];
  return [found.unread === undefined ? item : { ...item, unchecked: found.unread }];
}

const KMS_KEY =
  /^(arn:aws[a-z-]{0,28}:kms:[a-z0-9-]{1,32}:[0-9]{12}:key\/)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const kubeKind = (r: FootprintRow): string => r.kind.split("/").at(-1) ?? "";

/** What Kubernetes itself keeps in every namespace, which the removal leaves with it. */
const NAMESPACE_OWN = ["serviceaccounts/default", "configmaps/kube-root-ca.crt"];

/** One object the removal keeps in the cluster, by its Kubernetes kind and name. */
export interface KeptObject {
  readonly kind: "Namespace" | "Role" | "RoleBinding" | "ClusterRole" | "ClusterRoleBinding";
  readonly name: string;
}

/**
 * One fact about what the cluster keeps once the removal is done: the objects, the cluster (as the plan shows it), and
 * the commands a person runs for them. One source, two renderings: the terminal's list says it with the exact kinds,
 * names and commands (keptInClusterText); the console says it in its own words and points to that list.
 */
export type KeptInCluster =
  | {
      readonly what: "namespace";
      readonly cluster: string;
      readonly objects: readonly KeptObject[];
      /** What is left inside it, as kind/name. */
      readonly inside: readonly string[];
      readonly commands: readonly string[];
    }
  | {
      /** The removal recorded no last read of the namespace: the command reads it. */
      readonly what: "namespace_unchecked";
      readonly cluster: string;
      readonly objects: readonly KeptObject[];
      readonly commands: readonly string[];
    }
  | {
      readonly what: "namespaced_grants" | "cluster_grants";
      readonly cluster: string;
      readonly objects: readonly KeptObject[];
      readonly commands: readonly string[];
    };

const NAMESPACE: KeptObject = { kind: "Namespace", name: "wardensec" };

/**
 * The cluster's objects the removal keeps, by name with why and the command that removes each: namespace wardensec
 * with what is left in it, Role and RoleBinding retire in it, and ClusterRole and ClusterRoleBinding wardensec-retire,
 * which remain for the administrator to remove by receipt. Before the removal, from
 * its own Kubernetes steps; once it has finished (`last` given), the namespace from its last read, and one that read
 * was not recorded is said not checked.
 */
export function keptInClusterFacts(
  plan: UninstallPlan,
  inventory: InstallInventory,
  last?: { readonly namespace: NamespaceInventory | null },
): KeptInCluster[] {
  const kube = plan.steps.filter((s) => s.phase === "kubernetes" && s.place !== null && !isAwsPlace(s.place));
  const place = kube[0]?.place;
  if (place == null || isAwsPlace(place)) return [];
  const cluster = own(place.cluster, false);
  const C = KEPT_IN_CLUSTER_COMMANDS;
  const out: KeptInCluster[] = [];
  if (kube.some((s) => s.action === "remove_namespaced_objects" && s.target === "wardensec")) {
    const ns = last?.namespace;
    if (last !== undefined && ns == null) {
      out.push({ what: "namespace_unchecked", cluster, objects: [NAMESPACE], commands: [C.read_namespace] });
    } else if (ns == null || ns.present) {
      const inside =
        ns == null ? NAMESPACE_OWN : ns.others.filter((o) => /^[a-z]{1,63}\/[a-z0-9][a-z0-9.-]{0,252}$/.test(o));
      out.push({ what: "namespace", cluster, objects: [NAMESPACE], inside, commands: [C.delete_namespace] });
      const has = (kind: string) =>
        inventory.rows.some(
          (r) =>
            r.origin === "chart" &&
            r.state === "present" &&
            kubeKind(r) === kind &&
            r.name === "retire" &&
            !isAwsPlace(r.place) &&
            r.place.cluster === place.cluster &&
            r.place.namespace === "wardensec",
        );
      const grants: KeptObject[] = [
        ...((ns == null ? has("Role") : ns.role) ? [{ kind: "Role" as const, name: "retire" }] : []),
        ...((ns == null ? has("RoleBinding") : ns.binding) ? [{ kind: "RoleBinding" as const, name: "retire" }] : []),
      ];
      const command = C.delete_namespaced(grants.map((g) => `${g.kind.toLowerCase()}/${g.name}`));
      if (grants.length > 0) out.push({ what: "namespaced_grants", cluster, objects: grants, commands: [command] });
    }
  }
  if (kube.some((s) => s.action === "keep_cluster_scoped" || s.action === "delete_cluster_scoped")) {
    const pair: KeptObject[] = [
      { kind: "ClusterRole", name: "wardensec-retire" },
      { kind: "ClusterRoleBinding", name: "wardensec-retire" },
    ];
    out.push({
      what: "cluster_grants",
      cluster,
      objects: pair,
      commands: [C.delete_shared_guard, C.delete_cluster_grants],
    });
  }
  return out;
}

/** A kept cluster fact as the terminal's list says it: exact kinds, names and the commands. */
export function keptInClusterText(f: KeptInCluster): string {
  const names = f.objects.map((o) => `${o.kind} ${o.name}`);
  switch (f.what) {
    case "namespace_unchecked":
      return uncheckedStays(`Namespace wardensec in cluster ${f.cluster}`, f.commands.join("; "));
    case "namespace":
      return namespaceStays(f.cluster, f.inside, f.commands.join("; "));
    case "namespaced_grants":
      return namespacedGrantsStay(f.cluster, names, f.commands.join("; "));
    case "cluster_grants":
      return clusterGrantsStay(f.cluster, names, f.commands.join("; "));
  }
}

function keptInCluster(
  plan: UninstallPlan,
  inventory: InstallInventory,
  last?: { readonly namespace: NamespaceInventory | null },
): string[] {
  return keptInClusterFacts(plan, inventory, last).map(keptInClusterText);
}

const VALIDATION_NAME = /^_[a-z0-9]{1,64}\.([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.){1,126}$/i;

/**
 * The records the edge stack's certificate had AWS write into the person's own zone, which stay: by exact name when
 * the certificate was read, else named by the console's and the sign-in hosts they validate.
 */
function validationStays(inventory: InstallInventory, records?: readonly ValidationRecord[] | null): string[] {
  const named = (records ?? []).filter(
    (r) => VALIDATION_NAME.test(r.name) && /^[A-Z]{1,8}$/.test(r.type) && /^Z[A-Z0-9]{1,32}$/.test(r.zone),
  );
  if (records != null) return named.map(validationRecordStays);
  const edge = inventory.rows.filter((r) => r.origin === `stack:${STACK_NAMES.edge}` && r.state !== "not_read");
  if (!edge.some((r) => r.kind === "AWS::CertificateManager::Certificate")) return [];
  const hosts = edge
    .filter((r) => r.kind === "AWS::Route53::RecordSet" && (r.name === "ConsoleAddress" || r.name === "SignerAddress"))
    .map((r) => r.id.replace(/\.$/, ""))
    .filter((h) => VALIDATION_NAME.test(`_a.${h}.`))
    .sort();
  return hosts.length === 0 ? [] : [validationRecordsStay(hosts)];
}

/**
 * What is left once the signed uninstall is done, said again at the very end, where a person looks: the plan's own
 * survivors as they stand now, the cluster's kept objects and the records in the person's zone.
 */
export function staysText(plan: UninstallPlan, inventory: InstallInventory, after: StaysAfter = {}): string[] {
  const items = plan.survivors.flatMap((s) =>
    standsNow(s, after.search).map((item) => {
      const note = notificationNote(s, plan);
      return note === undefined ? item : { ...item, note };
    }),
  );
  const beside = [
    ...keptInCluster(plan, inventory, { namespace: after.namespace ?? null }),
    ...validationStays(inventory, after.validation),
  ];
  const lines = staysRendered(items, { usd_month: plan.usd_month_kept, beside });
  return [
    ...lines,
    ...(items.length > 0 && plan.usd_month_kept > 0 ? [plan.price_basis] : []),
    ...(after.search === undefined ? taskRevisionLines(inventory) : []),
    ...nodeAccessEntry(plan, inventory),
    ...besideTheTag(plan, inventory),
    ...(plan.handoff === undefined
      ? []
      : after.organization === undefined
        ? organizationHandoffLines(plan.handoff, organizationNumbered(plan))
        : organizationEndLines(after.organization)),
  ];
}

/**
 * What stays that neither a stack nor the install's tag leads to: what Defend made in a VPC, decoys and settings of the
 * customer's own cluster. Unread by the removal, so each is said as possible.
 */
function besideTheTag(plan: UninstallPlan, inventory: InstallInventory): string[] {
  const stacks = inventory.rows.filter((r) => r.origin.startsWith("stack:"));
  if (stacks.length === 0) return [];
  const hub = stacks.find((r) => r.origin === `stack:${STACK_NAMES.hub}`)?.place;
  const home = hub !== undefined && isAwsPlace(hub) ? hub : null;
  const kube = plan.steps.find((s) => s.phase === "kubernetes" && s.place !== null && !isAwsPlace(s.place))?.place;
  const cluster = kube != null && !isAwsPlace(kube) && KUBE_CLUSTER.test(kube.cluster) ? kube.cluster : null;
  return [
    ...defendLeftovers(),
    ...DECOYS_MAY_STAY,
    ...(cluster === null || home === null ? [] : clusterSettingsStay(cluster, home.region)),
  ];
}

/**
 * The access entry EKS makes for the node role of the node group the cluster stack creates, when the stack made that
 * role too: EKS keeps the entry after the group and the role are deleted, and no step of the plan removes it.
 */
function nodeAccessEntry(plan: UninstallPlan, inventory: InstallInventory): string[] {
  const role = inventory.rows.find(
    (r) => r.origin === `stack:${STACK_NAMES.cluster}` && r.kind === "AWS::IAM::Role" && r.name === "NodeRole",
  );
  const cluster = plan.steps.find((s) => s.phase === "kubernetes" && s.place !== null && !isAwsPlace(s.place))?.place;
  const stack = plan.steps.find((s) => s.action === "delete_stack" && s.target === STACK_NAMES.cluster)?.id ?? "";
  const partition = /^arn:(aws[a-z-]{0,28}):cloudformation:/.exec(stack)?.[1];
  if (
    role === undefined ||
    !isAwsPlace(role.place) ||
    !/^[A-Za-z0-9+=,.@_-]{1,64}$/.test(role.id) ||
    cluster == null ||
    isAwsPlace(cluster) ||
    !KUBE_CLUSTER.test(cluster.cluster) ||
    partition === undefined
  )
    return [];
  return [nodeAccessEntryStays({ role: role.id, cluster: cluster.cluster, ...role.place, partition })];
}

const GAP_WORDS: Readonly<Record<UninstallPlan["not_read"][number]["source"], string>> = {
  stack: "stacks",
  tag: "tagged resources",
  k8s: "cluster objects",
};

/**
 * The places the inventory did not read, as one line with their count: grouped by what was not read and in which
 * account (or cluster), each account named once and its regions listed when there are three or fewer.
 */
function notReadLine(gaps: UninstallPlan["not_read"]): string | null {
  if (gaps.length === 0) return null;
  const groups = new Map<string, { what: string; where: string; regions: string[] }>();
  for (const g of gaps) {
    const place: Place = g.place;
    const region = isAwsPlace(place) ? place.region : "";
    const where = isAwsPlace(place) ? `account ${place.account}` : placeText(place).replace(/^ in /, "");
    const what = g.source === "stack" && g.stack ? `stack ${g.stack}` : GAP_WORDS[g.source];
    const key = `${what}|${where}`;
    const group = groups.get(key) ?? { what, where, regions: [] };
    if (region !== "" && !group.regions.includes(region)) group.regions.push(region);
    groups.set(key, group);
  }
  const parts = [...groups.values()].map((g) => {
    const regions =
      g.regions.length === 0
        ? ""
        : g.regions.length <= 3
          ? `, ${g.regions.join(", ")}`
          : `, ${g.regions.length} regions (${g.regions.join(", ")})`;
    return `${g.what} in ${g.where}${regions}`;
  });
  const n = gaps.length;
  return `Not read in ${n} ${n === 1 ? "place" : "places"}, so the plan cannot name what is there: ${parts.join("; ")}.`;
}

/** Why the inventory is incomplete, naming each EKS node group EKS did not answer for. */
export function inventoryIncompleteWords(inventory?: InstallInventory): string {
  const groups = [...new Set((inventory?.unread ?? []).flatMap((gap) => gap.node_groups ?? []))].sort();
  const named = groups.map((g) => `node group ${g.slice(g.indexOf("/") + 1)} in cluster ${g.slice(0, g.indexOf("/"))}`);
  return named.length === 0
    ? "Warden could not read the complete install inventory."
    : `Warden could not read the complete install inventory: EKS did not answer which instances belong to ${named.join(", ")}.`;
}

export function uninstallPlanText(
  plan: UninstallPlan,
  inventory?: InstallInventory,
  validation?: readonly ValidationRecord[] | null,
  o: { readonly keptInCluster?: "lines" | "omit"; readonly fromStacks?: boolean } = {},
): string[] {
  const out: string[] = [];
  if (plan.refusal === "DEFEND_ITEMS_LIVE") {
    const n = plan.steps[0]?.count ?? 0;
    out.push(
      `Refused: Defend is holding ${n} ${n === 1 ? "item" : "items"}. Undo everything Defend is holding first; nothing below starts until then.`,
      ...holdInstructions(plan.held_acts),
    );
  } else if (plan.refusal === "DEFEND_NOT_READ") {
    out.push("Refused: Warden could not read what Defend is holding. Nothing below starts until it can.");
  } else if (plan.refusal === "INVENTORY_INCOMPLETE") {
    out.push(`Refused: ${inventoryIncompleteWords(inventory)} Nothing below starts until it can.`);
  }
  if (inventory) {
    for (const row of [...inventory.rows, ...inventory.drift.unexpected]) {
      const withheld = withheldIdWords(row.id);
      if (withheld !== null) out.push(`${own(row.name, row.quarantined)} (${row.kind}): ${withheld}.`);
    }
  }
  const update = plan.steps.find((step) => step.release_parameters)?.release_parameters;
  // The inventory's release is the scanner package's own version, not the release the install adopted, so the plan
  // names the install and the scan and leaves the version to the page that reads the adopted release.
  out.push(
    o.fromStacks
      ? `Uninstall plan for install ${plan.install_id}, from verified stacks and live workload identities.`
      : `Uninstall plan for install ${plan.install_id}, from the inventory the full scan read at ${utcWords(plan.inventory_at)}.`,
    `Of the priced resources ${o.fromStacks ? "in the plan" : "the scan counted"}, removal would save about $${plan.usd_month_removed.toFixed(2)} a month and leave $${plan.usd_month_kept.toFixed(2)} a month.`,
    plan.price_basis,
    ...(plan.steps.some((s) => s.action === "delete_stack" && s.target === STACK_NAMES.runtime && (s.id || s.count))
      ? [SCANNER_STOP_STEP]
      : []),
    ...(update ? [retiringLine(update)] : []),
    ...(plan.steps.some(
      (s) => s.kind === "AWS::S3::Bucket" && (s.action === "empty_before_delete" || s.action === "delete_retained"),
    )
      ? [BUCKET_CONTENTS]
      : []),
    // Only with the inventory, so before approval: a resumed removal prints the saved plan after the cluster is done.
    ...(inventory && plan.steps.some((s) => s.action === "remove_namespaced_objects") ? [`${KEEP_CONTROLLERS}.`] : []),
    "What stays:",
  );
  const fence = plan.survivors.find((s) => s.kind === FENCE_POLICY_KIND);
  if (fence?.id && plan.fence_attachments !== undefined)
    out.push(...fenceAttachmentWords(plan.fence_attachments, fence.id).map((line) => `  ${line}`));
  for (const s of plan.survivors) out.push(survivorText(s, plan));
  if (inventory) {
    // The console says the cluster's kept objects in its own words from the same facts (keptInClusterFacts).
    if (o.keptInCluster !== "omit") out.push(...keptInCluster(plan, inventory));
    out.push(...validationStays(inventory, validation));
    out.push(...nodeAccessEntry(plan, inventory));
    out.push(...besideTheTag(plan, inventory));
  }
  if (plan.trail.state === "not_read")
    out.push("wardensec-trail: not read. If the install created it and it is the account's only trail, it is kept.");
  if (plan.trail.state === "removed" && plan.trail.leaves_none)
    out.push("  Removing wardensec-trail leaves the account with no trail, as you chose.");
  const gaps = notReadLine(plan.not_read);
  if (gaps !== null) out.push(gaps, INCOMPLETE_SCAN);
  const cleanup = plan.receipt_cleanup;
  if (cleanup)
    out.push(
      `Receipt cleanup follows step ${cleanup.after_confirmation} and the writer freeze, before any stack deletion. Keep the approved digest. Have the install service (${cleanup.role}) delete only the approved versions under ${cleanup.prefix} and verify none remain before step ${cleanup.before_drain}. Stop if the set changed.`,
    );
  if (plan.handoff !== undefined) out.push(...organizationHandoffLines(plan.handoff, organizationNumbered(plan)));
  for (const s of plan.steps) {
    out.push(`${s.n}. ${stepText(s)}`);
    for (const object of s.kube_objects ?? []) out.push(`   ${own(object, true)}`);
  }
  return out;
}

export function kubernetesEvidenceNote(inv: InstallInventory): string | null {
  return inv.rows.some((row) => row.origin === "stack:wardensec-cluster") &&
    ![...inv.rows, ...inv.drift.missing].some((row) => row.origin === "chart")
    ? "This scan has no live Kubernetes removal evidence. Warden reads the installed chart and its objects before asking for approval in warden uninstall."
    : null;
}

/**
 * A read-only preview. A caller without authority evidence must report the holds as unread. `kept` is what the cluster
 * keeps, as facts; with `keptInCluster: "omit"` the lines leave out the terminal's sentences for them, for a caller
 * that says them in its own words.
 */
export function uninstallPreview(
  inv: InstallInventory,
  defend: DefendHolds | null,
  o: {
    readonly keptInCluster?: "lines" | "omit";
    readonly fromStacks?: boolean;
    readonly stackTargets?: RemovalTargets;
    readonly organization?: boolean;
  } = {},
) {
  const plan = uninstallPlan({
    inventory: inv,
    defend,
    ...(o.organization === undefined ? {} : { organization: o.organization }),
    ...(o.stackTargets === undefined ? {} : { stack_targets: o.stackTargets }),
  });
  const note = kubernetesEvidenceNote(inv);
  const lines = [
    ...(note === null ? [] : [note]),
    ...(defend?.live_items === 0 ? [DEFEND_EMPTY] : []),
    ...uninstallPlanText(plan, inv, undefined, o),
  ];
  return {
    refusal: plan.refusal,
    steps: plan.steps,
    ...(plan.receipt_cleanup ? { receipt_cleanup: plan.receipt_cleanup } : {}),
    lines,
    kept: keptInClusterFacts(plan, inv),
  };
}

export function uninstallPlanLines(
  inv: InstallInventory,
  facts: { defend: DefendHolds | null; stackTargets?: RemovalTargets; organization?: boolean } = { defend: null },
): readonly string[] {
  const { defend, ...o } = facts;
  return uninstallPreview(inv, defend, o).lines;
}
