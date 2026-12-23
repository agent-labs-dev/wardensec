import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CONTRACT } from "../../defend/obs.contract.js";
import { LANE_HOLD_KEYS } from "../../lane/rules/lr-11.js";
import { ISOLATION_KEY } from "../hands/ec2.js";
import { AWS_TARGET_TYPES, K8S_KINDS } from "../parse.js";
import { FENCE_RECOVERY_TAG } from "./fence.js";
import {
  ACT_ENDS,
  CAVEATS,
  CLASS_RAISES,
  DEFEND_ACTION_IDS,
  DEFEND_ACTIONS,
  DEFEND_ENTRY_KINDS,
  type DefendAction,
  effectApis,
  INVERSE_RULES,
  REFUSAL_CODES,
  RESIDUALS,
  SOURCES,
  STEP_OP_IDS,
  STEP_OPS,
  type StepOp,
} from "./table.js";

// (principle 4). The catalogue is closed and every entry is whole; no forward step deletes, terminates, stops or scales
// anything Warden did not create for the act; and on a model of each target, running the forward steps then the
// inverse gives back the state recorded before the act.

const ACTIONS = DEFEND_ACTIONS as readonly DefendAction[];
const FIELDS = [
  "id",
  "cloud",
  "target",
  "observe",
  "plan",
  "apply",
  "alternate",
  "confirmShape",
  "class",
  "boxes",
  "caveats",
  "residual",
  "hold",
  "box_end",
];
const paths = (a: DefendAction) => (a.alternate === null ? [a.apply] : [a.apply, a.alternate]);
// What CloudTrail shows of a forward step: the fence writer's calls for a fence op, else the op's own.
const forwardApis = (a: DefendAction) => paths(a).flatMap((p) => p.steps.flatMap((s) => effectApis(s)));

/** Candidates kept out on purpose: the APIs, and the reason in one code. */
const EXCLUDED = Object.freeze([
  // The act role still never writes a policy document: the fence's is rendered and written by the fence writer.
  { api: ["iam:PutRolePolicy", "iam:PutUserPolicy"], why: "unconfinable_document" },
  { api: ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"], why: "turns_containment_into_grant" },
  {
    api: ["ec2:RevokeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress"],
    why: "inverse_unconfinable",
  },
  { api: ["ec2:DisassociateIamInstanceProfile", "iam:PassRole"], why: "inverse_needs_passrole" },
  {
    api: [
      "ec2:StopInstances",
      "ec2:TerminateInstances",
      "ec2:CreateSnapshot",
      "autoscaling:SetDesiredCapacity",
      "autoscaling:TerminateInstanceInAutoScalingGroup",
      "k8s:delete:pods",
      "k8s:create:pods/eviction",
    ],
    why: "destructive",
  },
  { api: ["iam:DeleteLoginProfile", "iam:DeleteAccessKey", "iam:DeleteRole", "iam:DeleteUser"], why: "not_reversible" },
  {
    api: ["k8s:patch:rolebindings", "k8s:patch:clusterrolebindings", "k8s:bind", "k8s:escalate"],
    why: "privilege_by_admission_only",
  },
  {
    api: ["ec2:ReplaceNetworkAclEntry", "ec2:CreateNetworkAclEntry", "route53resolver:AssociateFirewallRuleGroup"],
    why: "blast_too_wide",
  },
  { api: ["k8s:delete:secrets", "k8s:create:serviceaccounts/token"], why: "no_reversible_api" },
] as const);

describe("the catalog", () => {
  it("keeps the live hold keys aligned with the actions, isolation group, recovery and organization policy", () => {
    const expected = new Set([ISOLATION_KEY, FENCE_RECOVERY_TAG]);
    for (const { hold } of ACTIONS) {
      if ((hold.by === "scp_tag" || hold.by === "reassert_tag") && hold.key) expected.add(hold.key);
    }
    const policy = JSON.parse(
      readFileSync(new URL("../../../infra/org/scp-wardensec-defend-hold.json", import.meta.url), "utf8"),
    ) as {
      Statement: { Condition?: Record<string, Record<string, unknown>> }[];
    };
    const patterns = new Set<string>();
    const exact = new Set<string>();
    for (const statement of policy.Statement) {
      for (const condition of Object.values(statement.Condition ?? {})) {
        for (const [name, value] of Object.entries(condition)) {
          if (name.startsWith("aws:ResourceTag/")) expected.add(name.slice("aws:ResourceTag/".length));
          if (name !== "aws:TagKeys") continue;
          for (const tag of Array.isArray(value) ? value : [value]) {
            if (typeof tag !== "string") throw new Error("invalid policy tag key");
            if (tag.endsWith("*")) patterns.add(tag.slice(0, -1));
            else {
              exact.add(tag);
              expected.add(tag);
            }
          }
        }
      }
    }
    expect(new Set(LANE_HOLD_KEYS)).toEqual(expected);
    expect(patterns.size).toBeGreaterThan(0);
    for (const prefix of patterns)
      expect(
        LANE_HOLD_KEYS.some((k) => k.startsWith(prefix)),
        prefix,
      ).toBe(true);
    for (const key of expected)
      expect([...patterns].some((prefix) => key.startsWith(prefix)) || exact.has(key), key).toBe(true);
  });

  it("lists a reversible action for a load balancer listener's TLS policy", () => {
    const listeners = ACTIONS.filter(({ target }) => target === "elbv2.listener");
    expect(listeners).toHaveLength(1);
    const [remedy] = listeners;
    if (remedy === undefined) throw new Error("Listener policy action missing");
    expect(remedy.apply.steps.flatMap(effectApis)).toEqual(["elasticloadbalancing:ModifyListener"]);
    expect(remedy.apply.inverse.flatMap(effectApis)).toEqual(["elasticloadbalancing:ModifyListener"]);
    expect(remedy.apply.inverse_rule).toBe("restore_recorded_listener_policy");
  });

  // The table grows past DEF's nine; the time fence rows land first.
  it("holds the nine actions of the design and the amended rows, each with every field", () => {
    expect(DEFEND_ACTION_IDS).toEqual([
      "aws.iam.role.quarantine",
      "aws.iam.user.quarantine",
      "aws.iam.access_key.deactivate",
      "aws.ec2.instance.isolate",
      "aws.s3.bucket.block_public",
      "aws.eks.access_entry.suspend",
      "k8s.pod.isolate",
      "k8s.node.cordon",
      "k8s.cronjob.suspend",
      "aws.iam.role.fence",
      "aws.iam.user.fence",
      "aws.iam.role.perimeter",
      "aws.wafv2.ipset.block",
      // The snapshot and image unshares, which never re-share by themselves.
      "aws.ec2.snapshot.unshare",
      "aws.ec2.image.unshare",
      "aws.elbv2.listener.set_tls_policy",
      "aws.ecs.task.isolate",
    ]);
    for (const a of ACTIONS) {
      expect(Object.keys(a).sort(), a.id).toEqual([...FIELDS].sort());
      expect(a.id.startsWith(`${a.cloud}.`), a.id).toBe(true);
      expect(a.cloud === "aws" ? AWS_TARGET_TYPES : K8S_KINDS, a.id).toContain(a.target);
      expect(a.observe.length, a.id).toBeGreaterThan(0);
      for (const p of paths(a)) {
        expect(p.steps.length, a.id).toBeGreaterThan(0);
        expect(p.inverse.length, a.id).toBeGreaterThan(0);
        expect(INVERSE_RULES, a.id).toContain(p.inverse_rule);
      }
      expect(a.alternate === null, a.id).toBe(a.plan.alternate_when === null);
      expect(a.class.base, a.id).toBe("standard");
      for (const r of a.class.raises) expect(CLASS_RAISES, a.id).toContain(r);
      for (const r of ["crown_jewel_account", "not_a_subject", "keeper_statement", "live_cap"]) {
        expect(a.class.raises, a.id).toContain(r);
      }
      expect(a.boxes.default_s, a.id).toBeGreaterThan(0);
      expect(a.boxes.default_s, a.id).toBeLessThanOrEqual(a.boxes.max_s);
      expect(a.boxes.max_s, a.id).toBeLessThanOrEqual(72 * 3600);
      expect(new Set(a.caveats).size, a.id).toBe(a.caveats.length);
      for (const c of a.caveats) expect(CAVEATS, a.id).toContain(c);
      if (a.residual !== null) expect(RESIDUALS, a.id).toContain(a.residual);
    }
    // Every AWS target type and every Kubernetes kind has its action.
    expect(new Set(ACTIONS.map((a) => a.target))).toEqual(new Set([...AWS_TARGET_TYPES, ...K8S_KINDS]));
  });

  it("uses every op it declares, and is confirmed by exactly its forward calls", () => {
    const used = new Set(ACTIONS.flatMap((a) => paths(a).flatMap((p) => [...p.steps, ...p.inverse])));
    expect([...used].sort()).toEqual([...STEP_OP_IDS].sort());
    for (const a of ACTIONS) {
      if (a.cloud === "aws") expect(new Set(a.confirmShape.events), a.id).toEqual(new Set(forwardApis(a)));
      else expect(a.confirmShape.events, a.id).toEqual(forwardApis(a).filter((x) => x.startsWith("k8s:patch:")));
    }
  });

  it("holds every target it can: a tag the hold SCP enforces, or a label or annotation admission enforces", () => {
    for (const a of ACTIONS) {
      // The fences set and own a tag held by re-assertion alone (the Hold SCP is at its size cap).
      if (a.hold.by === "scp_tag" || a.hold.by === "reassert_tag") {
        expect(a.hold.key, a.id).toMatch(/^wardensec[-:][a-z-]+$/);
        // The tag is set by a forward step: the role and user paths through the boundary, the others always.
        const tags = paths(a).some((p) =>
          p.steps.some((s) => STEP_OPS[s].api.some((x) => /:(Tag|CreateTags)/.test(x))),
        );
        expect(tags, a.id).toBe(true);
      } else if (a.hold.by === "admission") {
        expect(a.hold.key, a.id).toMatch(/^wardensec\.ai\/[a-z]+$/);
      } else {
        // A WAF IP set carries no tag hold either (the Hold SCP is at its cap); re-assertion holds the address.
        expect([
          "aws.ecs.task.isolate",
          "aws.s3.bucket.block_public",
          "aws.wafv2.ipset.block",
          "aws.elbv2.listener.set_tls_policy",
        ]).toContain(a.id);
      }
    }
  });
});

describe("no destructive verb", () => {
  const DESTRUCTIVE =
    /^[a-z0-9]+:(Delete|Terminate|Stop|Reboot|Deregister|Revoke|Detach|Remove|CreateSnapshot|SetDesiredCapacity|Scale)|^k8s:(delete|create:pods\/eviction|bind|escalate)/;

  it("in any forward step, but on what Warden created for the act", () => {
    for (const a of ACTIONS) {
      for (const p of paths(a)) {
        for (const s of p.steps) {
          const spec = STEP_OPS[s];
          for (const api of spec.api) if (DESTRUCTIVE.test(api)) expect(spec.owned, `${a.id} ${s} ${api}`).toBe(true);
        }
      }
    }
  });

  it("in any inverse step, but the removal of what the act itself set", () => {
    for (const a of ACTIONS) {
      for (const p of paths(a)) {
        for (const s of p.inverse) {
          const spec = STEP_OPS[s];
          for (const api of spec.api) if (DESTRUCTIVE.test(api)) expect(spec.owned, `${a.id} ${s} ${api}`).toBe(true);
        }
      }
    }
  });

  it("and no call of a candidate kept out on purpose", () => {
    const excluded = new Set(EXCLUDED.flatMap((e) => e.api as readonly string[]));
    for (const s of STEP_OP_IDS)
      for (const api of STEP_OPS[s].api) expect(excluded.has(api), `${s} ${api}`).toBe(false);
    // The test above is not empty: the patterns catch each excluded destructive call.
    for (const api of ["ec2:TerminateInstances", "ec2:StopInstances", "iam:DeleteAccessKey", "k8s:delete:pods"]) {
      expect(DESTRUCTIVE.test(api), api).toBe(true);
    }
  });

  it("and a first effecting step on the target that stops it undoing the rest", () => {
    for (const a of ACTIONS) {
      for (const p of paths(a)) {
        const onTarget = p.steps.filter((s) => !STEP_OPS[s].owned);
        if (onTarget.length < 2) continue;
        const first = STEP_OPS[onTarget[0] as StepOp].api.join(" ");
        expect(first, a.id).toMatch(/:(Tag[A-Za-z]*|CreateTags|Attach(Role|User)Policy)$/);
      }
    }
  });
});

// ---- Execute, then inverse, on models. A model is the slice of a target's state the action reads or writes; each op
// changes it as AWS or the API server would, recording what it overwrote, and each inverse restores the record.

type World = {
  attached: string[];
  blocked: string[];
  inline: string[];
  tags: Record<string, string>;
  boundary: string | null;
  key: "Active" | "Inactive";
  enis: { groups: string[]; tags: Record<string, string> }[];
  metadata: "enabled" | "disabled";
  in_asg: boolean;
  standby: boolean;
  isolation_group: boolean;
  pab: [boolean, boolean, boolean, boolean];
  username: string;
  groups: string[];
  policies: string[];
  labels: Record<string, string>;
  quarantine_policy: boolean;
  unschedulable: boolean;
  suspend: boolean;
  annotations: Record<string, string>;
  /** A snapshot's or an image's share list: accounts and `all`. */
  shares: string[];
  taskCidr: string;
  listenerPolicy: string;
};
type Rec = Record<string, unknown>;
const DENY = "arn:aws:iam::aws:policy/wardensec-defend-denyall";
const ACT12 = "1c154ab822a1";
const FENCE = "arn:aws:iam::444455556666:policy/wardensec/Wardensec-Defend-Fence-abcdefgh";
const TLS_POLICY = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09";
const ADDR = "203.0.113.7/32";
const PERIMETER = "arn:aws:iam::444455556666:policy/wardensec/Wardensec-Defend-Perimeter";
/** The estate's own accounts: a share with one of them is not outside. */
const OWN = ["444455556666"];
const unshare = (w: World, r: Rec, k: string): void => {
  r.removed = w.shares.filter((x) => !OWN.includes(x));
  w.shares = w.shares.filter((x) => OWN.includes(x));
  void k;
};
const reshare = (w: World, r: Rec): void => {
  w.shares = [...w.shares, ...((r.removed as string[] | undefined) ?? [])];
};

const MODEL: Record<StepOp, (w: World, r: Rec, hold: string) => void> = {
  attach_role_policy: (w) => void w.attached.push(DENY),
  attach_user_policy: (w) => void w.attached.push(DENY),
  detach_role_policy: (w) => {
    w.attached = w.attached.filter((p) => p !== DENY);
  },
  detach_user_policy: (w) => {
    w.attached = w.attached.filter((p) => p !== DENY);
  },
  tag_role: (w, _r, k) => {
    w.tags[k] = ACT12;
  },
  tag_user: (w, _r, k) => {
    w.tags[k] = ACT12;
  },
  untag_role: (w, _r, k) => void delete w.tags[k],
  untag_user: (w, _r, k) => void delete w.tags[k],
  block_address: (w) => {
    w.blocked = [...new Set([...w.blocked, ADDR])].sort();
  },
  unblock_address: (w) => {
    w.blocked = w.blocked.filter((a) => a !== ADDR);
  },
  attach_perimeter: (w) => void w.attached.push(PERIMETER),
  detach_perimeter: (w) => {
    w.attached = w.attached.filter((p) => p !== PERIMETER);
  },
  write_role_fence: (w) => void w.inline.push(FENCE),
  write_user_fence: (w) => void w.inline.push(FENCE),
  remove_role_fence: (w) => {
    w.inline = w.inline.filter((p) => p !== FENCE);
  },
  remove_user_fence: (w) => {
    w.inline = w.inline.filter((p) => p !== FENCE);
  },
  put_role_permissions_boundary: (w, r) => {
    r.boundary = w.boundary;
    w.boundary = "wardensec-defend-denyall-boundary";
  },
  put_user_permissions_boundary: (w, r) => {
    r.boundary = w.boundary;
    w.boundary = "wardensec-defend-denyall-boundary";
  },
  restore_role_permissions_boundary: (w, r) => {
    w.boundary = r.boundary as string | null;
  },
  restore_user_permissions_boundary: (w, r) => {
    w.boundary = r.boundary as string | null;
  },
  deactivate_access_key: (w, r) => {
    r.ours = w.key === "Active";
    w.key = "Inactive";
  },
  reactivate_access_key: (w, r) => {
    if (r.ours === true && w.key === "Inactive") w.key = "Active";
  },
  prepare_isolation_group: (w) => {
    w.isolation_group = true;
  },
  tag_instance: (w, _r, k) => {
    w.tags[k] = ACT12;
  },
  isolate_enis: (w, r) => {
    r.groups = w.enis.map((e) => [...e.groups]);
    for (const e of w.enis) {
      e.tags["wardensec:isolated"] = ACT12;
      e.groups = ["sg-isolation"];
    }
  },
  disable_metadata: (w, r) => {
    r.metadata = w.metadata;
    w.metadata = "disabled";
  },
  enter_standby: (w) => {
    if (w.in_asg) w.standby = true;
  },
  exit_standby: (w) => {
    if (w.in_asg) w.standby = false;
  },
  restore_eni_groups: (w, r) => {
    w.enis.forEach((e, i) => {
      e.groups = [...((r.groups as string[][])[i] ?? [])];
      delete e.tags["wardensec:isolated"];
    });
  },
  restore_metadata: (w, r) => {
    w.metadata = r.metadata as World["metadata"];
  },
  untag_instance: (w, _r, k) => void delete w.tags[k],
  block_public_access: (w, r) => {
    r.pab = [...w.pab];
    w.pab = [true, true, true, true];
  },
  isolate_task_rules: (w, r) => {
    r.taskCidr = w.taskCidr;
    w.taskCidr = "10.0.0.2/32";
  },
  restore_task_rules: (w, r) => {
    w.taskCidr = r.taskCidr as string;
  },
  set_listener_policy: (w, r) => {
    r.listenerPolicy = w.listenerPolicy;
    w.listenerPolicy = TLS_POLICY;
  },
  restore_listener_policy: (w, r) => {
    w.listenerPolicy = r.listenerPolicy as string;
  },
  restore_public_access: (w, r) => {
    w.pab = [...(r.pab as World["pab"])];
  },
  tag_access_entry: (w, _r, k) => {
    w.tags[k] = ACT12;
  },
  suspend_access_entry: (w, r) => {
    r.entry = { username: w.username, groups: [...w.groups] };
    w.username = `wardensec-suspended:${ACT12}`;
    w.groups = [];
  },
  disassociate_access_policies: (w, r) => {
    r.policies = [...w.policies];
    w.policies = [];
  },
  associate_access_policies: (w, r) => {
    w.policies = [...(r.policies as string[])];
  },
  restore_access_entry: (w, r) => {
    const e = r.entry as { username: string; groups: string[] };
    w.username = e.username;
    w.groups = [...e.groups];
  },
  untag_access_entry: (w, _r, k) => void delete w.tags[k],
  ensure_quarantine_policy: (w) => {
    w.quarantine_policy = true;
  },
  label_pod: (w, _r, k) => {
    w.labels[k] = ACT12;
  },
  unlabel_pod: (w, _r, k) => {
    // A JSON-patch `test` op: the label is removed only while it is still ours.
    if (w.labels[k] === ACT12) delete w.labels[k];
  },
  cordon_node: (w, r, k) => {
    r.unschedulable = w.unschedulable;
    w.unschedulable = true;
    w.annotations[k] = ACT12;
  },
  restore_node: (w, r, k) => {
    w.unschedulable = r.unschedulable as boolean;
    delete w.annotations[k];
  },
  suspend_cronjob: (w, r, k) => {
    r.suspend = w.suspend;
    w.suspend = true;
    w.annotations[k] = ACT12;
  },
  restore_cronjob: (w, r, k) => {
    w.suspend = r.suspend as boolean;
    delete w.annotations[k];
  },
  tag_snapshot: (w, _r, k) => {
    w.tags[k] = ACT12;
  },
  tag_image: (w, _r, k) => {
    w.tags[k] = ACT12;
  },
  unshare_snapshot: unshare,
  unshare_image: unshare,
  reshare_snapshot: reshare,
  reshare_image: reshare,
  untag_snapshot: (w, _r, k) => void delete w.tags[k],
  untag_image: (w, _r, k) => void delete w.tags[k],
};

function world(over: Partial<World> = {}): World {
  return {
    attached: ["arn:aws:iam::aws:policy/ReadOnlyAccess"],
    inline: ["AppPolicy"],
    blocked: ["198.51.100.9/32"],
    tags: { team: "payments" },
    boundary: null,
    key: "Active",
    enis: [
      { groups: ["sg-web", "sg-ssh"], tags: {} },
      { groups: ["sg-db"], tags: {} },
    ],
    metadata: "enabled",
    in_asg: true,
    standby: false,
    isolation_group: false,
    pab: [false, true, false, false],
    username: "alice",
    groups: ["system:masters"],
    policies: ["AmazonEKSClusterAdminPolicy"],
    labels: { app: "api" },
    quarantine_policy: false,
    unschedulable: false,
    suspend: false,
    annotations: {},
    shares: ["444455556666", "999988887777", "all"],
    taskCidr: "0.0.0.0/0",
    listenerPolicy: "ELBSecurityPolicy-2016-08",
    ...over,
  };
}

/** What the act changes, read from the model: the effect is in place. */
const CONTAINED: Record<string, (w: World) => boolean> = {
  "aws.iam.role.quarantine": (w) => w.attached.includes(DENY) || w.boundary === "wardensec-defend-denyall-boundary",
  "aws.iam.user.quarantine": (w) => w.attached.includes(DENY) || w.boundary === "wardensec-defend-denyall-boundary",
  "aws.iam.access_key.deactivate": (w) => w.key === "Inactive" && w.tags["wardensec-key-held"] === ACT12,
  "aws.ec2.instance.isolate": (w) =>
    w.enis.every((e) => e.groups.join() === "sg-isolation") && w.metadata === "disabled" && w.standby === w.in_asg,
  "aws.s3.bucket.block_public": (w) => w.pab.every(Boolean),
  "aws.eks.access_entry.suspend": (w) => w.groups.length === 0 && w.policies.length === 0,
  "k8s.pod.isolate": (w) => w.quarantine_policy && w.labels["wardensec.ai/quarantine"] === ACT12,
  "k8s.node.cordon": (w) => w.unschedulable,
  "k8s.cronjob.suspend": (w) => w.suspend,
  "aws.iam.role.fence": (w) => w.inline.includes(FENCE) && w.tags["wardensec-fenced"] === ACT12,
  "aws.iam.user.fence": (w) => w.inline.includes(FENCE) && w.tags["wardensec-fenced"] === ACT12,
  "aws.wafv2.ipset.block": (w) => w.blocked.includes(ADDR) && w.blocked.includes("198.51.100.9/32"),
  "aws.iam.role.perimeter": (w) => w.attached.includes(PERIMETER) && w.tags["wardensec-perimeter"] === ACT12,
  "aws.ec2.snapshot.unshare": (w) => w.shares.join() === OWN.join() && w.tags["wardensec-unshared"] === ACT12,
  "aws.ecs.task.isolate": (w) => w.taskCidr === "10.0.0.2/32",
  "aws.elbv2.listener.set_tls_policy": (w) => w.listenerPolicy === TLS_POLICY,
  "aws.ec2.image.unshare": (w) => w.shares.join() === OWN.join() && w.tags["wardensec-unshared"] === ACT12,
};

function run(a: DefendAction, path: DefendAction["apply"], start: World): { contained: World; after: World } {
  const w = structuredClone(start);
  const rec: Rec = {};
  const key = a.hold.key ?? "";
  for (const s of path.steps) MODEL[s](w, rec, key);
  const contained = structuredClone(w);
  for (const s of path.inverse) MODEL[s](w, rec, key);
  return { contained, after: w };
}

// What Warden creates once and never deletes stays: the isolation group, the quarantine network policy.
const persistent = (w: World): World => ({ ...w, isolation_group: false, quarantine_policy: false });

describe("execute, then inverse, on models", () => {
  const starts: [string, Partial<World>][] = [
    ["a plain target", {}],
    [
      "a target with a boundary, outside an Auto Scaling group",
      { boundary: "arn:aws:iam::444455556666:policy/b", in_asg: false },
    ],
    [
      "a target already partly held",
      { key: "Inactive", unschedulable: true, suspend: true, pab: [true, true, true, true] },
    ],
  ];

  // A row whose box end is a keeper task never re-shares by itself: every inverse it holds that is not Warden's own
  // part runs only under a signed early revert, and only such a row holds one.
  it("lets only a keeper-task row hold a signed-only inverse, and gives it nothing else that is not owned", () => {
    for (const a of ACTIONS) {
      const inverses = paths(a).flatMap((p) => p.inverse);
      const signedOnly = inverses.filter((op) => STEP_OPS[op].signed_only === true);
      if (a.box_end === "keeper_task") {
        expect(signedOnly.length, a.id).toBeGreaterThan(0);
        for (const op of inverses) expect(STEP_OPS[op].owned || STEP_OPS[op].signed_only === true, op).toBe(true);
      } else expect(signedOnly, a.id).toEqual([]);
    }
  });

  it("has a model for every op", () => {
    expect(Object.keys(MODEL).sort()).toEqual([...STEP_OP_IDS].sort());
    expect(Object.keys(CONTAINED).sort()).toEqual([...DEFEND_ACTION_IDS].sort());
  });

  for (const a of ACTIONS) {
    for (const [name, over] of starts) {
      it(`${a.id}: contains, then restores ${name}`, () => {
        for (const path of paths(a)) {
          const start = world(over);
          const { contained, after } = run(a, path, start);
          expect(CONTAINED[a.id]?.(contained), path.inverse_rule).toBe(true);
          expect(persistent(after), path.inverse_rule).toEqual(persistent(start));
        }
      });
    }
  }

  it("never turns on a key it did not turn off", () => {
    const a = ACTIONS.find((x) => x.id === "aws.iam.access_key.deactivate") as DefendAction;
    expect(run(a, a.apply, world({ key: "Inactive" })).after.key).toBe("Inactive");
  });
});

describe("the closed enums", () => {
  it("are unique, in the contract's member shape, and declared by the Defend contract by import", () => {
    const enums = {
      DefendEntryKind: DEFEND_ENTRY_KINDS,
      DefendActionId: DEFEND_ACTION_IDS,
      RefusalCode: REFUSAL_CODES,
      ActEnd: ACT_ENDS,
      Source: SOURCES,
    };
    for (const [name, members] of Object.entries(enums)) {
      expect(new Set(members).size, name).toBe(members.length);
      for (const m of members) expect(m, name).toMatch(/^[A-Za-z0-9_.:-]{1,64}$/);
      expect((CONTRACT.enums as Record<string, readonly string[]>)[name], name).toBe(members);
    }
    expect(DEFEND_ENTRY_KINDS).toContain("revert_accepted");
    expect(DEFEND_ENTRY_KINDS).toHaveLength(42);
    expect(ACT_ENDS).toEqual([
      "reverted_early",
      "expired",
      "renewed_live",
      "held",
      "revert_failed",
      "undone_externally",
      "live",
      "refused",
    ]);
    expect(SOURCES).toEqual(["manual", "standing", "drill"]);
  });
});
