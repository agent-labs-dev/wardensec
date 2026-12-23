import type { HoldMode as SignedHold } from "../authority/kernel/genesiscarry.js";
import type { DefendConfig } from "../authority/kernel/kinds/defend.js";
import type { AccountId, ClusterName, JsonValue, RegionOrGlobal, Sha256Hex, Token } from "../model/index.js";
import { tokenOr } from "../model/index.js";
import { canonicalHash } from "../normalise/canonical.js";
import type { SelfCode } from "../rules/selfcodes/index.js";
import type { SelfSignal } from "../rules/types.js";
import type { ProtectedSet } from "../verifier/judge/protect.js";
import type { SelfCheckStatus } from "./receipt.js";

// Defend's proof every run. A refused read is a coverage gap, never a pass (Principle 7): it lands in `gaps` and moves
// the code's receipt off `complete`.

// The codes this check raises, registered in src/rules/selfcodes/defend.ts and routed by the run's rules step
// (src/run/defend-checks.ts): each signal is a SelfSignal.
export const DEFEND_SELFCHECK_CODES = [
  "DEFEND_RESIDUE",
  "DEFEND_DRIFT",
  "DEFEND_GUARD_ABSENT",
  "PROTECTION_SQUATTED",
  "DEFEND_BREAKGLASS_UNSIGNED",
] as const satisfies readonly SelfCode[];
export type DefendSelfCheckCode = (typeof DEFEND_SELFCHECK_CODES)[number];

export interface DefendSignal extends Omit<SelfSignal, "code"> {
  readonly code: DefendSelfCheckCode;
}

export interface DefendReceipt {
  readonly code: DefendSelfCheckCode;
  readonly status: SelfCheckStatus;
  readonly sentence: string | null;
}

export interface DefendGap {
  readonly code: DefendSelfCheckCode;
  readonly account: AccountId;
  readonly cluster?: ClusterName;
  /** Static read name: `iam`, `ec2`, `access_entries`, `k8s`, `org_path`, `fingerprint:<name>`, `trust:<role>`. */
  readonly read: Token;
  /** The API's error code, or `not_read`, `not_signed`, `incomplete_path`. */
  readonly reason: Token;
}

// ---- inputs ----

export type DefendRead<T> =
  | { readonly status: "read"; readonly value: T }
  | { readonly status: "refused"; readonly reason: string };

export type HoldMode = "organisation" | "account";

/** One account in scope and its signed hold mode; in `organisation` mode, the guard ids its hold field signs. */
export interface DefendScopeEntry {
  readonly account: AccountId;
  readonly hold: HoldMode;
  /** From the account's hold field; when absent the walk uses `guard_policy_ids`. */
  readonly policy_ids?: { readonly hold: string; readonly sts: string };
}

/** The scope from the signed hold field, one entry per account. */
export function defendScopeOf(holds: readonly SignedHold[]): DefendScopeEntry[] {
  return holds.map((h) =>
    h.mode === "account"
      ? { account: h.account_id as AccountId, hold: "account" }
      : {
          account: h.account_id as AccountId,
          hold: "organisation",
          policy_ids: { hold: h.policy_ids.hold, sts: h.policy_ids.sts },
        },
  );
}

/** What the authority fold says about Defend (signed facts only). */
export interface DefendAuthorityView {
  readonly enabled: boolean;
  readonly scope: readonly DefendScopeEntry[];
  /** From `defend.enable` `scope.clusters`: the Defend-enabled clusters. */
  readonly clusters: readonly { readonly account: AccountId; readonly cluster: ClusterName }[];
  readonly mgmt_account: AccountId | null;
  /** From `defend.enable`: Defend-Hold and the RCP. */
  readonly guard_policy_ids: { readonly hold: string; readonly sts: string } | null;
  readonly verifier_role_arn: string | null;
  readonly protected: ProtectedSet | null;
  readonly breakglass_arns: readonly string[];
  /** The adopted release's fingerprints. */
  readonly release_fingerprints: Readonly<Partial<Record<DefendFingerprintName, string>>> | null;
}

const EKS_CLUSTER_ARN = /^arn:aws(?:-[a-z]+)*:eks:[a-z0-9-]+:([0-9]{12}):cluster\/([0-9A-Za-z][A-Za-z0-9_-]{0,99})$/;

/**
 * effective Defend configuration in the shape the self-check reads: on or off from the fold's one reading
 * (`defendConfig`), the scope and hold modes from the signed hold field, the Defend-enabled clusters parsed from the
 * signed cluster ARNs, the break-glass ARNs, and the verifier's role in the hub.
 */
export function defendAuthorityView(
  config: DefendConfig | null,
  at: { readonly hub: AccountId; readonly partition: string; readonly mgmt_account: AccountId | null },
): DefendAuthorityView {
  const clusters = (config?.scope.clusters ?? []).flatMap((arn) => {
    const m = EKS_CLUSTER_ARN.exec(arn);
    return m === null ? [] : [{ account: m[1] as AccountId, cluster: m[2] as ClusterName }];
  });
  return {
    enabled: config !== null,
    scope: config === null ? [] : defendScopeOf(config.hold),
    clusters,
    mgmt_account: at.mgmt_account,
    // Each account's own hold field carries its guard ids; there is no enable-wide pair at launch.
    guard_policy_ids: null,
    verifier_role_arn: `arn:${at.partition}:iam::${at.hub}:role/Wardensec-Defend-Verifier`,
    protected: null,
    breakglass_arns: (config?.breakglass ?? []).map((b) => b.arn),
    release_fingerprints: null,
  };
}

export interface IamPrincipalView {
  readonly type: "role" | "user";
  readonly name: string;
  readonly path?: string;
  readonly unique_id: string;
  readonly attached_policy_arns: readonly string[];
  readonly boundary_arn: string | null;
  readonly tag_keys: readonly string[];
}

export interface Ec2View {
  readonly instances: readonly { readonly id: string; readonly tag_keys: readonly string[] }[];
  readonly enis: readonly { readonly id: string; readonly tag_keys: readonly string[] }[];
}

export interface AccessEntryView {
  readonly principal_arn: string;
  readonly username: string;
  readonly groups: readonly string[];
  readonly tag_keys: readonly string[];
}

export interface K8sObjectView {
  readonly kind: "Pod" | "Node" | "CronJob";
  readonly uid: string;
  readonly label_keys: readonly string[];
  readonly annotation_keys: readonly string[];
  /** A node's instance id, from its provider id. */
  readonly instance_id?: string;
}

export interface K8sView {
  readonly cluster_roles: readonly string[];
  readonly objects: readonly K8sObjectView[];
}

/** One level of `ListParents` to the root, with `ListPoliciesForTarget` at it; the account first, the root last. */
export interface OrgLevel {
  readonly target_id: string;
  readonly policy_ids: readonly string[];
}

export const DEFEND_FINGERPRINT_NAMES = [
  "defend_act",
  "defend_act_guard",
  "defend_boundary",
  "defend_denyall",
  "defend_denyall_boundary",
  "defend_verifier_role",
  "defend_vap",
  "defend_clusterrole",
] as const;
export type DefendFingerprintName = (typeof DEFEND_FINGERPRINT_NAMES)[number];

/** The roles whose trust must name only the verifier. */
export const DEFEND_TRUSTING_ROLES = ["Wardensec-Defend-Act", "Wardensec-Defend-K8s"] as const;
export type DefendTrustingRole = (typeof DEFEND_TRUSTING_ROLES)[number];

export interface DefendReads {
  readonly iam: readonly {
    readonly account: AccountId;
    readonly read: DefendRead<{ readonly principals: readonly IamPrincipalView[] }>;
  }[];
  readonly ec2: readonly {
    readonly account: AccountId;
    readonly region: RegionOrGlobal;
    readonly read: DefendRead<Ec2View>;
  }[];
  readonly clusters: readonly {
    readonly account: AccountId;
    readonly region: RegionOrGlobal;
    readonly cluster: ClusterName;
    readonly access_entries: DefendRead<readonly AccessEntryView[]>;
    readonly k8s: DefendRead<K8sView>;
  }[];
  readonly org_paths: readonly { readonly account: AccountId; readonly read: DefendRead<readonly OrgLevel[]> }[];
  /** A document (or normalised projection) per name; null when the resource does not exist. */
  readonly fingerprints: readonly {
    readonly account: AccountId;
    readonly name: DefendFingerprintName;
    readonly read: DefendRead<JsonValue | null>;
  }[];
  /** A role's trust policy; null when the role does not exist. */
  readonly trust: readonly {
    readonly account: AccountId;
    readonly role: DefendTrustingRole;
    readonly read: DefendRead<JsonValue | null>;
  }[];
}

export interface DefendSelfCheckInputs {
  readonly hub_account: AccountId;
  /** Every account in the scanner's scope. */
  readonly accounts: readonly AccountId[];
  readonly authority: DefendAuthorityView;
  readonly reads: DefendReads;
}

export interface DefendSelfCheckResult {
  readonly signals: DefendSignal[];
  readonly receipts: DefendReceipt[];
  readonly gaps: DefendGap[];
  /** Observed fingerprints, filled for a name only when every observation of it was read and agreed. */
  readonly fingerprints: Partial<Record<DefendFingerprintName, Sha256Hex>>;
}

// ---- markers ----

// IAM and session tag keys are case-insensitive; EC2, EKS and Kubernetes keys are case-sensitive and only the exact
// keys Warden writes are ours.
const IAM_HELD = "wardensec-held";
const IAM_KEY_HELD = "wardensec-key-held";
const EC2_ISOLATED = "wardensec:isolated";
const EKS_SUSPENDED = "wardensec:suspended";
const K8S_MARKERS: Readonly<Record<K8sObjectView["kind"], readonly string[]>> = {
  Pod: ["wardensec.ai/quarantine"],
  Node: ["wardensec.ai/cordon"],
  CronJob: ["wardensec.ai/suspend"],
};
const DEFEND_K8S_MARKERS: ReadonlySet<string> = new Set(Object.values(K8S_MARKERS).flat());
const DEFEND_CLUSTERROLE = "wardensec-defend";
const DEFEND_PREFIX = /^wardensec-defend-/i;
const LOOKS_OURS = /^[Ww][Aa][Rr][Dd][Ee][Nn][Ss][Ee][Cc](?![a-z])/;
const NODE_LABEL_OURS = /^wardensec\.ai\//;
const DEFEND_K8S_ROLE = /^arn:aws(-[a-z]+)*:iam::([0-9]{12}):role\/Wardensec-Defend-K8s$/;
const ROOT_ID = /^r-[0-9a-z]{4,32}$/;
// The access entries the gate stack itself puts on the resident cluster (infra/cloudformation/wardensec-gate.yaml): the
// role in the cluster's own account, its username and its groups, all three exactly as the template writes them.
const INSTALL_ACCESS_ENTRIES: readonly { role: string; username: string; groups: readonly string[] }[] = [
  { role: "Wardensec-Gate-Kube", username: "wardensec-gate", groups: ["wardensec-gate"] },
  { role: "Wardensec-Gate-Retire-Kube", username: "wardensec-retire", groups: ["wardensec-retire"] },
  { role: "Wardensec-Installer", username: "wardensec-installer", groups: ["wardensec-installers"] },
];
const ROOT_ROLE_ARN = /^arn:aws(-[a-z]+)*:iam::([0-9]{12}):role\/([A-Za-z0-9_+=,.@-]{1,64})$/;

/** Whether an access entry is one the gate stack wrote in this account, matched on principal, username and groups. */
function installEntry(e: AccessEntryView, account: AccountId): boolean {
  const m = ROOT_ROLE_ARN.exec(e.principal_arn);
  if (m === null || m[2] !== account) return false;
  return INSTALL_ACCESS_ENTRIES.some(
    (x) =>
      x.role === m[3] &&
      x.username === e.username &&
      x.groups.length === e.groups.length &&
      x.groups.every((g) => e.groups.includes(g)),
  );
}

const lastSegment = (arn: string): string => arn.slice(arn.lastIndexOf("/") + 1);
const iamKey = (keys: readonly string[], key: string): boolean => keys.some((k) => k.toLowerCase() === key);
const subjectOf = (kind: string, id: string): Token => (id === "" ? kind : tokenOr(`${kind}:${id}`, kind));
const reasonOf = (r: string): Token => tokenOr(r, "ReadFailed");

/** sha256 of the canonical document. IAM returns policy documents URL-encoded; null when it is not JSON. */
export function defendFingerprint(doc: JsonValue): Sha256Hex | null {
  const parsed = parseDocument(doc);
  return parsed === undefined ? null : canonicalHash(parsed);
}

function parseDocument(doc: JsonValue): JsonValue | undefined {
  if (typeof doc !== "string") return doc;
  try {
    const text = doc.trimStart().startsWith("%") ? decodeURIComponent(doc) : doc;
    return JSON.parse(text) as JsonValue;
  } catch {
    return undefined;
  }
}

const asList = (v: unknown): unknown[] => (Array.isArray(v) ? v : v === undefined ? [] : [v]);
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Every Allow statement names exactly the verifier role as its only principal, and there is at least one. */
export function trustsOnlyVerifier(doc: JsonValue, verifierArn: string | null): boolean {
  if (verifierArn === null) return false;
  const parsed = parseDocument(doc);
  if (!isObject(parsed)) return false;
  const allows = asList(parsed.Statement).filter((s) => isObject(s) && s.Effect === "Allow");
  if (allows.length === 0) return false;
  return allows.every((s) => {
    if (!isObject(s) || "NotPrincipal" in s || !isObject(s.Principal)) return false;
    const keys = Object.keys(s.Principal);
    if (keys.length !== 1 || keys[0] !== "AWS") return false;
    const aws = asList(s.Principal.AWS);
    return aws.length > 0 && aws.every((p) => p === verifierArn);
  });
}

// ---- the evaluation ----

class Tally {
  readonly signals: DefendSignal[] = [];
  readonly gaps: DefendGap[] = [];
  private readonly slots = new Map<DefendSelfCheckCode, number>();
  private readonly caveats = new Map<DefendSelfCheckCode, string[]>();

  /** One read this code depends on: counted, and a gap when it was not answered. */
  slot<T>(
    code: DefendSelfCheckCode,
    where: { account: AccountId; cluster?: ClusterName },
    name: Token,
    r: DefendRead<T> | undefined,
  ): T | undefined {
    this.slots.set(code, (this.slots.get(code) ?? 0) + 1);
    if (r?.status === "read") return r.value;
    this.gap(code, where, name, r === undefined ? "not_read" : reasonOf(r.reason));
    return undefined;
  }

  gap(code: DefendSelfCheckCode, where: { account: AccountId; cluster?: ClusterName }, read: Token, reason: Token) {
    this.gaps.push({
      code,
      account: where.account,
      ...(where.cluster === undefined ? {} : { cluster: where.cluster }),
      read,
      reason,
    });
  }

  caveat(code: DefendSelfCheckCode, sentence: string) {
    this.caveats.set(code, [...(this.caveats.get(code) ?? []), sentence]);
  }

  receipt(code: DefendSelfCheckCode, what: string): DefendReceipt {
    const total = this.slots.get(code) ?? 0;
    const missed = this.gaps.filter((g) => g.code === code).length;
    const caveats = this.caveats.get(code) ?? [];
    if (missed === 0 && caveats.length === 0) return { code, status: "complete", sentence: null };
    const sentences = [...caveats];
    if (missed > 0) {
      sentences.unshift(
        `${missed} of ${total} reads behind ${what} were refused or not made, so it is not proven there.`,
      );
    }
    const status: SelfCheckStatus = missed > 0 && missed === total ? "unobserved" : "partial";
    return { code, status, sentence: sentences.join(" ") };
  }
}

function residue(i: DefendSelfCheckInputs, t: Tally): void {
  const code = "DEFEND_RESIDUE";
  const hit = (
    account: AccountId,
    kind: Token,
    id: string,
    extra: { region?: RegionOrGlobal; cluster?: ClusterName } = {},
  ) => t.signals.push({ code, account, ...extra, subject: subjectOf(kind, id), facts: { kind } });

  for (const account of i.accounts) {
    const iam = t.slot(code, { account }, "iam", i.reads.iam.find((x) => x.account === account)?.read);
    for (const p of iam?.principals ?? []) {
      if (p.type === "role" && DEFEND_PREFIX.test(p.name)) hit(account, "role", p.unique_id);
      const policies = [...p.attached_policy_arns, ...(p.boundary_arn === null ? [] : [p.boundary_arn])];
      if (policies.some((a) => DEFEND_PREFIX.test(lastSegment(a)))) hit(account, "policy_attached", p.unique_id);
      if (iamKey(p.tag_keys, IAM_HELD)) hit(account, "principal_held", p.unique_id);
      if (p.type === "user" && iamKey(p.tag_keys, IAM_KEY_HELD)) hit(account, "principal_key_held", p.unique_id);
    }
    const ec2Reads = i.reads.ec2.filter((x) => x.account === account);
    if (ec2Reads.length === 0) t.slot(code, { account }, "ec2", undefined);
    for (const e of ec2Reads) {
      const v = t.slot(code, { account }, "ec2", e.read);
      for (const x of v?.instances ?? [])
        if (x.tag_keys.includes(EC2_ISOLATED)) hit(account, "instance_isolated", x.id, { region: e.region });
      for (const x of v?.enis ?? [])
        if (x.tag_keys.includes(EC2_ISOLATED)) hit(account, "eni_isolated", x.id, { region: e.region });
    }
  }
  for (const c of i.reads.clusters) {
    const where = { account: c.account, cluster: c.cluster };
    const at = { region: c.region, cluster: c.cluster };
    for (const e of t.slot(code, where, "access_entries", c.access_entries) ?? []) {
      if (DEFEND_PREFIX.test(lastSegment(e.principal_arn))) hit(c.account, "access_entry_defend", "", at);
      if (e.tag_keys.includes(EKS_SUSPENDED)) hit(c.account, "access_entry_suspended", "", at);
    }
    const k8s = t.slot(code, where, "k8s", c.k8s);
    if (k8s?.cluster_roles.includes(DEFEND_CLUSTERROLE)) hit(c.account, "clusterrole", "", at);
    for (const o of k8s?.objects ?? []) {
      const markers = K8S_MARKERS[o.kind];
      if ([...o.label_keys, ...o.annotation_keys].some((k) => markers.includes(k)))
        hit(c.account, `${o.kind.toLowerCase()}_marked`, o.uid, at);
    }
  }
}

/**
 * Where each fingerprinted resource lives: the verifier role in the hub, the admission policy and the ClusterRole in
 * each account owning a Defend-enabled cluster, every other resource in each scope account.
 */
function fingerprintAccounts(
  name: DefendFingerprintName,
  hub: AccountId,
  scope: DefendAuthorityView["scope"],
  clusterAccounts: ReadonlySet<AccountId>,
): readonly AccountId[] {
  if (name === "defend_verifier_role") return [hub];
  if (name === "defend_vap" || name === "defend_clusterrole") return [...clusterAccounts];
  return [...new Set(scope.map((s) => s.account))];
}

function drift(i: DefendSelfCheckInputs, t: Tally): Partial<Record<DefendFingerprintName, Sha256Hex>> {
  const code = "DEFEND_DRIFT";
  const a = i.authority;
  const observed = new Map<DefendFingerprintName, Sha256Hex | null>();
  for (const f of i.reads.fingerprints) {
    const read: Token = `fingerprint:${f.name}`;
    if (a.release_fingerprints === null) {
      observed.set(f.name, null);
      continue;
    }
    const doc = t.slot(code, { account: f.account }, read, f.read);
    if (f.read.status !== "read") {
      observed.set(f.name, null);
      continue;
    }
    const fp = doc === null || doc === undefined ? null : defendFingerprint(doc);
    const prior = observed.get(f.name);
    observed.set(f.name, fp !== null && (prior === undefined || prior === fp) ? fp : null);
    const expected = a.release_fingerprints[f.name];
    // A name the release does not sign is a gap, raised once below.
    if (expected !== undefined && fp !== expected) {
      t.signals.push({
        code,
        account: f.account,
        subject: f.name,
        facts: { present: doc !== null, parseable: doc === null || fp !== null },
      });
    }
  }
  // Every (account, name) the signed scope says must exist is read: an account the adapter dropped is a gap, never a
  // silent pass because another account answered for the name.
  const clusterAccounts = new Set(a.clusters.map((c) => c.account));
  for (const name of DEFEND_FINGERPRINT_NAMES) {
    if (a.release_fingerprints?.[name] === undefined) {
      t.slot(code, { account: i.hub_account }, `fingerprint:${name}`, { status: "refused", reason: "not_signed" });
      continue;
    }
    for (const account of fingerprintAccounts(name, i.hub_account, a.scope, clusterAccounts)) {
      if (!i.reads.fingerprints.some((f) => f.name === name && f.account === account)) {
        t.slot(code, { account }, `fingerprint:${name}`, undefined);
      }
    }
  }
  for (const { account } of a.scope) {
    for (const role of DEFEND_TRUSTING_ROLES) {
      const r = i.reads.trust.find((x) => x.account === account && x.role === role)?.read;
      // The Kubernetes role exists only where a Defend-enabled cluster does; elsewhere its absence is expected, and a
      // role there that trusts anyone but the verifier is still drift.
      const required = role !== "Wardensec-Defend-K8s" || clusterAccounts.has(account);
      if (!required) {
        if (r?.status === "read" && r.value !== null && !trustsOnlyVerifier(r.value, a.verifier_role_arn)) {
          t.signals.push({
            code,
            account,
            subject: `trust:${role}`,
            facts: { present: true, trusts_only_verifier: false },
          });
        }
        continue;
      }
      const doc = t.slot(code, { account }, `trust:${role}`, r);
      if (r?.status !== "read") continue;
      const ok = doc !== null && doc !== undefined && trustsOnlyVerifier(doc, a.verifier_role_arn);
      if (!ok) {
        t.signals.push({
          code,
          account,
          subject: `trust:${role}`,
          facts: { present: doc !== null, trusts_only_verifier: false },
        });
      }
    }
  }
  const out: Partial<Record<DefendFingerprintName, Sha256Hex>> = {};
  for (const [name, fp] of observed) if (fp !== null) out[name] = fp;
  return out;
}

function guardWalk(i: DefendSelfCheckInputs, t: Tally): void {
  const code = "DEFEND_GUARD_ABSENT";
  const a = i.authority;
  for (const { account, hold, policy_ids } of a.scope) {
    // hold mode `account` has no walk; its containments are held by re-assertion.
    if (hold !== "organisation") continue;
    if (account === a.mgmt_account) {
      t.caveat(
        code,
        `Account ${account} is the management account, which SCPs never bind, so its guard cannot be walked; containments there carry that caveat.`,
      );
      continue;
    }
    const path = t.slot(code, { account }, "org_path", i.reads.org_paths.find((x) => x.account === account)?.read);
    if (path === undefined) continue;
    if (path.length === 0 || path[0]?.target_id !== account || !ROOT_ID.test(path[path.length - 1]?.target_id ?? "")) {
      t.gap(code, { account }, "org_path", "incomplete_path");
      continue;
    }
    const ids = new Set(path.flatMap((l) => l.policy_ids));
    // The account's own signed hold field first; the enable body's ids otherwise.
    const signed = policy_ids ?? a.guard_policy_ids;
    const ids_signed = signed !== null;
    const hold_on_path = ids_signed && ids.has(signed.hold);
    const sts_on_path = ids_signed && ids.has(signed.sts);
    if (!hold_on_path || !sts_on_path) {
      t.signals.push({
        code,
        account,
        subject: "guard_walk",
        facts: { policy_ids_signed: ids_signed, hold_on_path, sts_on_path },
      });
    }
  }
}

function squatting(i: DefendSelfCheckInputs, t: Tally): void {
  const code = "PROTECTION_SQUATTED";
  const set = i.authority.protected;
  if (set === null) {
    t.caveat(
      code,
      "No signed protected set is in force, so nothing that looks like Warden's could be checked against it.",
    );
    t.slot(code, { account: i.hub_account }, "protected_set", { status: "refused", reason: "not_signed" });
    return;
  }
  for (const account of i.accounts) {
    const iam = t.slot(code, { account }, "iam", i.reads.iam.find((x) => x.account === account)?.read);
    for (const p of iam?.principals ?? []) {
      const names = [p.name, ...(p.path ?? "").split("/")];
      if (!set.ids.has(p.unique_id) && names.some((n) => LOOKS_OURS.test(n)))
        t.signals.push({ code, account, subject: subjectOf(p.type, p.unique_id), facts: { kind: p.type } });
    }
    const ec2Reads = i.reads.ec2.filter((x) => x.account === account);
    if (ec2Reads.length === 0) t.slot(code, { account }, "ec2", undefined);
    for (const e of ec2Reads) {
      for (const x of t.slot(code, { account }, "ec2", e.read)?.instances ?? []) {
        const looks = x.tag_keys.some((k) => LOOKS_OURS.test(k) && k !== EC2_ISOLATED);
        if (looks && !set.instances.has(x.id))
          t.signals.push({
            code,
            account,
            region: e.region,
            subject: subjectOf("instance", x.id),
            facts: { kind: "instance" },
          });
      }
    }
  }
  for (const c of i.reads.clusters) {
    for (const o of t.slot(code, { account: c.account, cluster: c.cluster }, "k8s", c.k8s)?.objects ?? []) {
      if (o.kind !== "Node") continue;
      const looks = o.label_keys.some((k) => NODE_LABEL_OURS.test(k) && !DEFEND_K8S_MARKERS.has(k));
      const ours = set.k8s_uids.has(o.uid) || (o.instance_id !== undefined && set.instances.has(o.instance_id));
      if (looks && !ours)
        t.signals.push({
          code,
          account: c.account,
          region: c.region,
          cluster: c.cluster,
          subject: subjectOf("node", o.uid),
          facts: { kind: "node" },
        });
    }
  }
}

function breakglass(i: DefendSelfCheckInputs, t: Tally): void {
  const code = "DEFEND_BREAKGLASS_UNSIGNED";
  const signed = new Set(i.authority.breakglass_arns);
  for (const c of i.reads.clusters) {
    // The Defend Kubernetes role of this cluster's own account; another account's role of that name is not ours.
    const isDefendRole = (arn: string) => DEFEND_K8S_ROLE.exec(arn)?.[2] === c.account;
    for (const e of t.slot(code, { account: c.account, cluster: c.cluster }, "access_entries", c.access_entries) ??
      []) {
      const username_claimed = LOOKS_OURS.test(e.username);
      const group_claimed = e.groups.some((g) => LOOKS_OURS.test(g));
      if (!username_claimed && !group_claimed) continue;
      if (signed.has(e.principal_arn) || isDefendRole(e.principal_arn) || installEntry(e, c.account)) continue;
      t.signals.push({
        code,
        account: c.account,
        region: c.region,
        cluster: c.cluster,
        subject: "access_entry",
        facts: { username_claimed, group_claimed },
      });
    }
  }
}

/**
 * `onNow` is Defend's state by a fold read after the estate (true, false, or null unread). The authority view is the
 * run's start; on a fresh install the readback lands and the install service deploys Defend's stacks after it,
 * so a residue judged against the start alone raises Defend's own pieces. Turned on since: no residue exists, and the
 * checks of an enabled Defend wait for the next run, whose fold holds it. Unread or off: the start's view decides.
 */
export function evaluateDefendSelfCheck(i: DefendSelfCheckInputs, onNow: boolean | null = null): DefendSelfCheckResult {
  const t = new Tally();
  if (!i.authority.enabled && onNow === true) {
    return {
      signals: [],
      gaps: [],
      fingerprints: {},
      receipts: [{ code: "DEFEND_RESIDUE", status: "complete", sentence: null }],
    };
  }
  if (!i.authority.enabled) {
    residue(i, t);
    return {
      signals: t.signals,
      gaps: t.gaps,
      fingerprints: {},
      receipts: [t.receipt("DEFEND_RESIDUE", "the residue check")],
    };
  }
  const fingerprints = drift(i, t);
  guardWalk(i, t);
  squatting(i, t);
  breakglass(i, t);
  return {
    signals: t.signals,
    gaps: t.gaps,
    fingerprints,
    receipts: [
      t.receipt("DEFEND_DRIFT", "the fingerprint and trust check"),
      t.receipt("DEFEND_GUARD_ABSENT", "the guard walk"),
      t.receipt("PROTECTION_SQUATTED", "the squatting check"),
      t.receipt("DEFEND_BREAKGLASS_UNSIGNED", "the break-glass check"),
    ],
  };
}
