import type { EventRecord } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { Finding, FindingResource } from "../model/finding.js";
import type { Handle } from "../model/primitives.js";
import { kindSpec } from "../normalise/evidence.js";
import type { HandleTable, KeyedHasher } from "../normalise/handles.js";
import { type BaselineShown, shownKey } from "./carried.js";
import type { Composition } from "./composition.js";
import type { RunArtifacts } from "./lifecycle.js";

// A change check judges records other runs read, whose handles name something else here. Each surface reads them through
// this: this run's handle for the same resource by the keyed identity both runs share, or null when none names it.

export interface HeldHandles {
  /** This run's handle for `r` as `f` names it; null for a held record's resource this run holds no name for. */
  own(f: Pick<Finding, "evidence">, r: Pick<FindingResource, "handle" | "type">): Handle | null;
  /** For a row this run carried: this run's handle for the name its baseline's board gave `r`; null for none. */
  carried(f: Pick<Finding, "finding_id">, r: Pick<FindingResource, "handle" | "type">): Handle | null;
  /** What a surface shows of `f`: its resources by this run's handle or null, then what its cited writes name. */
  shown(f: Pick<Finding, "finding_id" | "rule_id" | "evidence" | "resources">, made: boolean): readonly Shown[];
}

export interface Shown {
  readonly type: string;
  readonly handle: string;
  readonly own: Handle | null;
  /** Named by a cited write, not one of the finding's own resources. */
  readonly extra?: true;
  /** Its write's kind, by WRITES_NAMED's order. */
  readonly rank?: number;
}

/** The first `n` a surface shows, the finding's own resources always among them, in the order given. */
export function shownFirst(shown: readonly Shown[], n: number): Shown[] {
  const own = shown.filter((x) => x.extra !== true);
  const keep = new Set([...own, ...shown.filter((x) => x.extra === true)].slice(0, n));
  return shown.filter((x) => keep.has(x));
}

export const NO_HELD: HeldHandles = {
  own: (_f, r) => r.handle,
  carried: () => null,
  shown: (f, made) => f.resources.map((r) => ({ type: r.type, handle: r.handle, own: made ? r.handle : null })),
};

export interface HeldHandlesInput {
  readonly held: readonly EvidenceRecord[];
  readonly evidence: readonly EvidenceRecord[];
  readonly events: readonly EventRecord[];
  readonly handles: HandleTable;
  readonly keyed: KeyedHasher;
  /** Their held records are named at once, so a name added is in every table drawn. */
  readonly findings?: readonly Pick<Finding, "evidence" | "resources">[];
  readonly shown?: BaselineShown["names"];
  readonly shownOwn?: BaselineShown["own"];
}

const PARTITIONS = ["aws", "aws-cn", "aws-us-gov"] as const;
const PLAIN_NAME = /^[A-Za-z0-9_+=,.@-]{1,128}$/;

export function heldHandlesOf(input: HeldHandlesInput): HeldHandles {
  const carried = carriedOf(input.handles, input.shown);
  const named = namedOf(input, carried);
  if (input.held.length === 0) return { own: NO_HELD.own, carried, shown: named(NO_HELD.own) };
  const byEid = new Map(input.held.map((r) => [r.eid as string, r]));
  let names: ReadonlyMap<string, string> | null = null;
  const made = new Map<string, Handle | null>();
  const translate = (r: EvidenceRecord): Handle | null => {
    const kept = made.get(r.eid);
    if (kept !== undefined) return kept;
    names ??= namesOf(input);
    const known = names;
    const text = identitiesOf(r)
      .map((h) => known.get(h))
      .find((t) => t !== undefined);
    const name = text ?? constantName(r, input.keyed);
    const out = name === undefined ? null : input.handles.resource(name);
    made.set(r.eid, out);
    return out;
  };
  const ownRecords = new Map(input.evidence.map((r) => [r.eid as string, r]));
  const events = new Map(input.events.map((e) => [e.tid as string, e]));
  const heldBy = new Map<string, EvidenceRecord[]>();
  for (const r of input.held) {
    const key = `${r.resource.handle}|${r.resource.type}`;
    heldBy.set(key, [...(heldBy.get(key) ?? []), r]);
  }
  const one = (records: readonly EvidenceRecord[]): Handle | null => {
    const found = new Set(records.map(translate));
    return found.size === 1 ? ([...found][0] ?? null) : null;
  };
  // A record or call of this run the finding cites names it under this number: it is this run's.
  const citedHere = (f: Pick<Finding, "evidence">, r: Pick<FindingResource, "handle" | "type">): boolean =>
    f.evidence.some((c) => {
      const rec = ownRecords.get(c.ref);
      if (rec !== undefined) return rec.resource.handle === r.handle && rec.resource.type === r.type;
      const e = events.get(c.ref);
      return (
        e !== undefined &&
        (e.principal.handle === r.handle ||
          e.resources.some((x) => x.handle === r.handle && x.type === r.type) ||
          (Object.values(e.request).includes(r.handle) && requestNames(r)))
      );
    });
  // An untyped request value: no held record of the kind has it, or this run's name is its identity.
  const requestNames = (r: Pick<FindingResource, "handle" | "type">): boolean => {
    const same = heldBy.get(`${r.handle}|${r.type}`);
    const text = input.handles.expand(r.handle)?.text;
    if (same === undefined) return true;
    const h = text === undefined ? undefined : input.keyed(String(text));
    return h !== undefined && same.every((rec) => identitiesOf(rec).includes(h));
  };
  const own = (f: Pick<Finding, "evidence">, r: Pick<FindingResource, "handle" | "type">): Handle | null => {
    if (citedHere(f, r)) return r.handle;
    const named = (rec: EvidenceRecord | undefined): rec is EvidenceRecord =>
      rec !== undefined && rec.resource.handle === r.handle && rec.resource.type === r.type;
    const cited = f.evidence.map((c) => byEid.get(c.ref)).filter(named);
    if (cited.length > 0) return one(cited);
    // A held record the finding names without citing it: by the held state alone.
    const uncited = heldBy.get(`${r.handle}|${r.type}`);
    return uncited === undefined ? r.handle : one(uncited);
  };
  for (const f of input.findings ?? []) for (const r of f.resources) own(f, r);
  return { own, carried, shown: named(own) };
}

// The writes that name what they act on, by service and call, and the request keys that do: a finding is shown with
// these names only from a call it cites that is in this table and succeeded. A read, a refused call or any other call
// names nothing.
const ROLE = ["roleName", "AWS::IAM::Role"] as const;
const USER = ["userName", "AWS::IAM::User"] as const;
const GROUP = ["groupName", "AWS::IAM::Group"] as const;
const POLICY = ["policyArn", "AWS::IAM::Policy"] as const;
const PROFILE = ["instanceProfileName", "AWS::IAM::InstanceProfile"] as const;
const BUCKET = ["bucketName", "AWS::S3::Bucket"] as const;
const SG = ["groupId", "AWS::EC2::SecurityGroup"] as const;
type Named = readonly (readonly [string, string])[];
// By the kind of write, what it names comes first: access (trust, policies, principals made, grants), then a bucket's
// exposure, then network rules, then a bucket's data settings.
export interface WriteNamed {
  readonly keys: Named;
  readonly rank: number;
}
const each = (source: string, names: readonly string[], keys: Named, rank: number) =>
  names.map((n) => [`${source}|${n}`, { keys, rank }] as const);
export const WRITES_NAMED: ReadonlyMap<string, WriteNamed> = new Map([
  ...each("iam.amazonaws.com", ["UpdateAssumeRolePolicy", "CreateRole", "PutRolePolicy"], [ROLE], 0),
  ...each("iam.amazonaws.com", ["CreateUser", "PutUserPolicy", "CreateAccessKey", "CreateLoginProfile"], [USER], 0),
  ...each("iam.amazonaws.com", ["PutGroupPolicy"], [GROUP], 0),
  ...each("iam.amazonaws.com", ["AttachRolePolicy"], [ROLE, POLICY], 0),
  ...each("iam.amazonaws.com", ["AttachUserPolicy"], [USER, POLICY], 0),
  ...each("iam.amazonaws.com", ["AttachGroupPolicy"], [GROUP, POLICY], 0),
  ...each("iam.amazonaws.com", ["AddUserToGroup"], [USER, GROUP], 0),
  ...each("iam.amazonaws.com", ["AddRoleToInstanceProfile"], [PROFILE, ROLE], 0),
  ...each(
    "kms.amazonaws.com",
    ["CreateGrant"],
    [
      ["keyId", "AWS::KMS::Key"],
      ["granteePrincipal", "AWS::IAM::Principal"],
    ],
    0,
  ),
  ...each(
    "s3.amazonaws.com",
    ["PutBucketPolicy", "DeleteBucketPolicy", "PutBucketAcl", "PutPublicAccessBlock", "DeletePublicAccessBlock"],
    [BUCKET],
    1,
  ),
  ...each(
    "ec2.amazonaws.com",
    ["AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "ModifySecurityGroupRules"],
    [SG],
    2,
  ),
  ...each(
    "s3.amazonaws.com",
    [
      "PutBucketLifecycle",
      "PutBucketLifecycleConfiguration",
      "PutBucketVersioning",
      "PutBucketReplication",
      "PutBucketEncryption",
      "DeleteBucketEncryption",
    ],
    [BUCKET],
    3,
  ),
]);
// Rules whose finding is about the caller itself: the caller stays first, and what its writes name follows it.
export const ACTOR_SUBJECT: ReadonlySet<string> = new Set([
  "V-012",
  "V-016",
  "V-017",
  "V-017a",
  "V-018",
  "V-022",
  "V-026",
  "V-043",
]);
const IAM_KIND: Readonly<Record<string, string>> = {
  roleName: "role",
  userName: "user",
  groupName: "group",
  instanceProfileName: "instance-profile",
};
const AWS_OWNED = /^arn:aws[a-z-]*:iam::aws:policy\/[A-Za-z0-9_+=,.@/-]{1,128}$/;

// A finding's resources as a surface shows them, then each one a write it cites names that they do not: it fills a
// lone unnamed resource of its type, or is added. One name is shown once.
function namedOf(input: HeldHandlesInput, carried: HeldHandles["carried"]) {
  const events = new Map(input.events.map((e) => [e.tid as string, e]));
  const tail = (h: Handle | null): string | undefined => {
    const t = h === null ? undefined : input.handles.expand(h)?.text;
    return t === undefined ? undefined : String(t).split(/[/:]/).filter(Boolean).at(-1);
  };
  const cited = (f: Pick<Finding, "evidence">): Shown[] => {
    const out: Shown[] = [];
    for (const c of f.evidence) {
      const e = events.get(c.ref);
      const write = e === undefined ? undefined : WRITES_NAMED.get(`${e.event_source}|${e.event_name}`);
      if (e === undefined || write === undefined || e.error_code !== undefined || e.read_only) continue;
      const { keys, rank } = write;
      const types = new Set(keys.map(([, type]) => type));
      for (const r of e.resources)
        if (types.has(r.type)) out.push({ type: r.type, handle: r.handle, own: r.handle, rank });
      for (const [key, type] of keys) {
        const v = e.request[key];
        if (typeof v !== "string") continue;
        const text = input.handles.has(v) ? input.handles.expand(v)?.text : AWS_OWNED.test(v) ? v : undefined;
        if (text === undefined) continue;
        // An IAM name by its ARN in the call's account, as the records name it.
        const kind = IAM_KIND[key];
        const arn =
          kind !== undefined && PLAIN_NAME.test(String(text)) ? `arn:aws:iam::${e.account}:${kind}/${text}` : null;
        const h = arn !== null ? input.handles.resource(arn) : input.handles.has(v) ? v : input.handles.resource(v);
        out.push({ type, handle: h, own: h, rank });
      }
    }
    // Stable: within a kind of write, the order the finding cites them in.
    return out.sort((a, b) => (a.rank ?? 0) - (b.rank ?? 0));
  };
  const before = (f: Pick<Finding, "finding_id" | "resources">): Shown[] => {
    const kept = new Set(f.resources.map(shownKey));
    const out: Shown[] = [];
    for (const [key, name] of input.shown?.get(f.finding_id) ?? []) {
      if (kept.has(key)) continue;
      const cut = key.indexOf("|");
      const r = { handle: key.slice(0, cut), type: key.slice(cut + 1) };
      const own = carried({ finding_id: f.finding_id }, r);
      if (own !== null && name !== "") out.push({ ...r, own, extra: true });
    }
    return out;
  };
  // A row filed again whose own name is gone from this run's read: the name its board gave the one resource of that kind.
  const byKind = (f: Pick<Finding, "finding_id" | "resources">, r: Pick<FindingResource, "handle" | "type">) => {
    if (f.resources.filter((x) => x.type === r.type).length !== 1) return null;
    const keys = [...(input.shown?.get(f.finding_id)?.keys() ?? [])].filter((k) => k.endsWith(`|${r.type}`));
    // Only the finding's own resource on that board, never a name a write added beside it.
    if (keys.length !== 1 || input.shownOwn?.get(f.finding_id)?.has(keys[0] as string) !== true) return null;
    const cut = (keys[0] as string).indexOf("|");
    return carried(f, { handle: (keys[0] as string).slice(0, cut), type: r.type });
  };
  return (own: HeldHandles["own"]): HeldHandles["shown"] =>
    (f, made) => {
      const out: Shown[] = f.resources.map((r) => ({
        type: r.type,
        handle: r.handle,
        own: made ? (own(f, r) ?? byKind(f, r)) : carried(f, r),
      }));
      const seen = new Set(out.map((x) => `${x.type}|${tail(x.own)}`));
      const more = made ? cited(f) : before(f);
      for (const m of more) {
        const key = `${m.type}|${tail(m.own)}`;
        if (tail(m.own) === undefined || seen.has(key)) continue;
        seen.add(key);
        const gaps = out.filter((x) => x.own === null && x.type === m.type);
        const rivals = more.filter((x) => x.type === m.type && tail(x.own) !== tail(m.own));
        const gap = gaps.length === 1 && rivals.length === 0 ? out.indexOf(gaps[0] as Shown) : -1;
        if (gap >= 0) out[gap] = { ...(out[gap] as Shown), own: m.own };
        else out.push({ ...m, extra: true });
      }
      // A carried row keeps its baseline board's order.
      const board = made ? [] : [...(input.shown?.get(f.finding_id)?.keys() ?? [])];
      // What the finding is about leads; the caller of a write it cites comes last, unless the caller is the subject.
      const callers = ACTOR_SUBJECT.has(f.rule_id)
        ? new Set<string>()
        : new Set(f.evidence.map((c) => events.get(c.ref)?.principal.handle).filter((h) => h !== undefined));
      const rank = (x: Shown, i: number) => {
        const at = board.indexOf(shownKey(x));
        if (at >= 0) return at;
        return board.length + i + (callers.has(x.handle) || (x.own !== null && callers.has(x.own)) ? out.length : 0);
      };
      return out
        .map((x, i) => ({ x, r: rank(x, i) }))
        .sort((a, b) => a.r - b.r)
        .map((y) => y.x);
    };
}

function carriedOf(handles: HandleTable, shown: BaselineShown["names"] | undefined): HeldHandles["carried"] {
  if (shown === undefined) return NO_HELD.carried;
  return (f, r) => {
    const name = shown.get(f.finding_id)?.get(shownKey(r));
    if (name === undefined) return null;
    if (r.handle.startsWith("res-")) return handles.resource(name);
    if (r.handle.startsWith("user-")) return handles.principal(name);
    if (r.handle.startsWith("STR#")) return handles.string(name);
    return null;
  };
}

function identitiesOf(r: EvidenceRecord): string[] {
  const arn = r.material.Arn_h;
  return typeof arn === "string" ? [r.resource.stable_id_h, arn] : [r.resource.stable_id_h];
}

// A kind with one fixed stable id per account (its public access block) is named by it.
function constantName(r: EvidenceRecord, keyed: KeyedHasher): string | undefined {
  const id = kindSpec(r.kind)?.stableId;
  if (id === undefined || id.length !== 0) return undefined;
  const word = id({});
  return typeof word === "string" && keyed(word) === r.resource.stable_id_h ? word : undefined;
}

// By keyed identity, a name this run holds: any side-table name, a role or user ARN from a bare name, a trail's name.
function namesOf(input: HeldHandlesInput): ReadonlyMap<string, string> {
  const out = new Map<string, string>();
  const put = (h: unknown, text: string | undefined): void => {
    if (typeof h === "string" && text !== undefined && text !== "" && !out.has(h)) out.set(h, text);
  };
  const textOf = (handle: unknown): string | undefined => {
    if (typeof handle !== "string") return undefined;
    const e = input.handles.expand(handle);
    return e === undefined || e.kind === "account" ? undefined : String(e.text);
  };
  for (const r of input.evidence) {
    put(r.resource.stable_id_h, textOf(r.resource.handle));
    put(r.material.Arn_h, textOf(r.resource.handle));
  }
  for (const [, e] of input.handles.entries()) {
    if (e.kind === "resource" || e.kind === "principal") put(input.keyed(String(e.text)), String(e.text));
  }
  for (const e of input.events) {
    if (e.event_source === "cloudtrail.amazonaws.com")
      put(e.request.trail_h, textOf(e.request.name ?? e.request.trailName));
    // An AWS-owned policy's ARN is the request's own text, never a handle.
    const policy = e.request.policyArn;
    if (typeof policy === "string" && AWS_OWNED.test(policy)) put(input.keyed(policy), policy);
    for (const [key, kind] of [
      ["roleName", "role"],
      ["userName", "user"],
      ["instanceProfileName", "instance-profile"],
    ] as const) {
      const name = textOf(e.request[key]);
      if (name === undefined || !PLAIN_NAME.test(name)) continue;
      for (const p of PARTITIONS) {
        const arn = `arn:${p}:iam::${e.account}:${kind}/${name}`;
        put(input.keyed(arn), arn);
      }
    }
  }
  return out;
}

const RUN_HELD = new WeakMap<Composition, HeldHandles>();

export function runHeldHandles(c: Composition, a: Pick<RunArtifacts, "evidence" | "events" | "findings">): HeldHandles {
  const kept = RUN_HELD.get(c);
  if (kept !== undefined) return kept;
  const shown = c.baselineShown?.names;
  const shownOwn = c.baselineShown?.own;
  const out = heldHandlesOf({
    held: c.held?.evidence ?? [],
    evidence: a.evidence,
    events: a.events,
    handles: c.handles,
    keyed: c.keyed,
    findings: a.findings,
    ...(shown === undefined ? {} : { shown }),
    ...(shownOwn === undefined ? {} : { shownOwn }),
  });
  for (const f of a.findings) out.shown(f, c.made.has(f.fingerprint));
  RUN_HELD.set(c, out);
  return out;
}

/** The finding in this run's numbering: a held record's resource by this run's handle for it, dropped if none. */
export function inOwnHandles<F extends Pick<Finding, "evidence" | "resources" | "fingerprint" | "finding_id">>(
  f: F,
  held: HeldHandles,
  made?: ReadonlySet<string>,
): F {
  if (held === NO_HELD) return f;
  // A row this run carried is read by the names its board gave it, never by its baseline's numbers.
  const carried = made !== undefined && !made.has(f.fingerprint);
  let moved = false;
  const resources: FindingResource[] = [];
  for (const r of f.resources) {
    const own = carried ? held.carried(f, r) : held.own(f, r);
    if (own !== r.handle) moved = true;
    if (own !== null) resources.push(own === r.handle ? r : { ...r, handle: own });
  }
  return moved ? { ...f, resources } : f;
}
