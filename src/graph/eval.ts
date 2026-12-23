import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseUnknown } from "../json/parse.js";
import type { AccountId, KeyedHash } from "../model/index.js";
import type { GlobRegistries } from "../normalise/globs.js";
import { type GlobResolution, globMatch, type OpCounter } from "./glob.js";

// The policy evaluator (layer 1).

export type Tri = "yes" | "no" | "maybe";
export type Certainty = "proven" | "conditional" | "unknown";

export function triAnd(a: Tri, b: Tri): Tri {
  if (a === "no" || b === "no") return "no";
  return a === "yes" && b === "yes" ? "yes" : "maybe";
}

export function triOr(a: Tri, b: Tri): Tri {
  if (a === "yes" || b === "yes") return "yes";
  return a === "no" && b === "no" ? "no" : "maybe";
}

export function triNot(a: Tri): Tri {
  return a === "yes" ? "no" : a === "no" ? "yes" : "maybe";
}

const anyOf = (xs: Iterable<Tri>): Tri => {
  let r: Tri = "no";
  for (const x of xs) {
    r = triOr(r, x);
    if (r === "yes") return r;
  }
  return r;
};

// ---- the normalised policy shape (normalise/evidence.ts normalisePolicyDocument) ----

export interface PrincipalRef {
  h: KeyedHash;
  account?: string | null;
  kind?: string;
}

export interface PrincipalBlock {
  Any?: boolean;
  AWS?: readonly PrincipalRef[];
  Service?: readonly string[];
  Federated?: readonly { h: KeyedHash; kind?: string }[];
  CanonicalUser?: readonly { h: KeyedHash }[];
}

export interface ConditionEntry {
  op: string;
  key: string;
  values: readonly unknown[];
}

export interface Statement {
  Effect?: "Allow" | "Deny";
  Action?: readonly string[];
  NotAction?: readonly string[];
  Resource?: readonly string[];
  NotResource?: readonly string[];
  Principal?: PrincipalBlock;
  NotPrincipal?: PrincipalBlock;
  Condition?: readonly ConditionEntry[];
}

export interface PolicyDoc {
  Statement?: readonly Statement[];
}

// ---- requests ----

// The resource-policy mechanisms (the MechanismId names of 3.15) a resource's own policy may be.
export type ResourcePolicyMechanism =
  | "trust_policy"
  | "s3_bucket_policy"
  | "kms_key_policy"
  | "secretsmanager_policy"
  | "lambda_policy"
  | "sqs_policy"
  | "sns_policy"
  | "ecr_policy"
  | "backup_vault_policy";

// What an answer rests on: the MechanismId of every policy that granted or denied.
export type EvalBasis = "identity_policy" | "boundary" | "scp" | "rcp" | "kms_grant" | ResourcePolicyMechanism;

// Resource policies whose grant is required whatever the identity policy says: identity counts only through a statement
// that delegates to the account root.
const REQUIRED_RESOURCE_POLICY: ReadonlySet<ResourcePolicyMechanism> = new Set(["trust_policy", "kms_key_policy"]);

export interface EvalPrincipal {
  // user: an IAM user; role_session: a session of an IAM role (arn_h is the role's ARN); root: the account root;
  // service: an AWS service principal.
  kind: "user" | "role_session" | "root" | "service";
  arn_h: KeyedHash;
  // The session's own ARN (arn:…:sts::<account>:assumed-role/<role>/<session>), keyed, when known.
  session_h?: KeyedHash;
  account: AccountId;
  // A service principal's name (lambda.amazonaws.com).
  service?: string;
  // Every identity policy in force: inline, attached and the groups' (the caller flattens).
  identity: readonly PolicyDoc[];
  boundary?: PolicyDoc;
  // AWS-written facts a policy variable may resolve to; raw, in memory only.
  vars?: { username?: string; userid?: string };
  // Layer 2. Tag evidence: tag key → keyed value. Absent ⇒ no tag evidence, and a tag condition is undecidable.
  tags?: Readonly<Record<string, KeyedHash>>;
  // Reached through an assume edge whose trust allows sts:TagSession, or the target of a set_tag edge: session or new
  // tags can override what the evidence says, so a principal-tag condition is conditional.
  tags_mutable?: boolean;
  service_linked?: boolean;
  // The principal's account is an organisation member: its SCPs, root level first ("unread" when they could not be
  // read), and whether it is the management account. Absent ⇒ not in an organisation.
  org?: { scps: readonly (readonly PolicyDoc[])[] | "unread"; management: boolean };
}

export interface EvalResource {
  arn_h: KeyedHash;
  // The resource's raw ARN when the caller holds it; else read from the ARN registry by arn_h.
  arn?: string;
  // The account that owns the resource (its evidence's source account).
  account: AccountId;
  policy?: { doc: PolicyDoc; mechanism: ResourcePolicyMechanism };
  // Layer 2. As for a principal: tag evidence, and whether a set_tag edge to the resource exists.
  tags?: Readonly<Record<string, KeyedHash>>;
  tags_mutable?: boolean;
  // The resource's account is an organisation member: its RCPs, root level first.
  org?: { rcps: readonly (readonly PolicyDoc[])[] | "unread"; management: boolean };
  // A KMS key's grants (ListGrants): each is an edge of kind kms_grant citing the grant record.
  kms_grants?: readonly KmsGrant[];
}

export interface KmsGrant {
  grant_h: KeyedHash;
  // The grantee principal's ARN, keyed: a user or a role (a role's grant reaches its sessions).
  grantee_h: KeyedHash;
  // KMS operation names without the service prefix ("Decrypt").
  operations: readonly string[];
  // Encryption-context constraints the evaluator cannot decide.
  constrained: boolean;
}

export interface EvalRequest {
  principal: EvalPrincipal;
  // A concrete action ("s3:GetObject"): never a pattern.
  action: string;
  resource: EvalResource;
}

export interface EvalDecision {
  allowed: Tri;
  // The edge's certainty when there is one: "proven" for "yes", "conditional" for "maybe"; absent for "no".
  certainty?: Certainty;
  // The policies whose grant the answer rests on; empty when not allowed.
  via: EvalBasis[];
  // The policy whose explicit Deny decided it, when one did ("yes"), or may have ("maybe").
  denied_by?: EvalBasis;
}

// What the evaluator knows of patterns: the raw text behind an entry, the graph step's resolution of it, and the raw
// ARN behind a keyed one.
export interface PatternFacts {
  raw(entry: string): string | undefined;
  resolved(entry: string): { complete: boolean; members: ReadonlySet<KeyedHash> } | undefined;
  arnOf(h: KeyedHash): string | undefined;
}

export const NO_PATTERNS: PatternFacts = {
  raw: () => undefined,
  resolved: () => undefined,
  arnOf: () => undefined,
};

export function patternFacts(registries: GlobRegistries, resolution?: GlobResolution): PatternFacts {
  return {
    raw: (entry) => registries.patterns.get(entry)?.raw,
    resolved: (entry) => resolution?.patterns.get(entry),
    arnOf: (h) => registries.arns.arnOf(h),
  };
}

export interface EvalOptions {
  patterns?: PatternFacts;
  // The graph step's graph_ops: what direct glob matching here spends. A spent budget makes a match "maybe".
  budget?: OpCounter;
  // The services AWS lists as supporting RCPs (data/rcp-services.json). Absent ⇒ whether an RCP applies is unknown.
  rcpServices?: ReadonlySet<string>;
}

// ---- matching ----

function actionTri(st: Statement, action: string, o: EvalOptions): Tri {
  const match = (list: readonly string[]): Tri =>
    anyOf(
      list.map((a): Tri => {
        const m = globMatch(a, action, { mode: "plain", caseInsensitive: true, budget: o.budget });
        return m === null ? "maybe" : m ? "yes" : "no";
      }),
    );
  if (st.Action !== undefined) return match(st.Action);
  if (st.NotAction !== undefined) return triNot(match(st.NotAction));
  return "no";
}

const VARIABLE_RE = /\$\{([^}]*)\}/g;

// The raw pattern with every variable this principal's AWS-written facts settle; null when one is left.
function substitute(raw: string, p: EvalPrincipal): string | null {
  let unresolved = false;
  const out = raw.replace(VARIABLE_RE, (_m, name: string) => {
    const key = name.toLowerCase();
    if (key === "$") return "$";
    if (key === "aws:username" && p.kind === "user" && p.vars?.username !== undefined) return p.vars.username;
    if (key === "aws:userid" && p.vars?.userid !== undefined) return p.vars.userid;
    // ${*} and ${?} are literal characters the matcher could not tell from wildcards; any other variable is a
    // request-time value.
    unresolved = true;
    return "";
  });
  return unresolved ? null : out;
}

function entryTri(entry: string, r: EvalResource, p: EvalPrincipal, o: EvalOptions): Tri {
  if (entry === "*" || entry === r.arn_h) return "yes";
  const facts = o.patterns ?? NO_PATTERNS;
  const raw = facts.raw(entry);
  if (raw === undefined) return entry.startsWith("wild:") ? "maybe" : "no";
  const arn = r.arn ?? facts.arnOf(r.arn_h);
  const direct = (pattern: string): Tri => {
    if (arn === undefined) return "maybe";
    const m = globMatch(pattern, arn, { mode: "resource", budget: o.budget });
    return m === null ? "maybe" : m ? "yes" : "no";
  };
  if (raw.includes("${")) {
    const concrete = substitute(raw, p);
    return concrete === null ? "maybe" : direct(concrete);
  }
  // The resolution covers collected ARNs only; a resource the run did not collect (an object under a bucket) is
  // matched directly.
  const res = facts.arnOf(r.arn_h) === undefined ? undefined : facts.resolved(entry);
  if (res !== undefined) {
    if (res.members.has(r.arn_h)) return "yes";
    if (res.complete) return "no";
  }
  return direct(raw);
}

function resourceTri(st: Statement, r: EvalResource, p: EvalPrincipal, o: EvalOptions): Tri {
  if (st.Resource !== undefined) return anyOf(st.Resource.map((e) => entryTri(e, r, p, o)));
  if (st.NotResource !== undefined) return triNot(anyOf(st.NotResource.map((e) => entryTri(e, r, p, o))));
  // A resource policy may omit Resource (a trust policy does): it is about its own resource.
  return "yes";
}

// How a resource-policy statement's Principal names this principal.
export type PrincipalMatch = "none" | "any" | "user" | "role" | "session" | "root" | "service";

export function principalMatch(block: PrincipalBlock | undefined, p: EvalPrincipal): PrincipalMatch {
  if (block === undefined) return "none";
  for (const ref of block.AWS ?? []) {
    if (ref.h === p.arn_h) {
      if (p.kind === "user") return "user";
      if (p.kind === "role_session") return "role";
      if (p.kind === "root") return "root";
    }
    if (p.session_h !== undefined && ref.h === p.session_h) return "session";
  }
  for (const ref of block.AWS ?? []) {
    if ((ref.kind === "root" || ref.kind === "account") && ref.account === p.account) return "root";
  }
  if (p.kind === "service" && p.service !== undefined && (block.Service ?? []).includes(p.service)) return "service";
  if (block.Any === true) return "any";
  return "none";
}

// Whether a NotPrincipal list leaves this principal out (so the statement applies to it).
function notPrincipalTri(block: PrincipalBlock, p: EvalPrincipal): Tri {
  const refs = block.AWS ?? [];
  if (p.kind === "role_session") {
    const exempt = refs.some(
      (r) =>
        (p.session_h !== undefined && r.h === p.session_h) ||
        ((r.kind === "root" || r.kind === "account") && r.account === p.account),
    );
    if (exempt) return "no";
    // Listed by its role ARN only: exempt only if the unseen session ARN is listed too.
    if (refs.some((r) => r.h === p.arn_h)) return p.session_h === undefined ? "maybe" : "yes";
    return "yes";
  }
  return principalMatch(block, p) === "none" ? "yes" : "no";
}

// Conditions layer 1 cannot decide: each makes the statement "maybe". Layer 2 decides tag conditions from evidence.
export type ConditionDecider = (c: ConditionEntry, req: EvalRequest) => Tri;

const UNDECIDED: ConditionDecider = () => "maybe";

function conditionTri(st: Statement, req: EvalRequest, decide: ConditionDecider): Tri {
  let r: Tri = "yes";
  for (const c of st.Condition ?? []) {
    r = triAnd(r, decide(c, req));
    if (r === "no") return r;
  }
  return r;
}

interface Scan {
  allow: Tri;
  deny: Tri;
}

// An identity-style policy (no Principal): which of its statements apply.
function scanIdentity(doc: PolicyDoc, req: EvalRequest, o: EvalOptions, decide: ConditionDecider): Scan {
  let allow: Tri = "no";
  let deny: Tri = "no";
  for (const st of doc.Statement ?? []) {
    const applies = triAnd(
      triAnd(actionTri(st, req.action, o), resourceTri(st, req.resource, req.principal, o)),
      conditionTri(st, req, decide),
    );
    if (st.Effect === "Deny") deny = triOr(deny, applies);
    else if (st.Effect === "Allow") allow = triOr(allow, applies);
  }
  return { allow, deny };
}

// A resource policy: the Allow statements by how they name the principal, and whether any Deny applies.
interface ResourceScan {
  // A grant that needs no identity allow in the same account: a user or role ARN, or a service principal.
  direct: Tri;
  // A grant to anyone ("*").
  any: Tri;
  // A grant to a role session ARN.
  session: Tri;
  // A grant to the principal's account root.
  root: Tri;
  deny: Tri;
}

function scanResource(doc: PolicyDoc, req: EvalRequest, o: EvalOptions, decide: ConditionDecider): ResourceScan {
  const out: ResourceScan = { direct: "no", any: "no", session: "no", root: "no", deny: "no" };
  for (const st of doc.Statement ?? []) {
    const body = triAnd(
      triAnd(actionTri(st, req.action, o), resourceTri(st, req.resource, req.principal, o)),
      conditionTri(st, req, decide),
    );
    if (body === "no") continue;
    if (st.Effect === "Deny") {
      const who: Tri =
        st.NotPrincipal !== undefined
          ? notPrincipalTri(st.NotPrincipal, req.principal)
          : principalMatch(st.Principal, req.principal) === "none"
            ? "no"
            : "yes";
      out.deny = triOr(out.deny, triAnd(body, who));
      continue;
    }
    if (st.Effect !== "Allow") continue;
    if (st.NotPrincipal !== undefined) {
      // Allow with NotPrincipal: everyone not listed. AWS discourages it; it is read as a grant to anyone.
      out.any = triOr(out.any, triAnd(body, notPrincipalTri(st.NotPrincipal, req.principal)));
      continue;
    }
    const m = principalMatch(st.Principal, req.principal);
    if (m === "user" || m === "role" || m === "service") out.direct = triOr(out.direct, body);
    else if (m === "any") out.any = triOr(out.any, body);
    else if (m === "session") out.session = triOr(out.session, body);
    else if (m === "root") out.root = triOr(out.root, body);
  }
  return out;
}

// ---- evaluation ----

export interface Layer2 {
  // Conditions the evaluator can decide from evidence (layer 2: tags).
  decide?: ConditionDecider;
  // Further policies that must allow and may deny (layer 2: SCPs, RCPs), each with its own basis.
  guards?: (
    req: EvalRequest,
    o: EvalOptions,
    decide: ConditionDecider,
  ) => { allow: Tri; deny: Tri; basis: EvalBasis }[];
  // Grants outside every policy (layer 2: KMS grants): an allow that needs no identity or resource policy.
  extraGrant?: (req: EvalRequest) => { allow: Tri; basis: EvalBasis } | undefined;
}

export function evaluate(req: EvalRequest, o: EvalOptions = {}, layer2: Layer2 = LAYER2): EvalDecision {
  const decide = layer2.decide ?? UNDECIDED;
  const p = req.principal;
  const r = req.resource;
  const identity = p.identity.reduce<Scan>(
    (acc, doc) => {
      const s = scanIdentity(doc, req, o, decide);
      return { allow: triOr(acc.allow, s.allow), deny: triOr(acc.deny, s.deny) };
    },
    { allow: "no", deny: "no" },
  );
  const boundary = p.boundary === undefined ? undefined : scanIdentity(p.boundary, req, o, decide);
  const capped: Tri = boundary === undefined ? "yes" : boundary.allow;
  const identityPath = triAnd(identity.allow, capped);
  const mech = r.policy?.mechanism;
  const rs: ResourceScan =
    r.policy === undefined
      ? { direct: "no", any: "no", session: "no", root: "no", deny: "no" }
      : scanResource(r.policy.doc, req, o, decide);

  const same = p.account === r.account;
  const required = mech !== undefined && REQUIRED_RESOURCE_POLICY.has(mech);
  // A grant to anyone reaches a role session only inside its boundary; a boundary that does not allow the action leaves
  // it open whether the published exemption covers it, so the grant is conditional.
  const anyCapped: Tri =
    p.kind === "role_session" && boundary !== undefined ? (capped === "yes" ? "yes" : "maybe") : "yes";
  let allow: Tri;
  const via: EvalBasis[] = [];
  if (same) {
    const directGrant = triOr(rs.direct, triAnd(rs.any, anyCapped));
    const delegated = required ? triAnd(triOr(rs.root, rs.session), identityPath) : identityPath;
    allow = triOr(directGrant, delegated);
    if (directGrant !== "no" && mech !== undefined) via.push(mech);
    if (delegated !== "no") via.push("identity_policy", ...(boundary !== undefined ? (["boundary"] as const) : []));
    if (required && delegated !== "no" && mech !== undefined && !via.includes(mech)) via.push(mech);
  } else {
    const resourceAllow = anyOf([rs.direct, rs.any, rs.session, rs.root]);
    allow = triAnd(identityPath, resourceAllow);
    if (allow !== "no") {
      via.push("identity_policy");
      if (boundary !== undefined) via.push("boundary");
      if (mech !== undefined) via.push(mech);
    }
  }
  const extra = layer2.extraGrant?.(req);
  if (extra !== undefined && extra.allow !== "no") {
    allow = triOr(allow, extra.allow);
    via.push(extra.basis);
  }

  const denies: { deny: Tri; basis: EvalBasis }[] = [
    { deny: identity.deny, basis: "identity_policy" },
    { deny: boundary?.deny ?? "no", basis: "boundary" },
    ...(mech === undefined ? [] : [{ deny: rs.deny, basis: mech }]),
  ];
  for (const g of layer2.guards?.(req, o, decide) ?? []) {
    allow = triAnd(allow, g.allow);
    denies.push({ deny: g.deny, basis: g.basis });
  }
  let denied_by: EvalBasis | undefined;
  let deny: Tri = "no";
  for (const d of denies) {
    if (d.deny === "no") continue;
    if (denied_by === undefined || (d.deny === "yes" && deny !== "yes")) denied_by = d.basis;
    deny = triOr(deny, d.deny);
  }
  const allowed = triAnd(allow, triNot(deny));
  return {
    allowed,
    ...(allowed === "no" ? {} : { certainty: allowed === "yes" ? ("proven" as const) : ("conditional" as const) }),
    via: allowed === "no" ? [] : [...new Set(via)],
    ...(denied_by === undefined ? {} : { denied_by }),
  };
}

// ---- layer 2 ----
//
// 4.

// One policy-level stack (SCPs or RCPs): each level must allow; a Deny anywhere denies.
function levelsTri(
  levels: readonly (readonly PolicyDoc[])[],
  scan: (doc: PolicyDoc) => { allow: Tri; deny: Tri },
): { allow: Tri; deny: Tri } {
  let allow: Tri = "yes";
  let deny: Tri = "no";
  for (const level of levels) {
    let levelAllow: Tri = "no";
    for (const doc of level) {
      const s = scan(doc);
      levelAllow = triOr(levelAllow, s.allow);
      deny = triOr(deny, s.deny);
    }
    allow = triAnd(allow, levelAllow);
  }
  return { allow, deny };
}

function serviceOf(action: string): string {
  const i = action.indexOf(":");
  return (i === -1 ? action : action.slice(0, i)).toLowerCase();
}

function guards(
  req: EvalRequest,
  o: EvalOptions,
  decide: ConditionDecider,
): { allow: Tri; deny: Tri; basis: EvalBasis }[] {
  const out: { allow: Tri; deny: Tri; basis: EvalBasis }[] = [];
  const p = req.principal;
  if (p.org !== undefined && !p.org.management && p.service_linked !== true && p.kind !== "service") {
    out.push(
      p.org.scps === "unread"
        ? { allow: "maybe", deny: "maybe", basis: "scp" }
        : { ...levelsTri(p.org.scps, (doc) => scanIdentity(doc, req, o, decide)), basis: "scp" },
    );
  }
  const r = req.resource;
  if (r.org !== undefined && !r.org.management && p.service_linked !== true && p.kind !== "service") {
    const supported: Tri =
      o.rcpServices === undefined ? "maybe" : o.rcpServices.has(serviceOf(req.action)) ? "yes" : "no";
    if (supported !== "no") {
      const g =
        r.org.rcps === "unread"
          ? { allow: "maybe" as Tri, deny: "maybe" as Tri }
          : levelsTri(r.org.rcps, (doc) => {
              const rs = scanResource(doc, req, o, decide);
              return { allow: anyOf([rs.direct, rs.any, rs.session, rs.root]), deny: rs.deny };
            });
      // Whether the RCP applies at all is itself unknown without the list: it can only make the answer conditional.
      out.push(
        supported === "yes"
          ? { ...g, basis: "rcp" }
          : { allow: g.allow === "no" ? "maybe" : g.allow, deny: g.deny === "yes" ? "maybe" : g.deny, basis: "rcp" },
      );
    }
  }
  return out;
}

function kmsGrant(req: EvalRequest): { allow: Tri; basis: EvalBasis } | undefined {
  const grants = req.resource.kms_grants;
  if (grants === undefined || grants.length === 0) return undefined;
  if (serviceOf(req.action) !== "kms") return undefined;
  const op = req.action.slice(req.action.indexOf(":") + 1).toLowerCase();
  const p = req.principal;
  let allow: Tri = "no";
  for (const g of grants) {
    if (g.grantee_h !== p.arn_h && g.grantee_h !== p.session_h) continue;
    if (!g.operations.some((x) => x.toLowerCase() === op)) continue;
    allow = triOr(allow, g.constrained ? "maybe" : "yes");
  }
  return { allow, basis: "kms_grant" };
}

const PRINCIPAL_TAG = "aws:principaltag/";
const RESOURCE_TAG = "aws:resourcetag/";

function tagValue(tags: Readonly<Record<string, KeyedHash>>, key: string): KeyedHash | undefined {
  for (const [k, v] of Object.entries(tags)) if (k.toLowerCase() === key) return v;
  return undefined;
}

// A tag condition decided from tag evidence; any other condition is undecidable.
function decideTags(c: ConditionEntry, req: EvalRequest): Tri {
  const key = c.key.toLowerCase();
  let source: { tags?: Readonly<Record<string, KeyedHash>>; tags_mutable?: boolean } | undefined;
  let tagKey: string;
  if (key.startsWith(PRINCIPAL_TAG)) {
    source = req.principal;
    tagKey = key.slice(PRINCIPAL_TAG.length);
  } else if (key.startsWith(RESOURCE_TAG)) {
    source = req.resource;
    tagKey = key.slice(RESOURCE_TAG.length);
  } else return "maybe";
  if (source.tags_mutable === true || source.tags === undefined) return "maybe";
  let op = c.op;
  if (op.includes(":")) return "maybe"; // ForAnyValue: / ForAllValues: over a single-valued key
  const ifExists = op.endsWith("IfExists");
  if (ifExists) op = op.slice(0, -"IfExists".length);
  const have = tagValue(source.tags, tagKey);
  const values = c.values.filter((v): v is string => typeof v === "string");
  if (op === "Null") {
    if (values.length !== 1) return "maybe";
    return values[0] === "true"
      ? have === undefined
        ? "yes"
        : "no"
      : values[0] === "false"
        ? have === undefined
          ? "no"
          : "yes"
        : "maybe";
  }
  if (have === undefined && ifExists) return "yes";
  const equalTri = (): Tri => {
    if (have === undefined) return "no";
    if (values.includes(have)) return "yes";
    return values.some((v) => v.startsWith("wild:") || v === "*") ? "maybe" : "no";
  };
  switch (op) {
    case "StringEquals":
    case "StringLike":
      return equalTri();
    case "StringNotEquals":
    case "StringNotLike":
      // A missing key satisfies a negated operator.
      return have === undefined ? "yes" : triNot(equalTri());
    default:
      return "maybe";
  }
}

export const LAYER2: Layer2 = { decide: decideTags, guards, extraGrant: kmsGrant };

// What a trust lets the assuming principal do beyond sts:AssumeRole: tag the session (session tags override principal
// tags downstream) and set its source identity.
export function trustExtras(
  principal: EvalPrincipal,
  role: EvalResource,
  o: EvalOptions = {},
): { tag_session: Tri; set_source_identity: Tri } {
  return {
    tag_session: evaluate({ principal, action: "sts:TagSession", resource: role }, o).allowed,
    set_source_identity: evaluate({ principal, action: "sts:SetSourceIdentity", resource: role }, o).allowed,
  };
}

// ---- the baked RCP service list (data/rcp-services.json) ----

export const RCP_SERVICES_FILE = "rcp-services.json";
const SERVICE_PREFIX_RE = /^[a-z0-9-]{1,64}$/;

export function parseRcpServices(text: string): ReadonlySet<string> {
  const raw = parseUnknown(text);
  if (typeof raw !== "object" || raw === null) throw new Error("rcp-services.json is not an object");
  const o = raw as Record<string, unknown>;
  if (o.version !== 1 || !Array.isArray(o.services) || o.services.length === 0) {
    throw new Error("rcp-services.json: expected version 1 and a non-empty services list");
  }
  const out = new Set<string>();
  for (const s of o.services) {
    if (typeof s !== "string" || !SERVICE_PREFIX_RE.test(s))
      throw new Error("rcp-services.json: a service is not a prefix");
    out.add(s);
  }
  return out;
}

const loadedRcp = new Map<string, ReadonlySet<string>>();

// Read beside the build (dist/data) or the repository (data/).
export function loadRcpServices(moduleUrl: string = import.meta.url): ReadonlySet<string> {
  const candidates = [
    fileURLToPath(new URL(`../data/${RCP_SERVICES_FILE}`, moduleUrl)),
    fileURLToPath(new URL(`../../data/${RCP_SERVICES_FILE}`, moduleUrl)),
  ];
  const path = candidates.find((p) => existsSync(p));
  if (path === undefined) throw new Error(`the baked ${RCP_SERVICES_FILE} is missing`);
  const have = loadedRcp.get(path);
  if (have !== undefined) return have;
  const parsed = parseRcpServices(readFileSync(path, "utf8"));
  loadedRcp.set(path, parsed);
  return parsed;
}
