// What genesis carries: the install-day choices, embedded in position 0 so that nothing chosen in the genesis wizard
// waits.
//
//   channels the full `witness.channels` set: at least one `alarm` channel and a `notice` channel naming the first
//              keeper (their confirmation address); fingerprints only, never an address.
//   policy up to 48 `policy.change` changes over any policy row, each judged by its row
//              against the value before it exactly as a `policy.change` at position 0 (bounds, minimums, ceilings, the
//              meetable rule against the genesis keys, the scope refusals: fold.ts), its class recomputed, no lock.
//              A change that would need an expiry (a quieting) is refused, `genesis_carries_no_quiet`: genesis
//              carries none. The one exception is the enrolment boundary: a first generation may carry
//              `scope.accounts`, `scope.regions` or `scope.clusters` as `only` or `except`, because nothing outside
//              them was ever enrolled; the row's refusals still hold (the hub account is always in).
//   assurance the field a genesis built before `policy` carried: `assurance.*` changes only, read as `policy`. A
//              body carries one of the two, never both.
//   defend the `defend.enable` body with its scope, one hold mode per account in scope, the release keyset the
//              founder's launcher must verify, and the `defend.settings` fields (break-glass identities included).
//   egress only hosts a carried webhook or an outside model needs.
//   model the planner endpoint: in this account (no host) or an outside host that must be in `egress`.
//   invite one co-founder; their confirm skips the one-to-two lock (1 hour with one approver, at once with two), since genesis already chose them.
//
// Each is effective at position 0 (fold.ts), except that a carried Defend choice takes effect only once it has been
// read back: by the founder's A17 terminal readback, recorded on the hub role (`a17ReadbackRecord`; the launch path), or
// by a Witness (one carried in genesis at position 0, a separate one when its checkpoint names this genesis; witness.ts
// `genesisWitness`). No Defend write path exists until A17, run from the founder's own workstation, prints
// `readbackList` and the release keyset as seal words and the founder types yes (`a17Readback`, `a17Proceed`). The
// Witness mail carries the same list (`witnessMailList`).
//
// The input is attacker-controlled. Nothing here throws for any body. Every line this file writes is fixed words and
// values the readers below constrained to identifiers, hashes, ARNs, host names and numbers. This file imports only
// sibling kernel files.

import { hasHiddenChar } from "./canon.js";
import type { FoldState } from "./fold.js";
import { sha256, utf8 } from "./intrinsics.js";
import { KEY_CLASS_WORDS } from "./key-class-words.js";
import { type Channel, type ChannelRole, MAX_CHANNELS, readChannelList } from "./kinds/witness-channels.js";
import type { PolicyChange } from "./policykeys.js";
import { POLICY_DEFAULTS, readChange } from "./policykeys.js";
import { seal, sealText } from "./seal.js";
import type { Json } from "./strictjson.js";

/** The choices genesis may carry, in the order the readback and `AUTHORITY_GENESIS` name them. */
export const GENESIS_CHOICES = Object.freeze([
  "witness",
  "clusters",
  "channels",
  "assurance",
  "policy",
  "defend",
  "egress",
  "model",
  "invite",
  "carry",
] as const);
export type GenesisChoice = (typeof GENESIS_CHOICES)[number];

/** The fields this file reads from a genesis body (genesis.ts reads `witness` and `clusters`). */
export const CARRY_FIELDS = Object.freeze([
  "channels",
  "assurance",
  "policy",
  "defend",
  "egress",
  "model",
  "invite",
] as const);

export { MAX_CHANNELS };
export const MAX_ASSURANCE_CHANGES = 16;
export const MAX_SCOPE = 64;
export const MAX_BREAKGLASS = 3;
/** The most roles a deploy-assumer snapshot names. */
export const MAX_DEPLOY_ASSUMERS = 64;
export const MAX_SETTING_BYTES = 16_000;
export const MAX_POLICY_CHANGES = 48;

/** What genesis refuses that no row does. */
export const GENESIS_CARRY_REFUSALS = Object.freeze(["genesis_carries_no_quiet", "genesis_confirm_mismatch"] as const);
export type GenesisCarryRefusal = (typeof GENESIS_CARRY_REFUSALS)[number];

/** The rows a first generation may carry narrowed, as the enrolment boundary. */
export const SCOPE_BOUNDARY_KEYS: readonly string[] = Object.freeze([
  "scope.accounts",
  "scope.regions",
  "scope.clusters",
]);

/**
 * Rule 1 of 4.13 on one carried change the row admitted: a class that needs an expiry is refused, except the scope
 * boundary in a first generation (a new generation's old estate was enrolled, so narrowing it would quiet).
 */
export function carriedQuietRefusal(
  key: string,
  verdict: { readonly class: string; readonly expires: { readonly required: boolean } | null },
  firstGeneration: boolean,
): GenesisCarryRefusal | null {
  const needsExpiry = verdict.class === "quiet" || verdict.expires?.required === true;
  if (!needsExpiry) return null;
  return firstGeneration && SCOPE_BOUNDARY_KEYS.includes(key) ? null : "genesis_carries_no_quiet";
}
/** The answer A17 waits for. */
export const A17_YES = "yes";

// One channel reader for genesis and `witness.channels` (kinds/witness-channels.ts).
export type { Channel, ChannelRole } from "./kinds/witness-channels.js";

export type DefendClass = "identity" | "contain" | "exposure";
export type HoldMode =
  | { readonly account_id: string; readonly mode: "account" }
  | {
      readonly account_id: string;
      readonly mode: "organisation";
      readonly policy_ids: { readonly hold: string; readonly hub: string; readonly sts: string };
    };
export interface BreakGlass {
  readonly arn: string;
  /** The IAM unique id (AROA… for a role, AIDA… for a user): Defend matches identities by it. */
  readonly unique_id: string;
}
/** `defend.settings` fields. Break-glass identities are read here; the others are kept as signed for their owner. */
export interface DefendSettings {
  readonly breakglass: readonly BreakGlass[];
  /** Every other settings field, as signed (owned by the Defend code that reads it). */
  readonly other: Readonly<Record<string, Json>>;
}
export interface CarriedDefend {
  readonly classes: readonly DefendClass[];
  readonly scope: { readonly accounts: readonly string[]; readonly clusters: readonly string[] };
  readonly hold: readonly HoldMode[];
  readonly release_keyset_sha256: string;
  readonly settings: DefendSettings;
}
export type PlannerEndpoint =
  | { readonly kind: "aws_account"; readonly region: string; readonly model_slug: string }
  | { readonly kind: "host"; readonly host: string; readonly model_slug: string };
export interface CarriedModel {
  readonly planner_endpoint: PlannerEndpoint;
  readonly llm_enabled: true;
}
export interface CarriedInvite {
  readonly keeper_id: string;
  readonly email_hmac: string;
  readonly display: string;
}

export interface GenesisCarry {
  readonly channels: readonly Channel[] | null;
  /** The `assurance.*` changes among `policy`, for the readers that predate it. */
  readonly assurance: readonly PolicyChange[];
  /** Every carried change in signed order (the `policy` field, or a built genesis's `assurance`). */
  readonly policy: readonly PolicyChange[];
  readonly defend: CarriedDefend | null;
  readonly egress: readonly string[];
  readonly model: CarriedModel | null;
  readonly invite: CarriedInvite | null;
}

type JsonObject = { readonly [key: string]: Json };

const SHA256_HEX = /^[0-9a-f]{64}$/;
const ACCOUNT = /^\d{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
const KEEPER_ID = /^k_[0-9A-HJKMNP-TV-Z]{26}$/;
const HOST = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const SLUG = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const POLICY_ID = /^p-[0-9a-z]{8,128}$/;
const UNIQUE_ID = /^A(ROA|IDA)[A-Z0-9]{16,124}$/;
const IAM_IDENTITY = /^arn:aws:iam::(\d{12}):(role|user)(\/[A-Za-z0-9+=,.@_-]{1,64})+$/;
const EKS_CLUSTER = /^arn:aws:eks:[a-z]{2}(-[a-z]+)+-\d{1,2}:(\d{12}):cluster\/[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/;
const DEFEND_CLASSES: readonly DefendClass[] = ["identity", "contain", "exposure"];
const DEFEND_CLASS_WORDS: Readonly<Record<DefendClass, string>> = {
  identity: "identity",
  contain: "containment",
  exposure: "exposure",
};
/** The `defend.settings` fields (kinds table). */
const SETTINGS_FIELDS: ReadonlySet<string> = new Set([
  "limits",
  "protected_add",
  "protected_remove",
  "crown_jewel_accounts",
  "raise_class",
  "block_sets",
  "estate_egress",
  "breakglass",
  "wardensec_node_groups",
  "deploy_assumers",
]);

function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function exactly(o: JsonObject, required: readonly string[], optional: readonly string[] = []): boolean {
  const keys = Object.keys(o);
  return required.every((f) => Object.hasOwn(o, f)) && keys.every((k) => required.includes(k) || optional.includes(k));
}

function isText(v: unknown, max: number): v is string {
  if (typeof v !== "string" || hasHiddenChar(v)) return false;
  const n = [...v].length;
  return n >= 1 && n <= max;
}

function list(v: Json | undefined, min: number, max: number): readonly Json[] | null {
  return Array.isArray(v) && v.length >= min && v.length <= max ? (v as readonly Json[]) : null;
}

function unique<T>(xs: readonly T[]): boolean {
  return new Set(xs).size === xs.length;
}

// ---------------------------------------------------------------------------------------------------------------
// Readers.

function readChannels(v: Json | undefined, founder: string): readonly Channel[] | null {
  if (list(v, 2, MAX_CHANNELS) === null) return null;
  const out = readChannelList(v);
  if (out === null) return null;
  if (!out.some((c) => c.role === "alarm")) return null;
  // Every notice channel belongs to the first keeper: genesis founds only them.
  const notices = out.filter((c) => c.role === "notice");
  if (notices.length === 0 || notices.some((c) => c.keeper_id !== founder)) return null;
  return Object.freeze(out);
}

function readAssurance(v: Json | undefined): readonly PolicyChange[] | null {
  const xs = list(v, 1, MAX_ASSURANCE_CHANGES);
  if (xs === null) return null;
  const out: PolicyChange[] = [];
  for (const x of xs) {
    const r = readChange(x);
    if (!r.ok || !r.change.key.startsWith("assurance.")) return null;
    out.push(r.change);
  }
  return Object.freeze(out);
}

function readPolicy(v: Json | undefined): readonly PolicyChange[] | null {
  const xs = list(v, 1, MAX_POLICY_CHANGES);
  if (xs === null) return null;
  const out: PolicyChange[] = [];
  for (const x of xs) {
    const r = readChange(x);
    if (!r.ok) return null;
    out.push(r.change);
  }
  return Object.freeze(out);
}

function readHold(v: Json): HoldMode | null {
  if (!isObject(v)) return null;
  const { account_id, mode } = v;
  if (typeof account_id !== "string" || !ACCOUNT.test(account_id)) return null;
  if (mode === "account" && exactly(v, ["account_id", "mode"])) return Object.freeze({ account_id, mode });
  if (mode !== "organisation" || !exactly(v, ["account_id", "mode", "policy_ids"])) return null;
  const p = v.policy_ids;
  if (!isObject(p) || !exactly(p, ["hold", "hub", "sts"])) return null;
  const { hold, hub, sts } = p;
  for (const id of [hold, hub, sts]) if (typeof id !== "string" || !POLICY_ID.test(id)) return null;
  return Object.freeze({
    account_id,
    mode,
    policy_ids: Object.freeze({ hold: hold as string, hub: hub as string, sts: sts as string }),
  });
}

function readBreakglass(v: Json | undefined): readonly BreakGlass[] | null {
  if (v === undefined) return Object.freeze([]);
  const xs = list(v, 1, MAX_BREAKGLASS);
  if (xs === null) return null;
  const out: BreakGlass[] = [];
  for (const x of xs) {
    if (!isObject(x) || !exactly(x, ["arn", "unique_id"])) return null;
    const { arn, unique_id } = x;
    if (typeof arn !== "string" || arn.length > 2048 || !IAM_IDENTITY.test(arn)) return null;
    if (typeof unique_id !== "string" || !UNIQUE_ID.test(unique_id)) return null;
    // A role's unique id starts AROA and a user's AIDA.
    if (arn.split(":")[5]?.startsWith("role/") !== unique_id.startsWith("AROA")) return null;
    out.push(Object.freeze({ arn, unique_id }));
  }
  if (!unique(out.map((b) => b.unique_id)) || !unique(out.map((b) => b.arn))) return null;
  return Object.freeze(out);
}

/**
 * The deploy-assumer snapshot (item 2): the roles that may use `Wardensec-Deploy`, read from IAM when it was signed,
 * by ARN and unique id, sorted by unique id. Only this signed list protects a role as a deploy assumer; a later IAM
 * reading never does. An empty list is a snapshot of none. Null when any entry is bad.
 */
export function readDeployAssumers(v: Json | undefined): readonly BreakGlass[] | null {
  const xs = list(v, 0, MAX_DEPLOY_ASSUMERS);
  if (xs === null) return null;
  const out: BreakGlass[] = [];
  for (const x of xs) {
    if (!isObject(x) || !exactly(x, ["arn", "unique_id"])) return null;
    const { arn, unique_id } = x;
    if (typeof arn !== "string" || arn.length > 2048 || !IAM_IDENTITY.test(arn)) return null;
    if (!arn.split(":")[5]?.startsWith("role/")) return null;
    if (typeof unique_id !== "string" || !UNIQUE_ID.test(unique_id) || !unique_id.startsWith("AROA")) return null;
    out.push(Object.freeze({ arn, unique_id }));
  }
  const ids = out.map((b) => b.unique_id);
  if (!unique(ids) || !unique(out.map((b) => b.arn))) return null;
  if (ids.some((id, i) => i > 0 && (ids[i - 1] as string) > id)) return null;
  return Object.freeze(out);
}

function readSettings(v: Json | undefined): DefendSettings | null {
  if (!isObject(v)) return null;
  const other: Record<string, Json> = {};
  for (const k of Object.keys(v)) {
    if (!SETTINGS_FIELDS.has(k)) return null;
    if (k === "breakglass") continue;
    const value = v[k] as Json;
    if (JSON.stringify(value).length > MAX_SETTING_BYTES) return null;
    if (k === "block_sets" && typeof value !== "boolean") return null;
    if (k === "deploy_assumers" && readDeployAssumers(value) === null) return null;
    other[k] = value;
  }
  const breakglass = readBreakglass(v.breakglass);
  if (breakglass === null) return null;
  return Object.freeze({ breakglass, other: Object.freeze(other) });
}

/**
 * A `defend.settings` change (kinds table): the fields it names replace the ones before it, except
 * `protected_add`/`protected_remove`, which are deltas over the protected list (kinds/defend.ts); a field it leaves
 * out stays as it was. Break-glass identities are read as genesis reads them; null when none is named.
 */
export interface DefendSettingsChange {
  readonly breakglass: readonly BreakGlass[] | null;
  readonly other: Readonly<Record<string, Json>>;
}

/** A `defend.settings` body's own fields: at least one settings field, each within its bounds; null otherwise. */
export function readDefendSettingsChange(v: Json | undefined): DefendSettingsChange | null {
  if (!isObject(v) || Object.keys(v).length === 0) return null;
  const read = readSettings(v);
  if (read === null) return null;
  return Object.freeze({ breakglass: v.breakglass === undefined ? null : read.breakglass, other: read.other });
}

/** The fields of a `defend.enable` body, the same shape genesis carries as `defend` (5). */
export const DEFEND_ENABLE_FIELDS = Object.freeze(["classes", "scope", "hold", "release_keyset_sha256", "settings"]);

/** A `defend.enable` body's own fields, read exactly as genesis's carried Defend choice; null when any is bad. */
export function readDefendChoice(v: Json | undefined): CarriedDefend | null {
  return readDefend(v);
}

function readDefend(v: Json | undefined): CarriedDefend | null {
  if (!isObject(v) || !exactly(v, ["classes", "scope", "hold", "release_keyset_sha256", "settings"])) return null;
  const classes = list(v.classes, 1, DEFEND_CLASSES.length);
  if (classes === null || !unique(classes) || !classes.every((c) => (DEFEND_CLASSES as readonly Json[]).includes(c))) {
    return null;
  }
  const scope = v.scope;
  if (!isObject(scope) || !exactly(scope, ["accounts", "clusters"])) return null;
  const accounts = list(scope.accounts, 1, MAX_SCOPE);
  const clusters = list(scope.clusters, 0, MAX_SCOPE);
  if (accounts === null || clusters === null || !unique(accounts) || !unique(clusters)) return null;
  if (!accounts.every((a) => typeof a === "string" && ACCOUNT.test(a))) return null;
  for (const c of clusters) {
    const m = typeof c === "string" ? EKS_CLUSTER.exec(c) : null;
    // A cluster in scope lives in an account in scope.
    if (m === null || !accounts.includes(m[2] as string)) return null;
  }
  const holdList = list(v.hold, 1, MAX_SCOPE);
  if (holdList === null) return null;
  const hold: HoldMode[] = [];
  for (const h of holdList) {
    const r = readHold(h);
    if (r === null) return null;
    hold.push(r);
  }
  // Exactly one hold mode per account in scope.
  const held = hold.map((h) => h.account_id);
  if (!unique(held) || held.length !== accounts.length || !accounts.every((a) => held.includes(a as string))) {
    return null;
  }
  const keyset = v.release_keyset_sha256;
  if (typeof keyset !== "string" || !SHA256_HEX.test(keyset)) return null;
  const settings = readSettings(v.settings);
  if (settings === null) return null;
  return Object.freeze({
    classes: Object.freeze(classes as DefendClass[]),
    scope: Object.freeze({
      accounts: Object.freeze(accounts as string[]),
      clusters: Object.freeze(clusters as string[]),
    }),
    hold: Object.freeze(hold),
    release_keyset_sha256: keyset,
    settings,
  });
}

function readModel(v: Json | undefined): CarriedModel | null {
  if (!isObject(v) || !exactly(v, ["planner_endpoint", "llm_enabled"]) || v.llm_enabled !== true) return null;
  const p = v.planner_endpoint;
  if (!isObject(p) || typeof p.model_slug !== "string" || !SLUG.test(p.model_slug)) return null;
  if (p.kind === "aws_account" && exactly(p, ["kind", "region", "model_slug"])) {
    if (typeof p.region !== "string" || !REGION.test(p.region)) return null;
    return Object.freeze({
      planner_endpoint: Object.freeze({ kind: "aws_account", region: p.region, model_slug: p.model_slug }),
      llm_enabled: true,
    });
  }
  if (p.kind === "host" && exactly(p, ["kind", "host", "model_slug"])) {
    if (typeof p.host !== "string" || p.host.length > 253 || !HOST.test(p.host)) return null;
    return Object.freeze({
      planner_endpoint: Object.freeze({ kind: "host", host: p.host, model_slug: p.model_slug }),
      llm_enabled: true,
    });
  }
  return null;
}

function readEgress(v: Json | undefined): readonly string[] | null {
  if (!isObject(v) || !exactly(v, ["hosts"])) return null;
  const hosts = list(v.hosts, 1, MAX_CHANNELS + 1);
  if (hosts === null || !unique(hosts)) return null;
  if (!hosts.every((h) => typeof h === "string" && h.length <= 253 && HOST.test(h))) return null;
  return Object.freeze(hosts as string[]);
}

function readInvite(v: Json | undefined, founder: string): CarriedInvite | null {
  if (!isObject(v) || !exactly(v, ["keeper_id", "email_hmac", "display"])) return null;
  const { keeper_id, email_hmac, display } = v;
  if (typeof keeper_id !== "string" || !KEEPER_ID.test(keeper_id) || keeper_id === founder) return null;
  if (typeof email_hmac !== "string" || !SHA256_HEX.test(email_hmac) || !isText(display, 64)) return null;
  return Object.freeze({ keeper_id, email_hmac, display });
}

/**
 * Reads the carried choices of a genesis body, or null when any present field is malformed or inconsistent. `founder`
 * is the body's `keeper.keeper_id` (null when it has none: then the body is refused anyway).
 */
export function readCarry(body: JsonObject, founder: string | null): GenesisCarry | null {
  if (founder === null) return null;
  const has = (f: (typeof CARRY_FIELDS)[number]) => Object.hasOwn(body, f);
  const channels = has("channels") ? readChannels(body.channels, founder) : null;
  if (has("channels") && channels === null) return null;
  if (has("assurance") && has("policy")) return null;
  const policy = has("policy")
    ? readPolicy(body.policy)
    : has("assurance")
      ? readAssurance(body.assurance)
      : Object.freeze([]);
  const defend = has("defend") ? readDefend(body.defend) : null;
  const egress = has("egress") ? readEgress(body.egress) : Object.freeze([]);
  const model = has("model") ? readModel(body.model) : null;
  const invite = has("invite") ? readInvite(body.invite, founder) : null;
  if (policy === null || egress === null) return null;
  const assurance = Object.freeze(policy.filter((c) => c.key.startsWith("assurance.")));
  if ((has("defend") && defend === null) || (has("model") && model === null) || (has("invite") && invite === null)) {
    return null;
  }
  // Egress carries only hosts a carried webhook or an outside model needs: an outside model's host is listed, and
  // there are no more hosts than webhooks plus that one.
  const webhooks = (channels ?? []).filter((c) => c.kind === "webhook").length;
  const outside = model !== null && model.planner_endpoint.kind === "host" ? model.planner_endpoint.host : null;
  if (outside !== null && !egress.includes(outside)) return null;
  if (egress.length > webhooks + (outside === null ? 0 : 1)) return null;
  return Object.freeze({ channels, assurance, policy, defend, egress, model, invite });
}

/** The choices a genesis carried, in GENESIS_CHOICES order. */
export function carriedChoices(f: {
  readonly witness: unknown;
  readonly clusters: readonly unknown[];
  readonly channels: readonly unknown[] | null;
  readonly assurance: readonly unknown[];
  readonly policy: readonly { readonly key: string }[];
  readonly defend: unknown;
  readonly egress: readonly unknown[];
  readonly model: unknown;
  readonly invite: unknown;
  readonly carry: unknown;
}): readonly GenesisChoice[] {
  const present: Record<GenesisChoice, boolean> = {
    witness: f.witness !== null,
    clusters: f.clusters.length > 0,
    channels: f.channels !== null,
    assurance: f.assurance.length > 0,
    policy: f.policy.some((c) => !c.key.startsWith("assurance.")),
    defend: f.defend !== null,
    egress: f.egress.length > 0,
    model: f.model !== null,
    invite: f.invite !== null,
    carry: f.carry !== null,
  };
  return Object.freeze(GENESIS_CHOICES.filter((c) => present[c]));
}

// ---------------------------------------------------------------------------------------------------------------
// The readback: one list for the A17 terminal and the Witness mail.

function minutes(seconds: number): string {
  const m = Math.round(seconds / 60);
  return `${m} minute${m === 1 ? "" : "s"}`;
}

function holdLine(h: HoldMode): string {
  return h.mode === "account"
    ? `${h.account_id} held by re-assertion (an undo pages and is put back, at most three times)`
    : `${h.account_id} held by organization policies ${h.policy_ids.hold}, ${h.policy_ids.hub}, ${h.policy_ids.sts}`;
}

/** The Defend choice's lines: classes, scope, hold modes, the countdown, protected and break-glass identities. */
export function defendLines(d: CarriedDefend, criticalHoldS: number, account: string | undefined): readonly string[] {
  const deploymentRoles = (readDeployAssumers(d.settings.other.deploy_assumers) ?? [])
    .map(({ arn }) => arn.split(":"))
    .filter((parts) => parts[4] === account && /^role\/Wardensec-Deploy(?:V2)?$/.test(parts[5] ?? ""))
    .map((parts) => parts[5]?.slice("role/".length))
    .join(", ");
  const breakglass = d.settings.breakglass.map(({ arn, unique_id }) => `${arn} (${unique_id})`).join(", ");
  const lines = [
    `Defend requested in the first signature. Kinds of action: ${d.classes.map((c) => DEFEND_CLASS_WORDS[c]).join(", ")}`,
    `Defend accounts: ${d.scope.accounts.join(", ")}`,
    `Defend clusters: ${d.scope.clusters.length === 0 ? "none" : d.scope.clusters.join(", ")}`,
    ...d.hold.map((h) => `Defend hold: ${holdLine(h)}`),
    `Defend countdown before a critical act one approver confirms: ${minutes(criticalHoldS)}`,
    `Defend break-glass identities: ${breakglass || "none"}`,
    `Defend never acts on: the account root user, ${deploymentRoles || (d.settings.other.deploy_assumers === undefined ? "Wardensec-Deploy" : "the deployment role")}, roles that may assume it, and the break-glass identities`,
    `Defend settings also signed: ${Object.keys(d.settings.other).sort().join(", ") || "none"}`,
  ];
  const keyset = seal(d.release_keyset_sha256);
  if (keyset !== null) lines.push(`Defend release keyset: ${sealText(keyset)}`);
  return Object.freeze(lines);
}

const ROLE_WORDS: Readonly<Record<ChannelRole, string>> = { alarm: "alarm", notice: "notice", report: "report" };

/** One line per carried choice other than the Witness and clusters (genesis.ts and setup write those). */
export const CARRY_LINES = Object.freeze({
  channels: (c: readonly Channel[] | null): string =>
    c === null
      ? "Channels: not carried"
      : `Channels: ${c.map((x) => `${x.channel_id} ${ROLE_WORDS[x.role]} ${x.kind} (fingerprint ${x.fp.slice(0, 16)})`).join(", ")}`,
  assurance: (a: readonly PolicyChange[]): string =>
    a.length === 0
      ? "Approval settings: the defaults"
      : `Approval settings: ${a.map((c) => `${c.key}${c.subject === undefined ? "" : `[${c.subject}]`} ${c.op} ${JSON.stringify(c.value ?? null)}`).join("; ")}`,
  policy: (p: readonly PolicyChange[]): string => {
    const rest = p.filter((c) => !c.key.startsWith("assurance."));
    return rest.length === 0
      ? "Settings chosen at setup: the defaults"
      : `Settings chosen at setup: ${rest.map((c) => `${c.key}${c.subject === undefined ? "" : `[${c.subject}]`} ${c.op} ${JSON.stringify(c.value ?? null)}`).join("; ")}`;
  },
  egress: (h: readonly string[]): string => `Hosts it may reach: ${h.length === 0 ? "none" : h.join(", ")}`,
  model: (m: CarriedModel | null): string =>
    m === null
      ? "Model: not chosen"
      : m.planner_endpoint.kind === "aws_account"
        ? `Model: in this AWS account (${m.planner_endpoint.region}), ${m.planner_endpoint.model_slug}`
        : `Model: ${m.planner_endpoint.host}, ${m.planner_endpoint.model_slug}`,
  invite: (i: CarriedInvite | null): string =>
    i === null ? "Invited: nobody" : `Invited: ${i.display} (joins without the one-to-two wait)`,
  carry: (c: { readonly generation: number; readonly head_sha256: string } | null): string => {
    const s = c === null ? null : seal(c.head_sha256);
    return c === null || s === null
      ? "Policy: the defaults (nothing carried from an earlier generation)"
      : `Policy: carried from generation ${c.generation}, head ${sealText(s)}`;
  },
});

// An empty reader list is not the Watch scope, which is the separate cluster choice; the words say so.
const NO_READERS = "no cluster reader keys (this does not limit which clusters Warden watches)";

/**
 * The readback list of a verified fold: each genesis key's class and every carried choice. A17 prints it in the
 * founder's terminal and the Witness mails it; null when there is no verified genesis.
 */
export function readbackList(state: FoldState): readonly string[] | null {
  const g = state.genesis;
  if (state.degraded !== null || g === null || state.install === null) return null;
  const founder = state.roster.keepers.find((k) => k.accept === null);
  if (founder === undefined) return null;
  const keys = founder.credentials
    .filter((c) => c.enrolled_seq === 0)
    .map((c, i) => `Passkey ${i + 1}: ${KEY_CLASS_WORDS[c.key_class]}; fingerprint ${c.spki_sha256}`);
  const lines = [
    ...keys,
    g.witness === null
      ? "Watchdog: not carried"
      : `Watchdog: this account, ${g.witness.region}, account ${g.witness.account_id}`,
    `Clusters enrolled: ${g.clusters.length === 0 ? NO_READERS : g.clusters.map((c) => c.arn).join(", ")}`,
    CARRY_LINES.channels(g.channels),
    CARRY_LINES.assurance(g.assurance),
    CARRY_LINES.policy(g.policy),
    ...(g.defend === null
      ? ["Defend was not requested at the first signature."]
      : defendLines(g.defend, carriedCriticalHoldS(g.assurance), state.install.hub_account_id)),
    CARRY_LINES.egress(g.egress),
    CARRY_LINES.model(g.model),
    CARRY_LINES.invite(g.invite),
    CARRY_LINES.carry(g.carry),
  ];
  return Object.freeze(lines);
}

/** The Witness readback mail's list: the same list A17 prints. */
export function witnessMailList(state: FoldState): readonly string[] | null {
  return readbackList(state);
}

/** The critical-act countdown at position 0: the carried `assurance.critical_hold`, else the compiled default. */
export function carriedCriticalHoldS(assurance: readonly PolicyChange[]): number {
  let hold = DEFAULT_CRITICAL_HOLD_S;
  for (const c of assurance) if (c.key === "assurance.critical_hold" && typeof c.value === "number") hold = c.value;
  return hold;
}

const DEFAULT_CRITICAL_HOLD_S = POLICY_DEFAULTS["assurance.critical_hold"] as number;

export type A17Readback =
  | {
      readonly ok: true;
      readonly list: readonly string[];
      readonly lines: readonly string[];
      readonly carried_keyset: string;
      readonly verified_keyset: string;
      readonly keyset_match: boolean;
    }
  | { readonly ok: false; readonly why: string };

// The A17 readback record. After the founder typed yes to the readback in their own terminal, A17
// tags the hub's read-only role with this value, in the operator's own session (src/setup/a17-walk.ts
// `setupA17Writes`). The reader carries the tag to the fold as `commitments.a17_readback`, beside the genesis
// commitment, and a genesis Defend choice is effective once the tag equals the value for this genesis's hash. It is
// bound to the genesis by its stored bytes' hash, so a tag left from another genesis or generation is no readback here.
// Its strength is who may write it: the operator's administrator session (as every hub stack is made), never the
// console, the notary, the gate or the verifier, which hold no iam:TagRole on Warden's roles (Defend's own roles
// are denied every write on them, NeverSelf); and the hub's role-mutation watcher pages on every TagRole and UntagRole
// of that role. Nothing a console page writes reaches it: the page writes ledger records.

/** The hub role tag that carries the A17 readback record. */
export const A17_READBACK_TAG = "wardensec:a17-readback";
/** The domain the readback record is hashed under: sha256("wardensec.a17.readback.v1\0" ‖ genesis hash). */
export const A17_READBACK_DOMAIN = "wardensec.a17.readback.v1\u0000";

/** The readback record's value for the genesis whose stored bytes hash to `genesisHash`, or null for a bad hash. */
export function a17ReadbackRecord(genesisHash: string): string | null {
  if (!SHA256_HEX.test(genesisHash)) return null;
  return Array.from(sha256(utf8(A17_READBACK_DOMAIN + genesisHash)), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * What A17 prints before it deploys any Defend write path: the readback list, and the release keyset genesis carried
 * beside the one the launcher verified itself, both as seal words. Nothing to read back when genesis carried no Defend
 * choice. The readback is what makes the choice effective (with `a17ReadbackRecord`), so it never waits for it.
 */
export function a17Readback(state: FoldState, verifiedKeysetSha256: string): A17Readback {
  const list = readbackList(state);
  if (list === null || state.genesis?.defend == null || state.genesis_defend === null) {
    return { ok: false, why: "There is no verified first signature Defend choice to read back." };
  }
  const carried = seal(state.genesis.defend.release_keyset_sha256);
  const verified = seal(verifiedKeysetSha256);
  if (carried === null || verified === null) return { ok: false, why: "A release keyset is not a sha256." };
  const keyset_match = state.genesis.defend.release_keyset_sha256 === verifiedKeysetSha256;
  const lines = [
    ...list,
    `Release keyset the first signature signed: ${sealText(carried)}`,
    `Release keyset this launcher verified: ${sealText(verified)}`,
    keyset_match ? "The two keysets match." : "The two keysets differ. Do not continue.",
    `Type ${A17_YES} to deploy Defend with exactly these choices.`,
  ];
  return Object.freeze({
    ok: true,
    list,
    lines: Object.freeze(lines),
    carried_keyset: sealText(carried),
    verified_keyset: sealText(verified),
    keyset_match,
  });
}

/** Whether A17 may continue: a readback, matching keysets, and the founder's answer exactly yes. */
export function a17Proceed(readback: A17Readback, answer: unknown): boolean {
  return readback.ok && readback.keyset_match && typeof answer === "string" && answer.trim() === A17_YES;
}
