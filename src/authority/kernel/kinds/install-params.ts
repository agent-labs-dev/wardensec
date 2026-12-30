// The `install.params` kind: a keeper parameter changes only by this record.
//
// Each change names a stack, a parameter, the value hashes before and after, the clear value when params.json marks
// the parameter public, and its effect. The kernel recomputes every effect from `params.json` of the named release,
// supplied by the folder by hash (the release's `params_sha256`, signed by its adoption or carried by the running
// release a folder verified), and refuses a body that disagrees (`wrong_class`). The class is the strongest change's:
// widens is root (the widening row when it adds a principal who may change Warden), quiets is quiet, louder and neutral are
// loud, narrows is restraint. A change to the owner address is root and waits the widening row whatever the release says: it is
// the warning channel every other wait relies on. The owner address is never emptied, and the notice address is never
// the owner address (the notice topic would then hold one subscription, held by two resources).
//
// A change to a time-boxed parameter needs `expires`; whatever it names, the value is in force for at most
// `install.params_timebox_max_s` (24 hours) after the record takes effect, and then reverts to its `before`.
// A change whose `before` is not the value the ledger signed last is stale (`param_stale`).
//
// `shown` is what the warrant prints as the value after; a body whose `shown` does not hash to its `after_sha256` is
// refused (`bad_body`), so the value the keeper reads is the value the record signs. When the named release is not the
// adopted one, each parameter is judged by the stronger of the two releases' params.json entries, so a release cannot
// reclassify a parameter to a weaker class or a shorter lock.
//
// Every input is attacker-controlled. Nothing here throws. This file imports only sibling kernel files.

import type { AuthorityClass } from "../body.js";
import { canon } from "../canon.js";
import { sha256, utf8 } from "../intrinsics.js";
import type { Json } from "../strictjson.js";
import { exactly, instantOf, isObject, isSha256, isText, type JsonObject, ownFields } from "./read.js";

/** The install's stacks and the released template each one runs (src/install/contract.ts). */
export const STACK_TEMPLATES = Object.freeze({
  base: "wardensec-base.yaml",
  gate: "wardensec-gate.yaml",
  hub: "wardensec-hub.yaml",
  hubGlobal: "wardensec-hub-global.yaml",
  cluster: "wardensec-cluster.yaml",
  address: "wardensec-address.yaml",
  edge: "wardensec-edge.yaml",
  org: "wardensec-org.yaml",
  // A keeper parameter of the Defend stack or of a Defend cluster stack can be signed and carried.
  defend: "wardensec-defend.yaml",
  defendCluster: "wardensec-defend-cluster.yaml",
} as const);
export type StackKey = keyof typeof STACK_TEMPLATES;

/** The parameters that add a principal who may change Warden: widening them waits the widening floor row (`root.long`). */
export const PRINCIPAL_PARAMS: readonly string[] = Object.freeze([
  "BreakglassPrincipals",
  "GateBootstrap",
  "GitopsServiceAccount",
  "InstallerPrincipals",
]);

/**
 * The owner address on the hub and gate stacks: any change to it is root and waits the widening floor row (`root.long`) whatever a release's
 * params.json says, and a value hashing to the empty one is refused. It adds no principal, so it is not in
 * PRINCIPAL_PARAMS.
 */
export const OWNER_PARAMS: readonly string[] = Object.freeze(["OwnerEmail"]);

/** sha256 of the empty value. */
export const EMPTY_VALUE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/**
 * The genesis facts no `install.params` changes, by stack and name: the first signature sealed them, and no gate path
 * applies a change to one after genesis. Judged before a release's params.json is read, so no release can unseal one.
 */
export const GENESIS_SEALS: readonly { readonly stack: StackKey; readonly name: string }[] = Object.freeze([
  Object.freeze({ stack: "hub", name: "GenesisCommitment" } as const),
  Object.freeze({ stack: "hub", name: "AuthorityGeneration" } as const),
  Object.freeze({ stack: "edge", name: "FirstOperatorEmail" } as const),
  Object.freeze({ stack: "base", name: "BootstrapPrincipalArn" } as const),
]);

/** Whether a stack's parameter is a genesis seal. */
export function isGenesisSeal(stack: string, name: string): boolean {
  return GENESIS_SEALS.some((s) => s.stack === stack && s.name === name);
}

/**
 * Switches reserved for standalone deployment warrants. Ordinary parameter forms and release carry leave them alone.
 */
export const ADMIN_SWITCHES: readonly { readonly stack: StackKey; readonly name: string }[] = Object.freeze([
  Object.freeze({ stack: "edge", name: "EdgeEnabled" } as const),
]);

/** Whether a stack's parameter is an administrator's switch. */
export function isAdminSwitch(stack: string, name: string): boolean {
  return ADMIN_SWITCHES.some((s) => s.stack === stack && s.name === name);
}

/** Time-boxed whatever a release's params.json says: a release cannot drop a parameter from the box. */
export const TIME_BOXED_PARAMS: readonly string[] = Object.freeze(["BreakglassPrincipals", "GateBootstrap"]);

export const PARAM_EFFECTS = Object.freeze(["widens", "quiets", "narrows", "louder", "neutral"] as const);
export type ParamEffect = (typeof PARAM_EFFECTS)[number];

export const INSTALL_PARAMS_REFUSALS = Object.freeze([
  "params_unknown",
  // A genesis seal: nothing after genesis changes it.
  "param_fixed",
  // An administrator's switch: only a stack edit changes it.
  "param_admin_switch",
  "param_unknown",
  "param_not_keeper",
  "param_not_public",
  "param_expires",
  "param_stale",
  // The owner address cannot be emptied.
  "param_owner_required",
  // Genesis's word, never an install.params record's: listed so the fold's closed refusal set holds it.
  "seal_commitment_mismatch",
  // The notice address cannot be the owner address.
  "param_notice_is_owner",
] as const);
export type InstallParamsRefusal = (typeof INSTALL_PARAMS_REFUSALS)[number] | "wrong_class";

export interface ParamChange {
  readonly stack: StackKey;
  readonly name: string;
  readonly before_sha256: string;
  readonly after_sha256: string;
  readonly shown: string | null;
  readonly effect: ParamEffect;
}

export interface InstallParams {
  readonly release_sha256: string;
  readonly changes: readonly ParamChange[];
  /** Epoch milliseconds, or null. */
  readonly expires_ms: number | null;
  readonly edge_switch?: true;
}

const MAX_CHANGES = 32;
const MAX_SHOWN = 200;
const PARAM_NAME = /^[A-Za-z][A-Za-z0-9]{0,63}$/;
const CHANGE_FIELDS = ["stack", "name", "before_sha256", "after_sha256", "shown", "effect"] as const;

function hexOf(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

function isStack(v: unknown): v is StackKey {
  return typeof v === "string" && Object.hasOwn(STACK_TEMPLATES, v);
}

function isEffect(v: unknown): v is ParamEffect {
  return typeof v === "string" && (PARAM_EFFECTS as readonly string[]).includes(v);
}

/** An `install.params` body's own fields, or null. */
export function readInstallParams(body: JsonObject): InstallParams | null {
  if (
    !ownFields(
      body,
      ["release_sha256", "changes", "expires"],
      ["deployment_intents_sha256", "deployment_intent", "deployment_intents"],
    ) ||
    !isSha256(body.release_sha256) ||
    (body.deployment_intents_sha256 !== undefined && !isSha256(body.deployment_intents_sha256))
  ) {
    return null;
  }
  if (body.deployment_intent !== undefined) {
    if (!isObject(body.deployment_intent)) return null;
    const held = canon(body.deployment_intent);
    if (held.length > 16_384) return null;
    const digest = hexOf(sha256(utf8(held)));
    if (body.deployment_intents_sha256 !== hexOf(sha256(utf8(canon([digest]))))) return null;
  }
  const list = body.changes;
  if (!Array.isArray(list) || list.length < 1 || list.length > MAX_CHANGES) return null;
  const changes: ParamChange[] = [];
  const seen = new Set<string>();
  for (const c of list as readonly Json[]) {
    if (!isObject(c) || !exactly(c, CHANGE_FIELDS)) return null;
    const { stack, name, before_sha256, after_sha256, shown, effect } = c;
    if (!isStack(stack) || typeof name !== "string" || !PARAM_NAME.test(name)) return null;
    if (!isSha256(before_sha256) || !isSha256(after_sha256) || before_sha256 === after_sha256) return null;
    if (shown !== null && (!isText(shown, MAX_SHOWN) || hexOf(sha256(utf8(shown))) !== after_sha256)) return null;
    if (!isEffect(effect)) return null;
    const id = `${stack} ${name}`;
    if (seen.has(id)) return null;
    seen.add(id);
    changes.push(Object.freeze({ stack, name, before_sha256, after_sha256, shown, effect }));
  }
  let expires_ms: number | null = null;
  if (body.expires !== null) {
    expires_ms = instantOf(body.expires);
    if (expires_ms === null) return null;
  }
  const paired = body.deployment_intents;
  if (paired !== undefined) {
    if (
      body.deployment_intent !== undefined ||
      expires_ms !== null ||
      changes.length !== 1 ||
      changes[0]?.stack !== "hub" ||
      changes[0]?.name !== "ReconEnabled" ||
      (changes[0]?.shown !== "yes" && changes[0]?.shown !== "no") ||
      !Array.isArray(paired) ||
      paired.length !== 2 ||
      !paired.every(isObject)
    )
      return null;
    const names = new Set<string>();
    const hashes: string[] = [];
    for (const item of paired) {
      if (
        !isObject(item) ||
        !isObject(item.target) ||
        item.v !== 2 ||
        item.release_sha256 !== body.release_sha256 ||
        item.target.kind !== "stack" ||
        (item.target.name !== "wardensec-hub" && item.target.name !== "wardensec-hub-global")
      )
        return null;
      const text = canon(item);
      if (text.length > 16_384) return null;
      names.add(item.target.name);
      hashes.push(hexOf(sha256(utf8(text))));
    }
    if (names.size !== 2 || body.deployment_intents_sha256 !== hexOf(sha256(utf8(canon(hashes.sort()))))) return null;
  }
  const intent = body.deployment_intent;
  const change = changes[0];
  const edge_switch =
    changes.length === 1 &&
    change?.stack === "edge" &&
    change.name === "EdgeEnabled" &&
    (change.shown === "no" || change.shown === "yes") &&
    expires_ms === null &&
    isObject(intent) &&
    intent.v === 2 &&
    intent.release_sha256 === body.release_sha256 &&
    isObject(intent.target) &&
    exactly(intent.target, ["kind", "name"]) &&
    intent.target.kind === "stack" &&
    intent.target.name === "wardensec-edge" &&
    isObject(intent.parameters) &&
    intent.parameters.EdgeEnabled === change.shown;
  return Object.freeze({
    release_sha256: body.release_sha256,
    changes: Object.freeze(changes),
    expires_ms,
    ...(edge_switch ? { edge_switch: true as const } : {}),
  });
}

// ---------------------------------------------------------------------------------------------------------------
// params.json

export interface ParamEntry {
  readonly class: "derived" | "keeper";
  readonly effect: ParamEffect;
  readonly public: boolean;
}

/** The parts of a release's `params.json` the kernel judges by (tools/param-class.ts writes the file). */
export interface ParamsManifest {
  readonly time_boxed: readonly string[];
  /** By template file, then parameter name. */
  readonly templates: ReadonlyMap<string, ReadonlyMap<string, ParamEntry>>;
}

const MAX_PARAMS_PER_TEMPLATE = 512;

/** A release's params.json from its JSON, or null. */
export function readParamsManifest(o: JsonObject | null): ParamsManifest | null {
  if (o === null || !exactly(o, ["v", "widening", "time_boxed", "never_replace", "templates"]) || o.v !== 1) {
    return null;
  }
  const tb = o.time_boxed;
  if (!Array.isArray(tb) || !tb.every((x) => typeof x === "string" && PARAM_NAME.test(x))) return null;
  const t = o.templates;
  if (!isObject(t)) return null;
  const templates = new Map<string, ReadonlyMap<string, ParamEntry>>();
  for (const [file, params] of Object.entries(t)) {
    if (!isObject(params) || Object.keys(params).length > MAX_PARAMS_PER_TEMPLATE) return null;
    const m = new Map<string, ParamEntry>();
    for (const [name, e] of Object.entries(params)) {
      if (!PARAM_NAME.test(name) || !isObject(e) || !exactly(e, ["class", "effect", "because", "public"])) return null;
      if ((e.class !== "derived" && e.class !== "keeper") || !isEffect(e.effect) || typeof e.public !== "boolean") {
        return null;
      }
      m.set(name, Object.freeze({ class: e.class, effect: e.effect, public: e.public }));
    }
    templates.set(file, m);
  }
  return Object.freeze({ time_boxed: Object.freeze([...(tb as string[])]), templates });
}

const RANK: Readonly<Record<ParamEffect, number>> = { narrows: 0, neutral: 1, louder: 2, quiets: 3, widens: 4 };

/**
 * The stronger of two releases' params.json for judging one change: a parameter takes the higher-ranked effect, is a
 * keeper parameter only when both say so, and is public only when both say so; time-boxed is the union. A parameter
 * the named release (`named`) does not class stays unknown; one only the named release classes keeps its entry.
 */
export function strongerManifest(named: ParamsManifest, adopted: ParamsManifest): ParamsManifest {
  const templates = new Map<string, ReadonlyMap<string, ParamEntry>>();
  for (const [file, params] of named.templates) {
    const other = adopted.templates.get(file);
    const m = new Map<string, ParamEntry>();
    for (const [name, e] of params) {
      const o = other?.get(name);
      if (o === undefined) {
        m.set(name, e);
        continue;
      }
      m.set(
        name,
        Object.freeze({
          class: e.class === "keeper" && o.class === "keeper" ? "keeper" : "derived",
          effect: RANK[o.effect] > RANK[e.effect] ? o.effect : e.effect,
          public: e.public && o.public,
        }),
      );
    }
    templates.set(file, m);
  }
  const time_boxed = Object.freeze([...new Set([...named.time_boxed, ...adopted.time_boxed])]);
  return Object.freeze({ time_boxed, templates });
}

// ---------------------------------------------------------------------------------------------------------------
// The judgment.

const CLASS_OF: Readonly<Record<ParamEffect, AuthorityClass>> = {
  narrows: "restraint",
  neutral: "loud",
  louder: "loud",
  quiets: "quiet",
  widens: "root",
};

export type ParamsJudgment =
  | {
      readonly ok: true;
      readonly cls: AuthorityClass;
      /**
       * Root of the `root.long` kind (24 hours with one approver, 1 hour with two): it widens a principal who may
       * change Warden, or moves the owner address.
       */
      readonly long: boolean;
      /** Some change is time-boxed: the record is in force for at most the time-box after it takes effect. */
      readonly time_boxed: boolean;
    }
  | { readonly ok: false; readonly reason: InstallParamsRefusal };

/** How a change to one parameter waits: the owner set is root and long whatever its effect. */
export function paramWait(name: string, effect: ParamEffect): { readonly cls: AuthorityClass; readonly long: boolean } {
  if (OWNER_PARAMS.includes(name)) return { cls: "root", long: true };
  return { cls: CLASS_OF[effect], long: effect === "widens" && PRINCIPAL_PARAMS.includes(name) };
}

/**
 * True when, after `changes`, the hub's notice address would be the owner address and not empty. Judged only when the
 * changes touch either one, so a pair a past install left equal does not block an unrelated change.
 */
export function noticeIsOwner(
  changes: readonly ParamChange[],
  signed: (stack: StackKey, name: string) => string | null,
): boolean {
  const touched = (name: string) => changes.find((c) => c.stack === "hub" && c.name === name);
  const n = touched("NoticeEmail");
  const o = touched("OwnerEmail");
  if (n === undefined && o === undefined) return false;
  const notice = n?.after_sha256 ?? signed("hub", "NoticeEmail");
  const owner = o?.after_sha256 ?? signed("hub", "OwnerEmail");
  return notice !== null && notice !== EMPTY_VALUE_SHA256 && notice === owner;
}

/**
 * Judges an `install.params` body against its release's params.json. `signed` answers the value hash the ledger
 * signed last for a parameter, or null when it has signed none; `created_ms` is the body's `created`.
 */
export function judgeInstallParams(
  body: InstallParams,
  manifest: ParamsManifest,
  signed: (stack: StackKey, name: string) => string | null,
  created_ms: number,
): ParamsJudgment {
  let strongest: ParamEffect = "narrows";
  let root = false;
  let long = false;
  let timeBoxed = false;
  for (const c of body.changes) {
    if (isGenesisSeal(c.stack, c.name)) return { ok: false, reason: "param_fixed" };
    if (isAdminSwitch(c.stack, c.name) && body.edge_switch !== true) return { ok: false, reason: "param_admin_switch" };
    const entry = manifest.templates.get(STACK_TEMPLATES[c.stack])?.get(c.name);
    if (entry === undefined) return { ok: false, reason: "param_unknown" };
    if (entry.class !== "keeper") return { ok: false, reason: "param_not_keeper" };
    if (entry.effect !== c.effect) return { ok: false, reason: "wrong_class" };
    if (c.shown !== null && !entry.public) return { ok: false, reason: "param_not_public" };
    if (OWNER_PARAMS.includes(c.name) && c.after_sha256 === EMPTY_VALUE_SHA256) {
      return { ok: false, reason: "param_owner_required" };
    }
    const was = signed(c.stack, c.name);
    if (was !== null && was !== c.before_sha256) return { ok: false, reason: "param_stale" };
    if (RANK[c.effect] > RANK[strongest]) strongest = c.effect;
    const wait = paramWait(c.name, c.effect);
    if (wait.cls === "root") root = true;
    if (wait.long) long = true;
    if (TIME_BOXED_PARAMS.includes(c.name) || manifest.time_boxed.includes(c.name)) timeBoxed = true;
  }
  if (noticeIsOwner(body.changes, signed)) return { ok: false, reason: "param_notice_is_owner" };
  if (timeBoxed && body.expires_ms === null) return { ok: false, reason: "param_expires" };
  if (body.expires_ms !== null && body.expires_ms <= created_ms) return { ok: false, reason: "param_expires" };
  return { ok: true, cls: root ? "root" : CLASS_OF[strongest], long, time_boxed: timeBoxed };
}

/**
 * When a record's values stop being in force: its `expires`, and for a time-boxed record never later than the
 * time-box after it took effect. Null when it never ends on its own.
 */
export function paramsUntil(
  expires_ms: number | null,
  time_boxed: boolean,
  effective_at: number,
  timebox_max_s: number,
): number | null {
  if (!time_boxed) return expires_ms;
  const box = effective_at + timebox_max_s * 1000;
  return expires_ms === null ? box : Math.min(expires_ms, box);
}
