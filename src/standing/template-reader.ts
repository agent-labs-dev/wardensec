// The strict reader of managed standing-order templates (src/standing/templates/*.json), run at build time and in
// tests, never in the verifier: tools/gen-standing-templates.ts reads every template here and writes the registry the
// verifier and the console carry (src/standing/registry.gen.json), each template with its digest, which covers the
// template's canonical JSON and the digest of the verifier code that gives it its meaning (templateCodeDigest). A
// test holds the written registry equal to a fresh reading, so neither a template nor that code changes without its
// digest changing, and a signed order on the old digest holds every match (`template_changed`).
//
// The format, closed at every level (no other field, no float, nothing free that decides):
//   id, version, title, sentence     the review page's words; they decide nothing
//   trigger.events                   AWS sources and API names (also the order rule's event pattern)
//   trigger.where                    optional WDP1 predicate (verifier/standing/predicate.ts, its limits)
//   trigger.clause                   optional, one name from the closed clause registry (clauses.ts)
//   trigger.burst                    optional: at least `count` matching events from one origin within `window_s`,
//                                    re-proved over the verifier's own intake index (trigger.ts)
//   trigger.creator                  `unusual` (the caller must look unusual, or the match is held) or `any`
//   trigger.unusual                  what makes an existing caller unusual, for a caller template with `creator:
//                                    unusual` only (and required there): its `history` of the template's own call
//                                    kind is new, and at least `min` (1 or more) of `signals` are new too. An
//                                    offspring template uses the IAM event history generation.
//   bind.targets                     ordered binder → action pairs, each in template-binders.ts
//   bind.origin_max                  `never` or `listed`; a template that binds only offspring allows `never` only
//   bind.fresh_s                     the freshness window, required exactly when a binder reads a name: such a
//                                    binder acts only on a user or role the same origin made within it (selectFresh)
//   ceilings                         per_hour, per_activation, live, box_s, rehearsal_min_s, class_min
// What a template reaches is read from the binder table (template-binders.ts BINDER_REACH), never from a binder's
// name. A template that can act on an existing caller (`reach: caller`) is critical, rehearses at least 24 hours, and
// with `creator: any` must name a clause; its hourly ceiling is the caller row of judge/limits.ts, an offspring
// template's the offspring row. Each act's box is within every bound action's own maximum (actions/table.ts).

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { canon, tryCanon } from "../authority/kernel/canon.js";
import { parseUnknown } from "../json/parse.js";
import { DEFEND_ACTIONS } from "../verifier/actions/table.js";
import { DEFEND_HARD_LIMITS } from "../verifier/judge/limits.js";
import { type ClauseName, isClauseName } from "../verifier/standing/clauses.js";
import type { Wdp1 } from "../verifier/standing/predicate.js";
import {
  BINDER_REACH,
  FRESH_MAX_S,
  type TemplateAction,
  type TemplateBinder,
  templateBindingAllowed,
} from "../verifier/standing/template-binders.js";
import {
  CALL_KINDS,
  type RegistryEntry,
  TEMPLATE_CODE_SHA256,
  TEMPLATE_REGISTRY,
  type Template,
  type TemplateRef,
  UNUSUAL_SIGNALS,
} from "../verifier/standing/templates.js";
import { parsePredicate } from "./predicate-reader.js";

/** The bundled templates, in release order: each file is named by its template's id. */
export const TEMPLATE_FILES = Object.freeze([
  "T1-fresh-key.json",
  "T2-fresh-identity.json",
  "T3-escalation.json",
  "T4-console-door.json",
  "T6-trail-tamper.json",
]);

const ROOT = join(import.meta.dirname, "..", "..");

/**
 * The verifier code a template's meaning rests on: its clauses, binders and their reach, the target derivation, the
 * freshness gate, the creator rule, the predicate, the evaluator that binds and holds, the protected set, the steps an
 * act takes, and the once-per-event and budget claims with the slots they spend. Every runtime file under
 * src/verifier/standing/ is here, and every file one of them imports but the few named with a reason in
 * template-reader.test.ts. The registry pins these files in full.
 */
export const TEMPLATE_CODE_FILES = Object.freeze([
  ...[
    "clauses",
    "caller-clauses",
    "caller-history",
    "creator-history",
    "known-policies",
    "inventory",
    "key-owner",
    "night-watch",
    "night-baseline",
    "night-page",
    "accept",
    "template-binders",
    "derive",
    "trigger",
    "rewitness",
    "predicate",
    "managed",
    "firing",
    "firing-history",
    "firing-act",
    "firing-notice",
    "night-use",
    "step",
    "templates",
  ].map((f) => `src/verifier/standing/${f}.ts`),
  ...[
    "creator",
    "creator-digest",
    "standing-inventory",
    "event-fields",
    "creation-history",
    "creation-history-evidence",
    "creation-history-record",
    "creation-history-scope",
    "creation-history-slice",
    "trail-view",
    "titles",
    "V-004",
    "LR-04",
  ].map((f) => `src/rules/clauses/${f}.ts`),
  "src/authority/kernel/caps.ts",
  "src/authority/kernel/kinds/order.ts",
  "src/awslite/svc/cloudtrail-lookup.ts",
  "src/defend/creation-history-contract.ts",
  "src/lane/use-index.ts",
  "src/verifier/actions/ipset.ts",
  "src/verifier/actions/table.ts",
  "src/verifier/judge/evidence.ts",
  "src/verifier/judge/plan.ts",
  "src/verifier/judge/protect.ts",
  "src/verifier/challenge.ts",
  "src/verifier/store.ts",
  "src/verifier/intake/authentic.ts",
  "src/verifier/intake/index.ts",
  "src/verifier/intake/event-index.ts",
  "src/verifier/intake/store.ts",
  "src/verifier/store/slots.ts",
  "src/verifier/store/template-slots.ts",
  "src/verifier/steps-acts.ts",
  "src/verifier/ports.ts",
  "src/verifier/parse.ts",
  "src/verifier/main.ts",
]);

/** The SHA-256 of the code a template's meaning rests on, as this tree holds it. */
export function templateCodeDigest(root: string = ROOT): string {
  const files = TEMPLATE_CODE_FILES.map((path) => ({
    path,
    sha256: createHash("sha256")
      .update(readFileSync(join(root, path), "utf8"), "utf8")
      .digest("hex"),
  }));
  return createHash("sha256").update(canon(files), "utf8").digest("hex");
}

/** The bundled template sources, as files on disk. */
export function bundledSources(root: string = ROOT): readonly { readonly file: string; readonly json: unknown }[] {
  return TEMPLATE_FILES.map((file) => ({
    file,
    json: parseUnknown(readFileSync(join(root, "src/standing/templates", file), "utf8")),
  }));
}

export const TEMPLATE_LIMITS = Object.freeze({
  id: 40,
  version: 9999,
  title: 80,
  sentence: 400,
  events: 16,
  targets: 8,
  burst_count: { min: 2, max: 100 },
  burst_window_s: { min: 60, max: 3600 },
  per_activation: 25,
  box_min_s: 60,
  rehearsal_max_s: 30 * 86_400,
  /** A template that can act on an existing caller rehearses at least this long (BUILD-DECISIONS, alpha.3). */
  caller_rehearsal_min_s: 86_400,
});

/** Closed refusal codes; `at` names the field. */
export const TEMPLATE_REFUSALS = Object.freeze([
  "TPL_SCHEMA",
  "TPL_FIELD",
  "TPL_LIMIT",
  "TPL_WHERE",
  "TPL_CLAUSE",
  "TPL_BIND",
  "TPL_CEILING",
  "TPL_CANON",
] as const);
export type TemplateRefusal = (typeof TEMPLATE_REFUSALS)[number];

export type TemplateRead =
  | { readonly ok: true; readonly template: Template }
  | { readonly ok: false; readonly code: TemplateRefusal; readonly at: string };

const ID = /^T[1-9][0-9]?-[a-z]+(?:-[a-z]+){0,4}$/;
const WORDS = /^[\x20-\x7e]+$/;
const SOURCE = /^[a-z0-9][a-z0-9-]{0,62}\.amazonaws\.com$/;
const API = /^[A-Z][A-Za-z0-9]{1,127}$/;

class Refused extends Error {
  constructor(
    readonly code: TemplateRefusal,
    readonly at: string,
  ) {
    super(code);
  }
}

type Obj = Record<string, unknown>;

function isPlain(v: unknown): v is Obj {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

/** An object with exactly these required keys and, of `optional`, only those present. */
function exactly(v: unknown, at: string, required: readonly string[], optional: readonly string[] = []): Obj {
  if (!isPlain(v)) throw new Refused("TPL_SCHEMA", at);
  for (const k of Object.keys(v)) {
    if (!required.includes(k) && !optional.includes(k)) throw new Refused("TPL_FIELD", `${at}.${k}`);
  }
  for (const k of required) if (!Object.hasOwn(v, k)) throw new Refused("TPL_SCHEMA", `${at}.${k}`);
  return v;
}

function int(v: unknown, at: string, min: number, max: number): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v)) throw new Refused("TPL_SCHEMA", at);
  if (v < min || v > max) throw new Refused("TPL_LIMIT", at);
  return v;
}

function words(v: unknown, at: string, max: number): string {
  if (typeof v !== "string" || !WORDS.test(v) || v.trim() !== v) throw new Refused("TPL_SCHEMA", at);
  if (v.length > max) throw new Refused("TPL_LIMIT", at);
  return v;
}

function oneOf<T extends string>(v: unknown, at: string, values: readonly T[]): T {
  if (typeof v !== "string" || !(values as readonly string[]).includes(v)) throw new Refused("TPL_SCHEMA", at);
  return v as T;
}

function list(v: unknown, at: string, max: number): unknown[] {
  if (!Array.isArray(v) || v.length === 0) throw new Refused("TPL_SCHEMA", at);
  if (v.length > max) throw new Refused("TPL_LIMIT", at);
  return v;
}

/** The longest box every action allows, from the catalogue. */
function boxMax(action: string): number {
  const a = DEFEND_ACTIONS.find((x) => x.id === action);
  return a === undefined ? 0 : a.boxes.max_s;
}

function readTrigger(v: unknown): Template["trigger"] {
  const t = exactly(v, "$.trigger", ["events", "creator"], ["where", "clause", "burst", "unusual"]);
  const seen = new Set<string>();
  const events = list(t.events, "$.trigger.events", TEMPLATE_LIMITS.events).map((e, i) => {
    const at = `$.trigger.events[${i}]`;
    const o = exactly(e, at, ["source", "name"]);
    if (typeof o.source !== "string" || !SOURCE.test(o.source)) throw new Refused("TPL_SCHEMA", `${at}.source`);
    if (typeof o.name !== "string" || !API.test(o.name)) throw new Refused("TPL_SCHEMA", `${at}.name`);
    const key = `${o.source} ${o.name}`;
    if (seen.has(key)) throw new Refused("TPL_SCHEMA", at);
    seen.add(key);
    return Object.freeze({ source: o.source, name: o.name });
  });
  let where: Wdp1 | null = null;
  if (t.where !== undefined) {
    const p = parsePredicate(t.where);
    if (!p.ok) throw new Refused("TPL_WHERE", `$.trigger.where${p.at.slice(1)}`);
    where = p.predicate;
  }
  let clause: ClauseName | null = null;
  if (t.clause !== undefined) {
    if (!isClauseName(t.clause)) throw new Refused("TPL_CLAUSE", "$.trigger.clause");
    clause = t.clause;
  }
  let burst: Template["trigger"]["burst"] = null;
  if (t.burst !== undefined) {
    const b = exactly(t.burst, "$.trigger.burst", ["count", "window_s"]);
    const { min: cmin, max: cmax } = TEMPLATE_LIMITS.burst_count;
    const { min: wmin, max: wmax } = TEMPLATE_LIMITS.burst_window_s;
    burst = Object.freeze({
      count: int(b.count, "$.trigger.burst.count", cmin, cmax),
      window_s: int(b.window_s, "$.trigger.burst.window_s", wmin, wmax),
    });
  }
  const creator = oneOf(t.creator, "$.trigger.creator", ["unusual", "any"] as const);
  let unusual: Template["trigger"]["unusual"] = null;
  if (t.unusual !== undefined) {
    const u = exactly(t.unusual, "$.trigger.unusual", ["history", "signals", "min"]);
    const history = oneOf(u.history, "$.trigger.unusual.history", CALL_KINDS);
    const signals = list(u.signals, "$.trigger.unusual.signals", UNUSUAL_SIGNALS.length).map((x, i) =>
      oneOf(x, `$.trigger.unusual.signals[${i}]`, UNUSUAL_SIGNALS),
    );
    if (new Set(signals).size !== signals.length) throw new Refused("TPL_SCHEMA", "$.trigger.unusual.signals");
    const min = int(u.min, "$.trigger.unusual.min", 1, signals.length);
    unusual = Object.freeze({ history, signals: Object.freeze(signals), min });
  }
  return Object.freeze({ events: Object.freeze(events), where, clause, burst, creator, unusual });
}

function readBind(v: unknown): Template["bind"] {
  const b = exactly(v, "$.bind", ["targets", "origin_max"], ["fresh_s"]);
  const binders = new Set<string>();
  const targets = list(b.targets, "$.bind.targets", TEMPLATE_LIMITS.targets).map((x, i) => {
    const at = `$.bind.targets[${i}]`;
    const o = exactly(x, at, ["binder", "action"]);
    if (typeof o.binder !== "string" || typeof o.action !== "string") throw new Refused("TPL_SCHEMA", at);
    if (!templateBindingAllowed(o.binder, o.action)) throw new Refused("TPL_BIND", at);
    if (binders.has(o.binder)) throw new Refused("TPL_BIND", at);
    binders.add(o.binder);
    return Object.freeze({ binder: o.binder as TemplateBinder, action: o.action as TemplateAction });
  });
  const origin_max = oneOf(b.origin_max, "$.bind.origin_max", ["never", "listed"] as const);
  // A binder that reads a name acts only through the freshness gate, so its template must name the window.
  const named = targets.some((x) => BINDER_REACH[x.binder] === "fresh");
  if (named && b.fresh_s === undefined) throw new Refused("TPL_BIND", "$.bind.fresh_s");
  if (!named && b.fresh_s !== undefined) throw new Refused("TPL_FIELD", "$.bind.fresh_s");
  const fresh_s = named ? int(b.fresh_s, "$.bind.fresh_s", 60, FRESH_MAX_S) : null;
  return Object.freeze({ targets: Object.freeze(targets), origin_max, fresh_s });
}

function readCeilings(v: unknown, bind: Template["bind"], reach: Template["reach"]): Template["ceilings"] {
  const c = exactly(v, "$.ceilings", ["per_hour", "per_activation", "live", "box_s", "rehearsal_min_s", "class_min"]);
  const caps = DEFEND_HARD_LIMITS.caps;
  const hour = reach === "caller" ? caps.template_caller_firings_per_hour : caps.template_offspring_firings_per_hour;
  const box = Math.min(...bind.targets.map((t) => boxMax(t.action)));
  const L = TEMPLATE_LIMITS;
  const out = {
    per_hour: int(c.per_hour, "$.ceilings.per_hour", 1, hour.ceiling),
    per_activation: int(c.per_activation, "$.ceilings.per_activation", 1, L.per_activation),
    live: int(c.live, "$.ceilings.live", 1, caps.order_live_items_per_account.ceiling),
    box_s: int(c.box_s, "$.ceilings.box_s", L.box_min_s, Math.max(L.box_min_s, box)),
    rehearsal_min_s: int(c.rehearsal_min_s, "$.ceilings.rehearsal_min_s", 0, L.rehearsal_max_s),
    class_min: oneOf(c.class_min, "$.ceilings.class_min", ["standard", "critical"] as const),
  };
  if (box < L.box_min_s) throw new Refused("TPL_CEILING", "$.ceilings.box_s");
  if (reach === "caller" && out.class_min !== "critical") throw new Refused("TPL_CEILING", "$.ceilings.class_min");
  if (reach === "caller" && out.rehearsal_min_s < L.caller_rehearsal_min_s) {
    throw new Refused("TPL_CEILING", "$.ceilings.rehearsal_min_s");
  }
  return Object.freeze(out);
}

/** Read one template strictly. Never throws: anything else is a closed refusal naming the field. */
export function readTemplate(json: unknown): TemplateRead {
  try {
    if (!tryCanon(json).ok) return { ok: false, code: "TPL_CANON", at: "$" };
    const top = exactly(json, "$", ["id", "version", "title", "sentence", "trigger", "bind", "ceilings"]);
    if (typeof top.id !== "string" || !ID.test(top.id)) throw new Refused("TPL_SCHEMA", "$.id");
    if (top.id.length > TEMPLATE_LIMITS.id) throw new Refused("TPL_LIMIT", "$.id");
    const version = int(top.version, "$.version", 1, TEMPLATE_LIMITS.version);
    const title = words(top.title, "$.title", TEMPLATE_LIMITS.title);
    const sentence = words(top.sentence, "$.sentence", TEMPLATE_LIMITS.sentence);
    const trigger = readTrigger(top.trigger);
    const bind = readBind(top.bind);
    const reach = bind.targets.some((t) => BINDER_REACH[t.binder] === "caller") ? "caller" : "offspring";
    if (reach === "offspring" && bind.origin_max !== "never") throw new Refused("TPL_BIND", "$.bind.origin_max");
    // An existing caller: its own rule says what counts, or (with `any`) a clause must hold on the record.
    if (reach === "offspring" && trigger.unusual !== null) throw new Refused("TPL_FIELD", "$.trigger.unusual");
    if (reach === "caller" && trigger.creator === "unusual" && trigger.unusual === null) {
      throw new Refused("TPL_SCHEMA", "$.trigger.unusual");
    }
    if (reach === "caller" && trigger.creator === "any") {
      if (trigger.unusual !== null) throw new Refused("TPL_FIELD", "$.trigger.unusual");
      if (trigger.clause === null) throw new Refused("TPL_CLAUSE", "$.trigger.clause");
    }
    const ceilings = readCeilings(top.ceilings, bind, reach);
    return {
      ok: true,
      template: Object.freeze({ id: top.id, version, title, sentence, trigger, bind, ceilings, reach }),
    };
  } catch (e) {
    if (e instanceof Refused) return { ok: false, code: e.code, at: e.at };
    return { ok: false, code: "TPL_SCHEMA", at: "$" };
  }
}

// These exact composition and parser changes add only manual plans (listener TLS policy, EC2 host isolation
// and ECS task isolation). Keep installed template references for those code digests. The registry still pins
// the complete source digest, and any other digest uses its own identity.
const MANUAL_PLAN_CODES = new Set([
  "3ddf3c662452855d4465777fc4586d476defaf7735eea1dff0715166aee4a5c0",
  "1d72880c624fd883e8052e3dcd6e0e19fdfb9c7ca9621ff3c525e0daec58f04c",
  "9e380639bf0ebe629a76ee6bbcd0d7ecfea06880b643faee236cf62a5837fdc7",
]);
const STANDING_CODE_BEFORE_LISTENER = "c646788e4d1bef61ab7563b0a64cfe2174b0c58dc21ac7996bbfcf1fe7923941";
// v0.1.1 keeps the reviewed meaning of every standing order signed on v0.1.0, so its exact code keeps those references.
const V010_STANDING_CODE = "22d40de793d361b9e27f1bd40d35d28e135261e7b5e77a1a774a6b91defc21fc";
const V011_SAME_MEANING_AS_V010 = new Set(["c6ae1d8c4fd87ef8ba8a754056a223840b348dd84bc1f639c6d85ca11dbb32ee"]);

/** Hash the canonical template and its standing-order code identity. The raw code digest is pinned separately. */
export function templateDigest(json: unknown, code_sha256: string = TEMPLATE_CODE_SHA256): string | null {
  const identity = MANUAL_PLAN_CODES.has(code_sha256)
    ? STANDING_CODE_BEFORE_LISTENER
    : V011_SAME_MEANING_AS_V010.has(code_sha256)
      ? V010_STANDING_CODE
      : code_sha256;
  const c = tryCanon({ code_sha256: identity, template: json } as never);
  return c.ok ? createHash("sha256").update(c.text, "utf8").digest("hex") : null;
}

// ---- the registry the release carries ----------------------------------------------------------------------------

/** Read every bundled template once: a template that does not read, or is not its pin, is listed with why. */
export function loadRegistry(
  bundled: readonly { readonly file: string; readonly json: unknown; readonly sha256: string }[],
  code_sha256: string = TEMPLATE_CODE_SHA256,
): readonly RegistryEntry[] {
  const out: RegistryEntry[] = bundled.map((b) => {
    const r = readTemplate(b.json);
    if (!r.ok) return { ok: false, file: b.file, why: "unreadable", code: r.code, at: r.at };
    // The file is named by the template's id, so an order's id finds its file even when the file does not read.
    if (b.file !== `${r.template.id}.json`) {
      return { ok: false, file: b.file, why: "unreadable", code: "TPL_SCHEMA", at: "$.id" };
    }
    if (templateDigest(b.json, code_sha256) !== b.sha256)
      return { ok: false, file: b.file, why: "digest_differs", code: null, at: null };
    return { ok: true, file: b.file, sha256: b.sha256, template: r.template };
  });
  // Two bundled templates with one id and version name neither.
  const named = (e: RegistryEntry): string | null => (e.ok ? `${e.template.id}@${e.template.version}` : null);
  const all = out.map(named);
  return Object.freeze(
    out.map((e): RegistryEntry => {
      const n = named(e);
      return n !== null && all.indexOf(n) !== all.lastIndexOf(n)
        ? { ok: false, file: e.file, why: "duplicate", code: null, at: null }
        : e;
    }),
  );
}

/**
 * The registry the release carries (src/standing/registry.gen.json): the code digest, and every bundled template, read,
 * with its digest. A template that does not read is a build error.
 */
export function generatedRegistry(root: string = ROOT): {
  readonly code_sha256: string;
  readonly templates: readonly { readonly file: string; readonly sha256: string; readonly template: Template }[];
} {
  const code_sha256 = templateCodeDigest(root);
  const bundled = bundledSources(root).map((b) => ({ ...b, sha256: templateDigest(b.json, code_sha256) ?? "" }));
  const templates = loadRegistry(bundled, code_sha256).map((e) => {
    if (!e.ok) throw new Error(`template ${e.file} does not read (${e.why} ${e.code ?? ""} ${e.at ?? ""})`);
    return { file: e.file, sha256: e.sha256, template: e.template };
  });
  return { code_sha256, templates };
}

/** The release's listing (standing-templates.json): every bundled template's id, version and digest, in file order. */
export function templateListing(registry: readonly RegistryEntry[] = TEMPLATE_REGISTRY): {
  readonly templates: readonly TemplateRef[];
} {
  const bad = registry.find((e) => !e.ok);
  if (bad !== undefined) throw new Error(`template ${bad.file} does not read`);
  return {
    templates: registry.flatMap((e) =>
      e.ok ? [{ id: e.template.id, version: e.template.version, sha256: e.sha256 }] : [],
    ),
  };
}
