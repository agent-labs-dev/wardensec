// Managed standing-order templates: their shape and the registry the signed release carries.
//
// A template is one JSON file under src/standing/templates/, read strictly at build time (src/standing/
// template-reader.ts) into src/standing/registry.gen.json, which the verifier's zip carries; a test holds that file
// equal to a fresh reading. Each template's digest covers its canonical JSON and the digest of the verifier code that
// gives it its meaning (the clauses, binders, target derivation, freshness gate, creator rule, predicate and
// evaluator). A signed `managed` order names a template by id, version and that digest: the verifier fires it only when
// its own bundled template has that exact digest, so neither the template nor its code changes under a signature
// (`resolveTemplate`). The release lists the same digests as standing-templates.json.

import registry from "../../standing/registry.gen.json" with { type: "json" };
import type { ClauseName } from "./clauses.js";
import type { Wdp1 } from "./predicate.js";
import type { TemplateAction, TemplateBinder } from "./template-binders.js";

export interface TemplateEvent {
  readonly source: string;
  readonly name: string;
}

/** The call kinds a caller template's history question asks about. */
export const CALL_KINDS = Object.freeze(["grant", "door"] as const);
export type CallKind = (typeof CALL_KINDS)[number];
/** The signals a caller template may count beside its history (src/rules/clauses/creator.ts reads them the same way). */
export const UNUSUAL_SIGNALS = Object.freeze(["new_network", "human_without_mfa", "first_creation_30d"] as const);
export type UnusualSignal = (typeof UNUSUAL_SIGNALS)[number];

export interface Template {
  readonly id: string;
  readonly version: number;
  readonly title: string;
  readonly sentence: string;
  readonly trigger: {
    readonly events: readonly TemplateEvent[];
    readonly where: Wdp1 | null;
    readonly clause: ClauseName | null;
    readonly burst: { readonly count: number; readonly window_s: number } | null;
    readonly creator: "unusual" | "any";
    readonly unusual: {
      readonly history: CallKind;
      readonly signals: readonly UnusualSignal[];
      readonly min: number;
    } | null;
  };
  readonly bind: {
    readonly targets: readonly { readonly binder: TemplateBinder; readonly action: TemplateAction }[];
    readonly origin_max: "never" | "listed";
    /** The freshness window of a name-reading binder, in seconds; null when no binder reads a name. */
    readonly fresh_s: number | null;
  };
  readonly ceilings: {
    readonly per_hour: number;
    readonly per_activation: number;
    readonly live: number;
    readonly box_s: number;
    readonly rehearsal_min_s: number;
    readonly class_min: "standard" | "critical";
  };
  /** `caller` when any binder reaches the caller (BINDER_REACH); `offspring` when every target is new. */
  readonly reach: "offspring" | "caller";
}

export type RegistryEntry =
  | { readonly ok: true; readonly file: string; readonly sha256: string; readonly template: Template }
  | {
      readonly ok: false;
      readonly file: string;
      readonly why: "unreadable" | "digest_differs" | "duplicate";
      readonly code: string | null;
      readonly at: string | null;
    };

function frozen<T>(v: T): T {
  if (typeof v === "object" && v !== null) for (const x of Object.values(v)) frozen(x);
  return Object.freeze(v);
}

/** The digest of the verifier code every bundled template's digest covers. */
export const TEMPLATE_CODE_SHA256: string = registry.code_sha256;

/** The bundled templates, read at build time, each with the digest an order signs. */
export const TEMPLATE_REGISTRY: readonly RegistryEntry[] = frozen(
  registry.templates.map((e) => ({
    ok: true as const,
    file: e.file,
    sha256: e.sha256,
    template: e.template as Template,
  })),
);

/** What a signed order names: the template's id, version and digest. */
export const usesEventHistory = (t: Template) => t.reach === "offspring" && t.trigger.creator === "unusual";

export interface TemplateRef {
  readonly id: string;
  readonly version: number;
  readonly sha256: string;
}

/**
 * Why an order's template cannot fire: the release carries no template of that id (`template_unknown`), the bundled
 * one of that id is another version or digest (`template_changed`: held, paged, until a person signs the new one), or
 * it does not read (`template_unreadable`).
 */
export type TemplateResolve =
  | { readonly ok: true; readonly template: Template }
  | { readonly ok: false; readonly why: "template_unknown" | "template_changed" | "template_unreadable" };

/** The bundled template an order may fire on: the exact id, version and digest it was signed against. */
export function resolveTemplate(
  ref: TemplateRef,
  registry: readonly RegistryEntry[] = TEMPLATE_REGISTRY,
): TemplateResolve {
  const exact = registry.find((e) => e.ok && e.template.id === ref.id && e.template.version === ref.version);
  if (exact?.ok === true)
    return exact.sha256 === ref.sha256
      ? { ok: true, template: exact.template }
      : { ok: false, why: "template_changed" };
  if (registry.some((e) => e.ok && e.template.id === ref.id)) return { ok: false, why: "template_changed" };
  // An unreadable bundled file may be the one this order names; the order is told it does not read.
  if (registry.some((e) => !e.ok && e.file === `${ref.id}.json`)) return { ok: false, why: "template_unreadable" };
  return { ok: false, why: "template_unknown" };
}
