import { createHash } from "node:crypto";
import {
  GENESIS_SEALS,
  isAdminSwitch,
  isGenesisSeal,
  type ParamEffect,
  type ParamEntry,
  type ParamsManifest,
} from "../../authority/kernel/kinds/install-params.js";
import { ADMISSION_DEFAULTS, admissionParameter } from "../../install/cidr-patterns.js";
import { SILENCE_COUNTS_FROM } from "../../install/contract.js";
import { resolveParam, type ValueEnv } from "../../install/param-sources.js";
import { keepsWatcherZones, supportsParameterValue } from "../../install/parameter-changes.js";
import { REGIONAL_AUDIT_TEMPLATE } from "../../install/regional-audit.js";
import { isSignedModelParameter, unavailableModelParameter } from "../../model/scanner-route.js";
import type { Json } from "../../release/canon.js";
import { GATE_STACK_NAMES, type GateIssue, type GateStack } from "../api.js";
import { ssmValueRefusals } from "./shape.js";

// Parameters. Every parameter of the target template is classed by the
// ADOPTED release's signed params.json when both releases have the file, so a release cannot reclass its own widening
// parameter as `derived`. A parameter new in the target (absent from the adopted release's entry for the template) is
// `keeper` with effect `widens` until the target is effectively adopted (GATE_PARAM_NEW, which consent turns into
// `needs: adoption.effective`). A template parameter the target's params.json does not class is GATE_PARAM_UNCLASSED.
// Before genesis the target's own file is used, as the stated first-use window.
//
// - `derived`: the gate computes the value from its own reads (src/install/values.ts) and ignores any caller value.
//   A read that fails is `not read: <what>` and refuses the plan; there is no default.
// - `keeper`: the value is the request's, else the live stack's, else the template's default; it must equal the newest
//   effective signed value for that stack and parameter (an `install.params` record or genesis's snapshot). A value
//   that differs is `proposed`: the plan needs `install.params` and is not executable (GATE_PARAM_UNSIGNED) until a
//   record binding exactly that value hash is effective. Before genesis a keeper value is `pre_genesis`.
// - an administrator's switch (the kernel's list): after genesis the plan keeps the live value, read like a derived
//   one, and refuses a request that would move it. No record can sign it, so nothing a plan holds could bind it.
//
// Nothing here reads the network or a clock. A detail is the gate's own words: parameter names come from the verified
// template (CloudFormation's grammar) and values appear only as hashes, never as the caller's text (Principle 10).

// GateStack and GateIssue live in ../api.ts (a leaf the setup tree may reach); re-exported here for the gate.
export type { GateIssue, GateStack };

export type DeriveResult =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly notRead: string };

export { administratorNetworkFacts } from "../../install/approved-network.js";

export interface ParamsInput {
  readonly stack: GateStack;
  /** The target template, parsed by the strict subset. */
  readonly template: Json;
  /** The target release's params.json, or null when the gate could not read it. */
  readonly target: ParamsManifest | null;
  /** The newest effectively adopted release's params.json; null before genesis or when not read. */
  readonly adopted: ParamsManifest | null;
  /** The target is itself effectively adopted: its own classes hold. */
  readonly targetAdopted: boolean;
  /** `pre_genesis` takes keeper values on the installer's authority. */
  readonly mode: "pre_genesis" | "signed";
  /** The request's keeper choices (already shape-checked by the gate's request parser). */
  readonly requested: Readonly<Record<string, string>>;
  /** The live stack's parameter values, or null when the stack does not exist. */
  readonly live: Readonly<Record<string, string>> | null;
  /** One derived value from the gate's own reads. */
  readonly derive: (name: string) => DeriveResult;
  /** The value hash the ledger signed last for this stack's parameter, or null when none. */
  readonly signed: (name: string) => string | null;
  /**
   * before genesis, inside the gate's bootstrap window, a derived value too is the installer's (the request's, else
   * the live stack's) and is marked `pre_genesis`: genesis's snapshot is what later binds it. Only with `mode:
   * "pre_genesis"`.
   */
  readonly derivedFromRequest?: boolean;
}

export type ParamStatus = "derived" | "signed" | "pre_genesis" | "proposed";

export interface ParamLine {
  readonly name: string;
  readonly class: "derived" | "keeper";
  readonly effect: ParamEffect;
  /** New in the target and not yet effectively adopted (GATE_PARAM_NEW). */
  readonly new: boolean;
  readonly status: ParamStatus;
  readonly value_sha256: string;
  /** The clear value only when the classing params.json marks the parameter public. */
  readonly shown: string | null;
}

export type ParamsPlan =
  | {
      readonly ok: true;
      /** The change set's parameters, by name. */
      readonly values: readonly { readonly name: string; readonly value: string }[];
      readonly lines: readonly ParamLine[];
      /** GATE_PARAM_NEW parameters, by name. */
      readonly new_params: readonly string[];
      readonly needs: readonly "install.params"[];
      /** Why the plan is not executable yet; empty when it is, as far as parameters go. */
      readonly blockers: readonly GateIssue[];
    }
  | { readonly ok: false; readonly refusals: readonly GateIssue[] };

/** Keeper parameters that never fall back to a template default and must match a shape (hand-off). */
const NO_DEFAULT: Readonly<Record<string, { readonly shape: RegExp; readonly what: string }>> = Object.freeze({
  GenesisCommitment: { shape: /^[0-9a-f]{64}$/, what: "the operator's setup code commitment" },
});
/** Keeper parameters whose value is fixed once genesis is signed, by stack: the kernel's list, refused, not proposed. */
export const FIXED_AFTER_GENESIS = GENESIS_SEALS;

/** Whether a keeper value fails the shape the gate takes for its parameter; a parameter with no shape rule passes. */
export function keeperShapeRefused(name: string, value: string): boolean {
  const rule = NO_DEFAULT[name];
  return (
    (name === "ReconEnabled" && !supportsParameterValue("hub", name, value)) ||
    (rule !== undefined && !rule.shape.test(value))
  );
}

/** The value hash `install.params` binds: SHA-256 of the UTF-8 value, lower-case hex. */
export function valueSha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

/** The released template a stack runs. */
export function templateFile(stack: GateStack): string {
  return stack === "memberAudit" ? REGIONAL_AUDIT_TEMPLATE : `${GATE_STACK_NAMES[stack]}.yaml`;
}

type JsonObject = { readonly [k: string]: Json };
const isObject = (v: Json | undefined): v is JsonObject => typeof v === "object" && v !== null && !Array.isArray(v);
const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** The template's parameters with their defaults (a scalar default as CloudFormation would pass it), or null. */
function templateParams(template: Json): ReadonlyMap<string, string | null> | null {
  if (!isObject(template)) return null;
  const p = template.Parameters;
  if (p === undefined) return new Map();
  if (!isObject(p)) return null;
  const out = new Map<string, string | null>();
  for (const [name, spec] of Object.entries(p)) {
    if (!isObject(spec)) return null;
    const d = spec.Default;
    out.set(name, typeof d === "string" ? d : typeof d === "number" || typeof d === "boolean" ? String(d) : null);
  }
  return out;
}

const refuse = (refusals: GateIssue[]): ParamsPlan => ({ ok: false, refusals });

export function bootstrapSilenceCountsFrom(
  live: Readonly<Record<string, string>> | null,
  held: string | undefined,
  createdMs: number,
): string {
  return live === null ? (held ?? String(Math.floor(createdMs / 1000))) : (live[SILENCE_COUNTS_FROM] ?? "0");
}

/** Parameters for one stack plan: the change set's values, the card's lines, and what the plan still needs. */
export function planParams(i: ParamsInput): ParamsPlan {
  const file = templateFile(i.stack);
  const declared = templateParams(i.template);
  if (declared === null)
    return refuse([{ code: "GATE_TEMPLATE_SHAPE", detail: "the template's Parameters is not a map" }]);
  for (const name of Object.keys(i.requested)) {
    if (!declared.has(name)) {
      return refuse([
        { code: "GATE_REQUEST_INVALID", detail: "the request names a parameter the template does not declare" },
      ]);
    }
  }
  if (i.target === null)
    return refuse([{ code: "GATE_PARAM_NOT_READ", detail: "not read: the target release's params.json" }]);
  const preGenesis = i.mode === "pre_genesis";
  // After genesis the adopted file classes; once the target itself is effectively adopted, it is the adopted file.
  const classing = preGenesis || i.targetAdopted ? i.target : i.adopted;
  if (classing === null)
    return refuse([{ code: "GATE_PARAM_NOT_READ", detail: "not read: the adopted release's params.json" }]);
  const targetEntries = i.target.templates.get(file);
  const classingEntries = classing.templates.get(file);

  const refusals: GateIssue[] = [];
  const blockers: GateIssue[] = [];
  const values: { name: string; value: string }[] = [];
  const lines: ParamLine[] = [];
  const newParams: string[] = [];

  if (!preGenesis && i.stack === "edge") {
    for (const [name, legacy] of Object.entries(ADMISSION_DEFAULTS)) {
      const signed = i.signed(name);
      const introduced = i.live?.[name] !== undefined || i.adopted?.templates.get(file)?.has(name) === true;
      if (introduced && !declared.has(name) && signed !== null && signed !== valueSha256(legacy))
        return refuse([
          { code: "GATE_PARAM_UNSIGNED", detail: `${name}: the target would drop the signed admission restriction` },
        ]);
    }
  }

  for (const [name, dflt] of [...declared].sort(([a], [b]) => byteOrder(a, b))) {
    const own = targetEntries?.get(name);
    if (own === undefined) {
      refusals.push({
        code: "GATE_PARAM_UNCLASSED",
        detail: `${name} is not classed by the target's params.json for ${file}`,
      });
      continue;
    }
    const held = classingEntries?.get(name);
    const isNew = held === undefined;
    const entry: ParamEntry = isNew ? { class: "keeper", effect: "widens", public: own.public } : held;

    if (isSignedModelParameter(i.stack, name)) {
      const got = i.derive(name);
      const value = preGenesis || isNew ? (dflt ?? "") : got.ok ? got.value : (dflt ?? "");
      const requested = i.requested[name];
      if (own.class !== "derived" || (requested !== undefined && requested !== "" && requested !== value)) {
        refusals.push({
          code: "GATE_PARAM_UNSIGNED",
          detail: `${name}: the signed model choice determines this value`,
        });
        continue;
      }
      const revisionName = name.replace(/(?:Role|DirectArn|EndpointBackingArns|BackingArns|GlobalArn)$/, "Revision");
      if (!preGenesis && !isNew && !got.ok && i.live?.[revisionName]) {
        refusals.push({ code: "GATE_PARAM_NOT_READ", detail: `${name}: ${got.notRead}` });
        continue;
      }
      values.push({ name, value });
      lines.push(line(name, own, isNew, "derived", value));
      continue;
    }

    if (unavailableModelParameter(i.stack, name)) {
      if (entry.class !== "derived" || i.requested[name]) {
        refusals.push({
          code: "GATE_PARAM_TRANSITION",
          detail: `${name}: shared model grants are retired. Use signed investigation lanes.`,
        });
        continue;
      }
      values.push({ name, value: "" });
      lines.push(line(name, entry, isNew, "derived", ""));
      continue;
    }

    if (
      preGenesis &&
      i.stack === "hubGlobal" &&
      name === "EdgeZoneIds" &&
      i.requested[name] !== undefined &&
      ((i.live !== null && i.live[name] === undefined) || !keepsWatcherZones(i.live?.[name] ?? "", i.requested[name]))
    ) {
      refusals.push({
        code: "GATE_PLAN_STALE",
        detail: "EdgeZoneIds no longer preserves the live watcher zones. Read the global watchers and resume setup.",
      });
      continue;
    }

    if (preGenesis && i.stack === "hub" && name === "ReconEnabled") {
      if (i.requested[name] !== undefined && i.requested[name] !== "no") {
        refusals.push({
          code: "GATE_PARAM_UNSIGNED",
          detail: "Hub management reads require a signed opt-in after founding",
        });
        continue;
      }
      values.push({ name, value: "no" });
      lines.push(line(name, entry, isNew, "pre_genesis", "no"));
      continue;
    }

    if (entry.class === "derived" && preGenesis && i.derivedFromRequest === true) {
      const value = i.requested[name] ?? i.live?.[name];
      if (value === undefined) {
        refusals.push({ code: "GATE_PARAM_NOT_READ", detail: `${name}: not read: no value requested or live` });
        continue;
      }
      values.push({ name, value });
      lines.push(line(name, entry, false, "pre_genesis", value));
      continue;
    }
    if (entry.class === "derived") {
      const got = i.derive(name);
      if (!got.ok) {
        refusals.push({ code: "GATE_PARAM_NOT_READ", detail: `${name}: ${got.notRead}` });
        continue;
      }
      values.push({ name, value: got.value });
      lines.push(line(name, entry, false, "derived", got.value));
      continue;
    }

    // Ordinary release plans carry the live switch value. The independent applier handles standalone switch warrants.
    if (!preGenesis && isAdminSwitch(i.stack, name)) {
      const kept = i.live?.[name] ?? dflt;
      const asked = i.requested[name];
      if (kept === null) {
        refusals.push({ code: "GATE_PARAM_NOT_READ", detail: `${name}: not read: no live or default value` });
        continue;
      }
      if (asked !== undefined && asked !== kept) {
        refusals.push({
          code: "GATE_REQUEST_INVALID",
          detail: `${name} requires a standalone signed switch`,
        });
        continue;
      }
      values.push({ name, value: kept });
      lines.push(line(name, entry, isNew, "derived", kept));
      continue;
    }

    const rule = NO_DEFAULT[name];
    const signedRecon = !preGenesis && name === "ReconEnabled";
    const heldRecon = signedRecon ? i.signed(name) : null;
    // A rollback can remove this optional parameter. Recover its signed binary value when the template returns.
    const reconDefault = signedRecon
      ? heldRecon === null || heldRecon === valueSha256("no")
        ? "no"
        : heldRecon === valueSha256("yes")
          ? "yes"
          : null
      : null;
    const value =
      i.requested[name] ??
      (signedRecon ? reconDefault : (i.live?.[name] ?? (rule === undefined ? dflt : null))) ??
      null;
    if (value === null) {
      refusals.push({
        code: "GATE_PARAM_NOT_READ",
        detail: `${name}: not read: ${rule?.what ?? "no value requested, live or defaulted"}`,
      });
      continue;
    }
    if (keeperShapeRefused(name, value)) {
      refusals.push({ code: "GATE_REQUEST_INVALID", detail: `${name} is not of the shape the install service takes` });
      continue;
    }
    const hash = valueSha256(value);
    let status: ParamStatus;
    const signed = preGenesis ? null : i.signed(name);
    const legacyAdmission =
      !preGenesis &&
      i.stack === "edge" &&
      i.live !== null &&
      signed === null &&
      i.signed("FirstOperatorEmail") !== null &&
      admissionParameter(name) &&
      dflt === ADMISSION_DEFAULTS[name] &&
      value === dflt &&
      (i.live[name] === undefined || i.live[name] === dflt);
    if (preGenesis) status = "pre_genesis";
    else if (legacyAdmission) status = "derived";
    else if (signed === hash || (signedRecon && heldRecon === null && value === "no" && dflt === "no"))
      status = "signed";
    else {
      if (isGenesisSeal(i.stack, name)) {
        refusals.push({ code: "GATE_PARAM_UNSIGNED", detail: `${name} does not change after the first signature` });
        continue;
      }
      status = "proposed";
      blockers.push({
        code: "GATE_PARAM_UNSIGNED",
        detail: `${name}: value ${hash} is not the signed ${signed ?? "(none)"}; an install.params record must bind it`,
      });
    }
    if (isNew && !preGenesis) newParams.push(name);
    values.push({ name, value });
    lines.push(line(name, entry, isNew && !preGenesis, status, value));
  }

  // A planned value overrides an SSM-typed parameter's default: it too must be a public path.
  refusals.push(...ssmValueRefusals(i.template, values));
  if (refusals.length > 0) return refuse(refusals);
  return {
    ok: true,
    values,
    lines,
    new_params: newParams,
    needs: blockers.length > 0 ? ["install.params"] : [],
    blockers,
  };
}

function line(name: string, e: ParamEntry, isNew: boolean, status: ParamStatus, value: string): ParamLine {
  return Object.freeze({
    name,
    class: e.class,
    effect: e.effect,
    new: isNew,
    status,
    value_sha256: valueSha256(value),
    shown: e.public ? value : null,
  });
}

/**
 * The gate's own derivation of one template parameter (src/install/values.ts `resolveParam`), as the string
 * CloudFormation takes: a list joins with commas. Anything else, or a value that fails its schema, is not read.
 */
export function deriveParam(env: ValueEnv): (name: string) => DeriveResult {
  return (name) => {
    const got = resolveParam(name, env);
    if (!got.ok) return { ok: false, notRead: "refused" in got ? got.refused : got.notRead };
    const v = got.value;
    if (typeof v === "string") return { ok: true, value: v };
    if (typeof v === "number" || typeof v === "boolean") return { ok: true, value: String(v) };
    if (Array.isArray(v) && v.every((x) => typeof x === "string")) return { ok: true, value: v.join(",") };
    return { ok: false, notRead: "not read: a value CloudFormation cannot take" };
  };
}
