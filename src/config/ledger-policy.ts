// Detection policy from the kernel (.1, 3.9; NON-GOALS): the policy keys of PolicyFile and Allowlists are
// signed records, not files.

import canonicalize from "canonicalize";
import { fromLastModified } from "../authority/kernel/clock.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { POLICY_DEFAULTS, POLICY_KEY_TABLE, POLICY_KEYS } from "../authority/kernel/policykeys.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { meetTrust, ownTrust, resolveTrust } from "../authority/kernel/trust.js";
import type { PolicyView } from "../authority/project.js";
import { type Allowlists, AllowlistsFile, type LoadedConfig, PolicyFile } from "../model/config.js";
import { sha256Hex } from "../model/primitives.js";
import { type KernelExceptions, kernelExceptions } from "../policy/effective.js";

// load.ts documentHash, which imports this module.
function documentHash(doc: unknown): string {
  return sha256Hex(canonicalize(doc) ?? "null");
}

/** The kernel's assurance and staged model choices have no scanner policy shape. */
const KERNEL_ONLY = /^(?:assurance\.|agents\.model_target$)/;
const ALLOWLIST_PREFIX = "allowlists.";

/** The policy keys the scanner reads, in table order. */
export const SCANNER_POLICY_KEYS: readonly string[] = Object.freeze(POLICY_KEYS.filter((k) => !KERNEL_ONLY.test(k)));
const SCANNER_KEY_SET: ReadonlySet<string> = new Set(SCANNER_POLICY_KEYS);

export interface PolicyProjection {
  readonly policy: PolicyFile;
  readonly allowlists: Allowlists;
  /** Keys whose ledger value the loader's schemas refused, each held at its default for this run. Sorted. */
  readonly refused: readonly string[];
}

// The value a key holds, as the scanner reads it: ratios are signed in permille so a record carries no float.
function scannerValue(key: string, v: Json): unknown {
  return POLICY_KEY_TABLE[key]?.encoding === "permille" ? (v as number) / 1000 : v;
}

function setAt(target: Record<string, unknown>, path: readonly string[], value: unknown): void {
  let o = target;
  for (const p of path.slice(0, -1)) {
    if (o[p] === undefined) o[p] = {};
    o = o[p] as Record<string, unknown>;
  }
  o[path.at(-1) as string] = value;
}

type Parsed =
  | { readonly ok: true; readonly policy: PolicyFile; readonly allowlists: Allowlists }
  | { readonly ok: false; readonly keys: readonly string[]; readonly unmapped: boolean };

// The key an issue path names: `allowlists.<name>` for the allowlists document, `<area>.<leaf>` or `<area>` otherwise.
function keyOfIssue(doc: "policy" | "allowlists", path: readonly PropertyKey[]): string | null {
  const parts = path.map(String);
  const candidates =
    doc === "allowlists" ? [`${ALLOWLIST_PREFIX}${parts[1] ?? ""}`] : [parts.slice(0, 2).join("."), parts[0] ?? ""];
  return candidates.find((c) => SCANNER_KEY_SET.has(c)) ?? null;
}

function parse(values: Readonly<Record<string, Json>>): Parsed {
  const policy: Record<string, unknown> = {};
  const allow: Record<string, unknown> = {};
  for (const key of SCANNER_POLICY_KEYS) {
    const v = scannerValue(key, values[key] as Json);
    if (key.startsWith(ALLOWLIST_PREFIX)) setAt(allow, [key.slice(ALLOWLIST_PREFIX.length)], v);
    else setAt(policy, key.split("."), v);
  }
  const p = PolicyFile.safeParse(policy);
  const a = AllowlistsFile.safeParse({ allowlists: allow });
  if (p.success && a.success) return { ok: true, policy: p.data, allowlists: a.data.allowlists };
  const keys = new Set<string>();
  let unmapped = false;
  for (const [doc, r] of [
    ["policy", p],
    ["allowlists", a],
  ] as const) {
    if (r.success) continue;
    for (const issue of r.error.issues) {
      const k = keyOfIssue(doc, issue.path);
      if (k === null) unmapped = true;
      else keys.add(k);
    }
  }
  return { ok: false, keys: [...keys], unmapped };
}

/** Projects key values onto PolicyFile and Allowlists. */
export function projectPolicy(
  values: Readonly<Record<string, Json>>,
  defaults: Readonly<Record<string, Json>> = POLICY_DEFAULTS,
): PolicyProjection {
  const fallback = (key: string): Json => (Object.hasOwn(defaults, key) ? defaults[key] : POLICY_DEFAULTS[key]) as Json;
  const chosen: Record<string, Json> = {};
  for (const key of SCANNER_POLICY_KEYS)
    chosen[key] = Object.hasOwn(values, key) ? (values[key] as Json) : fallback(key);
  const refused = new Set<string>();
  // Each pass resets at least one key to its default, so this ends within one pass per key.
  for (let pass = 0; pass <= SCANNER_POLICY_KEYS.length; pass += 1) {
    const r = parse(chosen);
    if (r.ok) {
      return Object.freeze({ policy: r.policy, allowlists: r.allowlists, refused: Object.freeze([...refused].sort()) });
    }
    const fresh = r.keys.filter((k) => !refused.has(k));
    if (r.unmapped || fresh.length === 0) break;
    for (const k of fresh) {
      chosen[k] = fallback(k);
      refused.add(k);
    }
  }
  // Nothing narrower held: every key at the kernel's own default, and every key a value was given for is refused.
  const last = parse(POLICY_DEFAULTS);
  if (!last.ok) throw new Error("kernel/data/defaults.json does not project onto PolicyFile and Allowlists");
  for (const key of SCANNER_POLICY_KEYS) if (Object.hasOwn(values, key)) refused.add(key);
  return Object.freeze({
    policy: last.policy,
    allowlists: last.allowlists,
    refused: Object.freeze([...refused].sort()),
  });
}

/** The policy every install starts from, and every run without a readable ledger applies: the kernel's defaults. */
export function kernelDefaultPolicy(): PolicyProjection {
  return projectPolicy({});
}

/**
 * The defaults in force for a fold: this release's own once its trust is the adopted one; until then, per key the
 * louder of the adopted release's and this one's.
 */
export function defaultsInForce(state: FoldState | null): Readonly<Record<string, Json>> {
  const adopted = state?.trust.adopted?.trust ?? null;
  if (state === null || state.trust.current || adopted === null) return POLICY_DEFAULTS;
  const own = ownTrust();
  const set = resolveTrust(adopted, own);
  if (set === null) return POLICY_DEFAULTS;
  return meetTrust(set, own)?.view.defaults ?? POLICY_DEFAULTS;
}

export interface LedgerPolicy extends PolicyProjection {
  /** The scanner keys the ledger set (a degraded or empty ledger sets none). */
  readonly values: Readonly<Record<string, Json>>;
  /** the signed suppressions and class acceptances in force (none for a degraded or empty ledger). */
  readonly exceptions?: KernelExceptions;
}

/** Detection's policy for one fold: its view's values over the defaults in force. */
export function ledgerPolicy(view: PolicyView, state: FoldState | null): LedgerPolicy {
  const values: Record<string, Json> = {};
  for (const [key, v] of Object.entries(view.values)) if (SCANNER_KEY_SET.has(key)) values[key] = v;
  // The fold already left out every exception that ended at its own late reading; a held one is dropped by the run.
  const exceptions =
    view.source === "ledger" && state !== null ? kernelExceptions(state, fromLastModified(0)) : undefined;
  return Object.freeze({
    ...projectPolicy(values, defaultsInForce(state)),
    values: Object.freeze(values),
    ...(exceptions === undefined ? {} : { exceptions }),
  });
}

/** The loaded configuration with detection's policy replaced by the ledger's. */
export function withLedgerPolicy(loaded: LoadedConfig, ledger: LedgerPolicy): LoadedConfig {
  const policyValues: Record<string, Json> = {};
  const allowValues: Record<string, Json> = {};
  for (const [key, v] of Object.entries(ledger.values)) {
    if (key.startsWith(ALLOWLIST_PREFIX)) allowValues[key] = v;
    else policyValues[key] = v;
  }
  const hashes = {
    ...loaded.hashes,
    ...(Object.keys(policyValues).length === 0
      ? {}
      : { config_hash: documentHash({ config_hash: loaded.hashes.config_hash, policy: policyValues }) }),
    ...(Object.keys(allowValues).length === 0 ? {} : { allowlists_hash: documentHash({ allowlists: allowValues }) }),
  };
  // the ledger's suppressions and class acceptances replace whatever the configuration held (the loader reads none).
  const x = ledger.exceptions;
  const held = x === undefined ? 0 : x.suppressions.length + x.classes.length;
  if (held > 0 && x !== undefined) {
    hashes.suppressions_hash = documentHash({
      suppressions: x.suppressions.map((e) => [e.id, e.expires]),
      classes: x.classes.map((e) => [e.id, e.expires]),
    });
  }
  return {
    ...loaded,
    policy: ledger.policy,
    allowlists: ledger.allowlists,
    suppressions: x === undefined ? loaded.suppressions : [...x.suppressions],
    class_acceptances: x === undefined ? (loaded.class_acceptances ?? []) : [...x.classes],
    hashes,
  };
}
