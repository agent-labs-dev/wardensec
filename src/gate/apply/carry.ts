import { createHash } from "node:crypto";
import type { InstallParamValue } from "../../authority/kernel/fold.js";
import {
  EMPTY_VALUE_SHA256,
  isAdminSwitch,
  isGenesisSeal,
  TIME_BOXED_PARAMS,
} from "../../authority/kernel/kinds/install-params.js";
import type { GateStack } from "../api.js";
import type { DeriveResult } from "./params.js";

// The signed state a post-genesis plan carries forward. At genesis setup snapshots every
// parameter of every Warden stack, keeper and derived alike, into the record the keeper signs; an `install.params`
// record changes a keeper parameter after that. The gate's own fold holds the result: one value hash per stack and
// parameter, with its clear form where the signing record carried one that hashes to it (`install_records.params`). A
// plan sets only what a signed record (or a signed setting's derivation) changes; every other parameter is carried
// forward from this state, never re-derived from estate reads. A live value that is not the signed one is drift: the
// bell reports it, and the plan sets the signed value again.
//
// A carried value is the clear form of the signed hash and nothing else: the fold's clear form, the live value, or
// the template's default, whichever hashes to it. When none does, the parameter is `not read` and the plan refuses:
// the gate never invents a value. Time-boxed parameters are the sweep's (their revert is not drift); an administrator's
// switch is never carried. Nothing here reads the network or a clock.

export interface SignedValue {
  readonly value_sha256: string;
  /** The clear form the signing record carried, or null. */
  readonly shown: string | null;
}

const sha256 = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");

/**
 * One stack's signed state from the fold's `install_records.params`, without the administrator's switches. The hub's
 * GenesisCommitment is genesis's own `commitment` when the caller passes it, never the snapshot's.
 */
export function signedState(
  params: readonly InstallParamValue[],
  stack: GateStack,
  commitment: string | null = null,
): ReadonlyMap<string, SignedValue> {
  const out = new Map<string, SignedValue>();
  for (const p of params) {
    if (p.stack !== stack || isAdminSwitch(stack, p.name)) continue;
    out.set(p.name, { value_sha256: p.value_sha256, shown: p.shown });
  }
  if (stack === "hub" && commitment !== null) {
    out.set("GenesisCommitment", { value_sha256: sha256(commitment), shown: commitment });
  }
  return out;
}

/** A signed value's clear form: "" for the empty hash (its only preimage), else whichever candidate hashes to it. */
export function clearForm(signed: SignedValue, live: string | undefined, dflt: string | null): string | null {
  if (signed.value_sha256 === EMPTY_VALUE_SHA256) return "";
  for (const v of [signed.shown, live ?? null, dflt]) if (v !== null && sha256(v) === signed.value_sha256) return v;
  return null;
}

/** A derived parameter, carried forward: what planParams' `derive` answers for it after genesis. */
export function carriedDerive(
  state: ReadonlyMap<string, SignedValue>,
  live: Readonly<Record<string, string>> | null,
  defaults: ReadonlyMap<string, string | null>,
): (name: string) => DeriveResult {
  return (name) => {
    const s = state.get(name);
    if (s === undefined)
      return { ok: false, notRead: "not read: no signed value (the first signature's snapshot does not carry it)" };
    const v = clearForm(s, live?.[name], defaults.get(name) ?? null);
    return v === null ? { ok: false, notRead: "not read: the clear form of its signed value" } : { ok: true, value: v };
  };
}

/**
 * The parameters whose live value is not the signed one, by name, sorted: the drift the bell reports and overwrites.
 * `skip` holds the parameters the caller sets itself this run (a signed setting's derivation); time-boxed parameters
 * are left to the sweep. A parameter the stack does not hold is not drift: a new one is the adoption's.
 */
export function carriedDrift(
  state: ReadonlyMap<string, SignedValue>,
  live: Readonly<Record<string, string>>,
  stack: GateStack,
  skip: ReadonlySet<string> = new Set(),
): string[] {
  return differing(
    state,
    live,
    (name) => !skip.has(name) && !TIME_BOXED_PARAMS.includes(name) && !isGenesisSeal(stack, name),
  );
}

/** The genesis seals whose live value is not the signed one: GATE_SEAL_DRIFT, never planned back. */
export function sealDrift(
  state: ReadonlyMap<string, SignedValue>,
  live: Readonly<Record<string, string>>,
  stack: GateStack,
): string[] {
  return differing(state, live, (name) => isGenesisSeal(stack, name));
}

function differing(
  state: ReadonlyMap<string, SignedValue>,
  live: Readonly<Record<string, string>>,
  judged: (name: string) => boolean,
): string[] {
  const out: string[] = [];
  for (const [name, s] of state) {
    const now = live[name];
    if (judged(name) && now !== undefined && sha256(now) !== s.value_sha256) out.push(name);
  }
  return out.sort();
}

/**
 * The keeper values a plan restores: each keeper parameter the request does not set, whose live value is not the
 * signed one and whose signed clear form is known, at that clear form. Time-boxed parameters are the sweep's.
 */
export function keeperRestores(
  state: ReadonlyMap<string, SignedValue>,
  live: Readonly<Record<string, string>> | null,
  stack: GateStack,
  isKeeper: (name: string) => boolean,
  requested: Readonly<Record<string, string>>,
  defaults: ReadonlyMap<string, string | null>,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (live === null) return out;
  for (const name of carriedDrift(state, live, stack, new Set(Object.keys(requested)))) {
    if (!isKeeper(name)) continue;
    const s = state.get(name) as SignedValue;
    const v = clearForm(s, undefined, defaults.get(name) ?? null);
    if (v !== null) out[name] = v;
  }
  return out;
}
