import { type Estate, estate, type Sentence, say } from "../console/model/cases.js";
import { CASE_PAGE_WORDS } from "../console/words/case-response.js";
import { admitValue } from "../fieldpolicy/finding-value.js";
import { type Actor, actorIdOf } from "../intel/actor.js";
import type { SentencePart } from "../intel/sentences.js";
import type { EvidenceStore } from "../intel/store.js";
import type { EventRecord } from "../model/event.js";
import type { KeyedHash } from "../model/primitives.js";
import type { SideTableEntry } from "../normalise/handles.js";

// How a case names the principals and calls it cites, from the side table's display names: one name per principal on
// every surface that draws a case, the account beside it rather than inside it, and a cited call by what it did.

export interface Names {
  /** `words` stand for a thing whose name a case may not show (run/decoy-names.ts). */
  expand(handle: string): (SideTableEntry & { readonly words?: string }) | undefined;
}

const MAX_ESTATE = 512;
// The mark on a name the side table cut short. ASCII: the console's fence shows any other character as its code point.
const CUT = "...";

/** What a principal is, in AWS's words, and the name a reader is shown for it. */
export interface PrincipalName {
  readonly kind: "session" | "role" | "user" | "federated" | "root" | "other";
  /** The estate name: a role session as `role/session`, as AWS's own console shows it; else the last name segment. */
  readonly name: string;
}

// arn:<partition>:<iam|sts>::<account>:<resource>, read from the display text (fence characters already mapped).
const IDENTITY_ARN = /^arn:[a-z-]{1,32}:(iam|sts)::[0-9]{12}:(.+)$/;

/**
 * A principal's display name as a reader is shown it. A role session is `role/session`; an IAM user, role or federated
 * user is its own name without the path; the root user is named in words. Anything else (a bare name a request carried,
 * a service) is shown as it is. A display cut short keeps its cut, marked.
 */
export function principalName(display: string, truncated = false): PrincipalName {
  const cut = (s: string): string => (truncated ? `${s}${CUT}` : s);
  const m = IDENTITY_ARN.exec(display);
  if (m === null) return { kind: "other", name: cut(display) };
  const resource = m[2] as string;
  if (resource === "root") return { kind: "root", name: "root" };
  const [type, ...rest] = resource.split("/");
  const last = rest[rest.length - 1] ?? "";
  if (m[1] === "sts" && type === "assumed-role" && rest.length >= 2) {
    return { kind: "session", name: cut(`${rest[0]}/${rest.slice(1).join("/")}`) };
  }
  if (m[1] === "sts" && type === "federated-user" && last !== "") return { kind: "federated", name: cut(last) };
  if (m[1] === "iam" && type === "user" && last !== "") return { kind: "user", name: cut(last) };
  if (m[1] === "iam" && type === "role" && last !== "") return { kind: "role", name: cut(last) };
  return { kind: "other", name: cut(display) };
}

const KIND_WORDS: Readonly<Record<PrincipalName["kind"], string>> = {
  session: "role session ",
  role: "role ",
  user: "IAM user ",
  federated: "federated user ",
  root: "",
  other: "",
};

const bounded = (value: string): Estate => estate(Array.from(value).slice(0, MAX_ESTATE).join(""));
const nameOf = (raw: string): Estate => bounded(admitValue(raw));

/** A handle as an estate name: a principal by its display name, anything else by its display text, else the handle. */
export function estateName(names: Names, ref: string): Estate {
  const e = names.expand(ref);
  if (e?.words !== undefined) return estate(e.words);
  const shown = e?.display.text;
  if (shown === undefined || shown.length === 0) return nameOf(ref);
  return nameOf(e?.kind === "principal" ? principalName(shown, e.display.truncated).name : shown);
}

// A resource ARN by its resource part (`detector/…`, `trail/…`); the partition, service, region and account are said
// elsewhere on the line.
const RESOURCE_ARN = /^arn:[a-z-]{1,32}:[a-z0-9-]{1,64}:[a-z0-9-]*:[0-9]*:(.+)$/;

function targetName(names: Names, e: EventRecord): Estate | undefined {
  const handle = e.resources[0]?.handle;
  if (handle === undefined) return undefined;
  const entry = names.expand(handle);
  if (entry?.words !== undefined) return estate(entry.words);
  const display = entry?.display;
  if (display === undefined || display.text.length === 0) return undefined;
  const part = RESOURCE_ARN.exec(display.text)?.[1] ?? display.text;
  // A display the side table cut short keeps its cut mark, so a cut id never reads as a whole one.
  return nameOf(display.truncated ? `${part}${CUT}` : part);
}

const EVENT_NAME = /^[A-Za-z0-9:._-]{1,96}$/;
export function caseName(raw: string, fallback: string): string {
  const admitted = admitValue(raw);
  return EVENT_NAME.test(admitted) ? admitted : fallback;
}
const eventName = (e: EventRecord) => caseName(e.event_name, "a call");
const atTime = (e: EventRecord): string => `at ${e.time.slice(11, 19)} UTC`;

/** A cited call as words: its AWS event name, what it acted on, and when (seconds, UTC). Never its record id. */
export function callParts(names: Names, e: EventRecord): (string | Estate)[] {
  const name = eventName(e);
  const at = atTime(e);
  const on = targetName(names, e);
  return on === undefined ? [`${name} ${at}`] : [`${name} on `, on, ` ${at}`];
}

/**
 * One reference of an engine sentence as words: a principal with its kind ("role session ‹ops/alice›"), a cited call
 * by what it did, any other name by its display text. A call the store does not hold is "a recorded call", never its id.
 */
export function refParts(names: Names, ref: string, store?: EvidenceStore): (string | Estate)[] {
  if (ref.startsWith("t/")) {
    const e = store?.events.get(ref as never);
    return e === undefined ? ["a recorded call"] : callParts(names, e);
  }
  const entry = names.expand(ref);
  if (entry?.words !== undefined) return [entry.words];
  if (entry?.kind !== "principal" || entry.display.text.length === 0) return [estateName(names, ref)];
  const p = principalName(entry.display.text, entry.display.truncated);
  if (p.kind === "root") return ["the account's root user"];
  return [KIND_WORDS[p.kind], nameOf(p.name)].filter((x) => x !== "");
}

/** An engine sentence's parts as a console sentence: refs named as refParts names them, the first letter a capital. */
export function sentenceOf(parts: readonly SentencePart[], names: Names, store?: EvidenceStore): Sentence {
  const out: (string | Estate)[] = [];
  for (const p of parts) {
    const add = "text" in p ? [p.text.slice(0, 600)] : refParts(names, p.ref, store);
    for (const x of add) {
      const last = out[out.length - 1];
      if (typeof x === "string" && typeof last === "string") out[out.length - 1] = last + x;
      else out.push(x);
    }
  }
  const first = out[0];
  if (typeof first === "string" && first.length > 0) out[0] = first.charAt(0).toUpperCase() + first.slice(1);
  return out.length === 0 ? [""] : out.slice(0, 40);
}

/** How an actor is shown: its estate name, and the principal name it stands for (a session or key's caller). */
export interface ActorShown {
  readonly value: Estate;
  readonly base: string;
}

// The name of the principal that called with a session or key: only a call made with that very key counts.
function callerName(names: Names, a: Actor, store: EvidenceStore): string | undefined {
  for (const ref of a.evidence) {
    const e = ref.startsWith("t/") ? store.events.get(ref as never) : undefined;
    const k = e?.principal.access_key_h;
    if (e === undefined || k === undefined || actorIdOf(a.kind, k as KeyedHash) !== a.actor_id) continue;
    return estateName(names, e.principal.handle).estate;
  }
  return undefined;
}

// The name of a workload the lineage created: what the creating call made when it made one thing, else the call itself.
function createdName(names: Names, a: Actor, store: EvidenceStore): string | undefined {
  for (const ref of a.evidence) {
    const e = ref.startsWith("t/") ? store.events.get(ref as never) : undefined;
    const made = e?.lineage?.workloads_h ?? [];
    if (e === undefined || !made.some((w) => actorIdOf("workload", w as KeyedHash) === a.actor_id)) continue;
    const on = made.length === 1 ? targetName(names, e) : undefined;
    return on?.estate ?? `${eventName(e)} ${atTime(e)}`;
  }
  return undefined;
}

/**
 * The name each actor is shown by. A principal by its display name. A session, access key or workload has no name of
 * its own in the records, only its keyed id: a session or key is shown by the principal that called with it, the same
 * name that principal has on every line, and a workload by what created it, so the page never prints a case-local
 * placeholder. Two sessions, keys or workloads shown by one name are told apart by when each was first seen (and
 * numbered if that is the same second), so they never read as one row twice.
 */
export function actorNames(names: Names, actors: readonly Actor[], store: EvidenceStore): Map<string, ActorShown> {
  const base = new Map<string, string>();
  for (const a of actors) {
    const own =
      a.kind === "session" || a.kind === "access_key"
        ? callerName(names, a, store)
        : a.kind === "workload"
          ? createdName(names, a, store)
          : undefined;
    base.set(a.actor_id, own ?? estateName(names, a.value).estate);
  }
  const groups = new Map<string, Actor[]>();
  for (const a of actors) {
    if (a.kind !== "session" && a.kind !== "access_key" && a.kind !== "workload") continue;
    const k = `${a.kind}\u0000${base.get(a.actor_id)}`;
    groups.set(k, [...(groups.get(k) ?? []), a]);
  }
  const label = new Map<string, string>();
  for (const list of groups.values()) {
    if (list.length < 2) continue;
    const at = (a: Actor): string => `${base.get(a.actor_id)}, from ${a.first_seen.slice(11, 19)} UTC`;
    const seen = new Map<string, number>();
    for (const a of list) seen.set(at(a), (seen.get(at(a)) ?? 0) + 1);
    const nth = new Map<string, number>();
    for (const a of list) {
      const t = at(a);
      const n = (nth.get(t) ?? 0) + 1;
      nth.set(t, n);
      label.set(a.actor_id, (seen.get(t) ?? 0) > 1 ? `${t} (${n})` : t);
    }
  }
  return new Map(
    actors.map((a) => {
      const b = base.get(a.actor_id) as string;
      return [a.actor_id, { value: bounded(label.get(a.actor_id) ?? b), base: b }];
    }),
  );
}

/**
 * The actors a timeline line shows a chip for, in order: the ones the page knows, less a session or key that stands for
 * a principal already on the line (one chip per name).
 */
export function lineChips(
  actors: readonly { readonly actor_id: string; readonly kind: string }[],
  ids: readonly string[],
  base: ReadonlyMap<string, string>,
): string[] {
  const byId = new Map(actors.map((a) => [a.actor_id, a]));
  const named = new Set(ids.filter((id) => byId.get(id)?.kind === "principal").map((id) => base.get(id)));
  return ids.filter((id) => {
    const a = byId.get(id);
    return a !== undefined && (a.kind === "principal" || !named.has(base.get(id)));
  });
}

/** What the reach and the reads left unchecked, as the case's could-not-check lines; none when both were checked. */
export function reachGaps(view: {
  readonly blast_radius: { readonly complete: boolean; readonly missing: readonly Sentence[] };
  readonly object_reads_checked: boolean;
}): Sentence[] {
  const out: Sentence[] = [];
  if (!view.blast_radius.complete) {
    for (const m of view.blast_radius.missing) out.push(["What they can reach was not fully checked: ", ...m]);
    if (view.blast_radius.missing.length === 0) out.push(say`What they can reach was not fully checked.`);
  }
  if (!view.object_reads_checked) {
    out.push([CASE_PAGE_WORDS.reads_unchecked]);
  }
  return out;
}
