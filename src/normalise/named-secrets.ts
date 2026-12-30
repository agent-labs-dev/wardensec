import { type EventRecord, type EventRequest, type EventResource, KeyedHash } from "../model/index.js";
import type { KeyedHasher } from "./handles.js";
import type { IpClassifier } from "./ipclass.js";

// CloudTrail lists no resource for almost any read of a secret's value: the secret is named only in the request. The
// normaliser keeps that name as a keyed hash that is the same every day, and every reader of "which secret was this"
// asks namedResources.
//
// The name is hashed exactly as it was asked for. A name, a partial ARN and a full ARN of one secret stay three values:
// a job asks the same way each time, and treating two spellings as one could take one secret for another.

const SOURCE = "secretsmanager.amazonaws.com";
const SECRET_TYPE = "AWS::SecretsManager::Secret";
const KEY = "secret_h";
// Well past the 20 names BatchGetSecretValue takes, so a raised limit hides no read.
const NAMES_MAX = 100;
const BATCH_READ = "BatchGetSecretValue";
// The batch call an entry belongs to: AWS gives each secret of a batch the request id `<batch's id>:<secret>`.
const BATCH = "batch_h";
const REQUEST_ID = /^([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?::(.+))?/i;
// The spellings a batch's names are matched with its entries by, and never name a secret by.
const SAME = "secret_same_h";
const SECRET_ARN = /^arn:[^:]+:secretsmanager:([^:]*):([^:]*):secret:(.+)$/;
const RANDOM_END = /(?<=.)-[A-Za-z0-9]{6}$/;

// `name` is the secret where the id is its name or a partial ARN, `full` where it is a full ARN. Before AWS lists it, an
// ARN ending in `-` and six characters may be either: `prod/db-backup`, or `prod/db` and its random end.
interface Spelling {
  readonly id: unknown;
  readonly name?: unknown;
  readonly full?: unknown;
}

function spellingOf(id: string, raw: Record<string, unknown>, isFull: boolean | undefined): Spelling {
  const [, region, account, name] = SECRET_ARN.exec(id) ?? [];
  if (name === undefined) return { id, name: id };
  const caller = (raw.userIdentity as Record<string, unknown> | undefined)?.accountId ?? raw.recipientAccountId;
  // The bare name in the caller's own account and Region. Another account's or Region's stays qualified.
  const plain = (n: string) => (region === raw.awsRegion && account === caller ? n : `${region}:${account}:${n}`);
  if (!RANDOM_END.test(name)) return { id, name: plain(name) };
  const full = { full: plain(name.replace(RANDOM_END, "")) };
  return { id, ...(isFull === true ? {} : { name: plain(name) }), ...(isFull === false ? {} : full) };
}

function listedSecrets(raw: Record<string, unknown>): string[] {
  const listed = Array.isArray(raw.resources) ? raw.resources : [];
  const arns = listed.map((r: Record<string, unknown> | null) => r?.ARN ?? r?.arn ?? r?.ResourceName);
  return arns.filter((arn): arn is string => typeof arn === "string" && SECRET_ARN.test(arn)).slice(0, NAMES_MAX);
}

function spellingFacts(slot: string, spellings: readonly Spelling[], keyed: KeyedHasher): EventRequest {
  const facts = spellings.flatMap((s, i) =>
    Object.entries(s).map(([k, v]) => [`${SAME}.${slot}.${i}.${k}`, keyed(String(v))] as const),
  );
  return Object.fromEntries(facts);
}

function spellings(e: EventRecord, slot: string): Spelling[] {
  const out: Spelling[] = [];
  const at = (k: string) => e.request[`${SAME}.${slot}.${out.length}.${k}`];
  while (at("id") !== undefined) out.push({ id: at("id"), name: at("name"), full: at("full") });
  return out;
}

export function secretNameFacts(raw: Record<string, unknown>, keyed: KeyedHasher): EventRequest {
  const { requestParameters: params, requestID, eventName } = raw;
  if (raw.eventSource !== SOURCE) return {};
  // A refused read may show no parameters. It still belongs to its batch.
  const { secretId, secretIdList } = (params ?? {}) as Record<string, unknown>;
  const named = (id: unknown): id is string => typeof id === "string" && id.length > 0;
  const [, request, part] = (typeof requestID === "string" ? REQUEST_ID.exec(requestID) : null) ?? [];
  const batch: EventRequest = request === undefined ? {} : { [BATCH]: keyed(request.toLowerCase()) };
  const listed = listedSecrets(raw);
  const listing = spellingFacts(
    "listed",
    listed.map((arn) => spellingOf(arn, raw, true)),
    keyed,
  );
  if (eventName === "GetSecretValue") {
    // An entry reads one secret: beside its listed ARN, any other ARN is a partial one.
    const isFull = (id: string) => (listed.length === 0 ? undefined : listed.includes(id));
    const asked = [...new Set([secretId, part].filter(named))].map((id) => spellingOf(id, raw, isFull(id)));
    return {
      ...(named(secretId) ? { [KEY]: keyed(secretId) } : {}),
      ...(part === undefined ? {} : { ...batch, ...spellingFacts("asked", asked, keyed), ...listing }),
    };
  }
  if (eventName !== BATCH_READ) return {};
  const ids = [...new Set(Array.isArray(secretIdList) ? secretIdList.filter(named) : [])].slice(0, NAMES_MAX);
  const names = Object.fromEntries(ids.map((id, i) => [`${KEY}.${i}`, keyed(id)] as const));
  if (request === undefined) return names;
  const asked = ids.map((id) => spellingOf(id, raw, listed.includes(id) || undefined));
  return { ...names, ...batch, ...spellingFacts("asked", asked, keyed), ...listing };
}

const FOREIGN = "foreign_endpoint";
const VALUE_READS: ReadonlyMap<unknown, RegExp> = new Map([
  [SOURCE, /^(?:Batch)?GetSecretValue$/],
  ["ssm.amazonaws.com", /^GetParameters?(?:ByPath)?$/],
]);

// A read through a VPC endpoint that is not the estate's: whoever owns that VPC picks the address the record shows, so
// it may be a copy of the estate's own.
export function endpointFacts(raw: Record<string, unknown>, ipClass: IpClassifier): EventRequest {
  const { vpcEndpointId: id, vpcEndpointAccountId: owner } = raw;
  if (typeof id !== "string" || VALUE_READS.get(raw.eventSource)?.test(String(raw.eventName)) !== true) return {};
  return ipClass.ownsEndpoint(id, typeof owner === "string" ? owner : undefined) ? {} : { [FOREIGN]: true };
}

// Whether the record shows where the caller really was. The entry of a batch whose own call was not read shows only AWS.
export function sourceShown(e: Pick<EventRecord, "event_name" | "request">): boolean {
  return e.request[FOREIGN] !== true && (e.event_name === BATCH_READ || e.request[BATCH] === undefined);
}

export type NamedResource = Pick<EventResource, "type" | "arn_h">;

// What a call named: the resources CloudTrail listed, else the secrets its request asked for.
export function namedResources(e: Pick<EventRecord, "event_source" | "request" | "resources">): NamedResource[] {
  if (e.resources.length > 0 || e.event_source !== SOURCE) return e.resources;
  const one = KeyedHash.safeParse(e.request[KEY]);
  if (one.success) return [{ type: SECRET_TYPE, arn_h: one.data }];
  const out: NamedResource[] = [];
  for (let i = 0; i < NAMES_MAX; i++) {
    const h = KeyedHash.safeParse(e.request[`${KEY}.${i}`]);
    if (!h.success) break;
    out.push({ type: SECRET_TYPE, arn_h: h.data });
  }
  return out;
}

// How closely an entry names a secret of the call, 0 the closest: by one of its own spellings, else by another spelling
// of the secret. An ARN the call did not use is AWS's own, so it is first read as a full one.
const LOOSEST = 5;
function distance(entry: readonly Spelling[], s: Spelling): number {
  const exact = entry.findIndex((x) => x.id === s.id);
  if (exact >= 0) return Math.min(exact, 2);
  const same = (a: "name" | "full", b: "name" | "full") => entry.some((x) => x[a] !== undefined && x[a] === s[b]);
  return same("full", "name") ? 3 : same("name", "name") ? 4 : same("name", "full") ? 5 : LOOSEST + 1;
}

// Gives each entry one name of its secret, the closest first, and returns the entries left without one. An entry moves
// to another of its names when that alone leaves one for the next.
function claim(names: readonly Spelling[], entries: readonly Spelling[][], taken: Set<unknown>): Spelling[][] {
  const holder = new Map<Spelling, Spelling[]>();
  const give = (entry: Spelling[], most: number, seen: Set<Spelling>): boolean => {
    const fits = names.filter((s) => !seen.has(s) && distance(entry, s) <= most);
    const free = fits.find((s) => !holder.has(s));
    const found =
      free ??
      fits.find((s) => {
        if (seen.has(s)) return false;
        seen.add(s);
        return give(holder.get(s) as Spelling[], most, seen);
      });
    if (found !== undefined) holder.set(found, entry);
    return found !== undefined;
  };
  let left = [...entries];
  for (let most = 0; most <= LOOSEST; most++) left = left.filter((entry) => !give(entry, most, new Set()));
  for (const s of holder.keys()) taken.add(s.id);
  return left;
}

// The names of a batch call that none of its entries accounts for. An entry whose secret the call did not name takes one
// picked by its hash, so the order of the names or of the entries decides nothing.
function unread(call: EventRecord, entries: readonly EventRecord[]): KeyedHash[] {
  const names = namedResources(call).map((r) => r.arn_h);
  const asked = spellings(call, "asked");
  const known = new Map([...asked, ...spellings(call, "listed")].map((s) => [s.id, s]));
  const byHash = [...names].sort().reverse();
  const order = (s: readonly Spelling[]) => JSON.stringify(s);
  const reads = entries
    .map((e) => [...spellings(e, "asked"), ...spellings(e, "listed")])
    .sort((a, b) => (order(a) < order(b) ? -1 : 1));
  const taken = new Set<unknown>();
  const rest = claim(
    byHash.map((id) => known.get(id) ?? { id }),
    reads,
    taken,
  );
  // A secret the call asked for and AWS did not list takes no listed one with it.
  const others = asked.filter((s) => !names.some((id) => id === s.id));
  const strangers = claim(others, rest, new Set());
  for (const id of byHash.filter((h) => !taken.has(h)).slice(0, strangers.length)) taken.add(id);
  return names.filter((id) => !taken.has(id));
}

const withoutSpellings = (request: EventRequest): EventRequest =>
  Object.fromEntries(Object.entries(request).filter(([k]) => !k.startsWith(`${SAME}.`)));

export interface JoinedReads {
  readonly events: readonly EventRecord[];
  // The batch call of each secret's own entry, and the record as it was read of each event the join changed.
  readonly batchOf: ReadonlyMap<string, EventRecord>;
  readonly recorded: ReadonlyMap<string, EventRecord>;
}

// CloudTrail writes a batch read twice: the call, with its caller's address, client and key but no word of which secrets
// it was refused, and an entry for each secret, with its outcome but AWS as the source. Joined, each secret is one read
// by its real caller, and the call keeps only the names whose entry was not read.
export function joinBatchReads(events: readonly EventRecord[]): JoinedReads {
  // Two watched accounts, or two Regions, may each hold a call of one request id.
  const idOf = (e: EventRecord): string => `${e.account}|${e.region}|${e.request[BATCH]}`;
  const inBatch = (e: EventRecord, name: string): boolean =>
    e.event_name === name && e.event_source === SOURCE && e.request[BATCH] !== undefined;
  const calls = new Map<string, EventRecord>();
  for (const e of events) if (inBatch(e, BATCH_READ)) calls.set(idOf(e), e);
  const batchOf = new Map<string, EventRecord>();
  const recorded = new Map<string, EventRecord>();
  if (calls.size === 0) return { events, batchOf, recorded };
  const entries = new Map<EventRecord, EventRecord[]>();
  for (const e of events) {
    const call = inBatch(e, "GetSecretValue") ? calls.get(idOf(e)) : undefined;
    if (call === undefined || call.principal.arn_h !== e.principal.arn_h) continue;
    batchOf.set(e.tid, call);
    recorded.set(e.tid, e);
    const read = entries.get(call) ?? [];
    read.push(e);
    entries.set(call, read);
  }
  const joined = events.map((e): EventRecord => {
    const call = batchOf.get(e.tid);
    if (call !== undefined) {
      // The entry's own client is AWS, and it has no session: what the call does not show stays unset.
      const { [BATCH]: _batch, role_ua_h: _ua, role_session_handle: _session, ...request } = e.request;
      const { role_ua_h, role_session_handle, [FOREIGN]: foreign } = call.request;
      return {
        ...e,
        principal: {
          ...e.principal,
          ...(call.principal.access_key_h === undefined ? {} : { access_key_h: call.principal.access_key_h }),
        },
        src: call.src,
        ua_class: call.ua_class,
        ua_flags: call.ua_flags,
        ...(call.vpc_endpoint === undefined ? {} : { vpc_endpoint: call.vpc_endpoint }),
        request: {
          ...withoutSpellings(request),
          ...(role_ua_h === undefined ? {} : { role_ua_h }),
          ...(role_session_handle === undefined ? {} : { role_session_handle }),
          ...(foreign === undefined ? {} : { [FOREIGN]: foreign }),
        },
      };
    }
    const read = entries.get(e);
    if (read === undefined) return e;
    recorded.set(e.tid, e);
    const left = unread(e, read);
    const rest = Object.entries(withoutSpellings(e.request)).filter(([k]) => !k.startsWith(`${KEY}.`));
    return {
      ...e,
      resources: [],
      request: Object.fromEntries([...rest, ...left.map((h, i) => [`${KEY}.${i}`, h] as const)]),
    };
  });
  return { events: joined, batchOf, recorded };
}
