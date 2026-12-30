import type { KeyedHash } from "../model/index.js";
import type { Cidr } from "./ipclass.js";

// The run-scoped glob registries.

// The longest text the matcher reads (src/graph/glob.ts GLOB_INPUT_MAX).
export const REGISTRY_INPUT_MAX = 2048;

export interface PatternEntry {
  // The normalised policy's entry for this pattern: "wild:<h>" or, for a variable without a wildcard, "<h>".
  readonly entry: string;
  readonly raw: string;
  // Holds a policy variable (`${…}`): resolved per principal by the evaluator, never by the graph step.
  readonly variable: boolean;
  // `*` and `?` outside any `${…}`.
  readonly wildcards: number;
  // The stable ids (keyed) of the records whose policies carry it: the principals and policies a bounded run names.
  readonly owners: Set<KeyedHash>;
}

export function isPatternText(v: string): boolean {
  return v !== "*" && (/[*?]/.test(v) || v.includes("${"));
}

export function wildcardCount(v: string): number {
  let n = 0;
  let depth = 0;
  for (let i = 0; i < v.length; i++) {
    const c = v[i];
    if (c === "$" && v[i + 1] === "{") {
      depth++;
      i++;
    } else if (c === "}" && depth > 0) depth--;
    else if (depth === 0 && (c === "*" || c === "?")) n++;
  }
  return n;
}

export class PatternRegistry {
  private readonly byEntry = new Map<string, PatternEntry>();

  add(entry: string, raw: string, owner: KeyedHash): void {
    const have = this.byEntry.get(entry);
    if (have !== undefined) {
      have.owners.add(owner);
      return;
    }
    this.byEntry.set(entry, {
      entry,
      raw,
      variable: raw.includes("${"),
      wildcards: wildcardCount(raw),
      owners: new Set([owner]),
    });
  }

  get(entry: string): PatternEntry | undefined {
    return this.byEntry.get(entry);
  }

  get size(): number {
    return this.byEntry.size;
  }

  // In entry order, so a resolution is the same whatever order the collectors finished in.
  entries(): PatternEntry[] {
    return [...this.byEntry.values()].sort((a, b) => (a.entry < b.entry ? -1 : a.entry > b.entry ? 1 : 0));
  }
}

export interface ArnParts {
  partition: string;
  service: string;
  region: string;
  account: string;
  resource: string;
}

// arn:partition:service:region:account:resource. The resource part may hold further colons.
export function parseArn(s: string): ArnParts | null {
  if (!s.startsWith("arn:")) return null;
  const parts: string[] = [];
  let from = 4;
  for (let k = 0; k < 4; k++) {
    const i = s.indexOf(":", from);
    if (i === -1) return null;
    parts.push(s.slice(from, i));
    from = i + 1;
  }
  const [partition, service, region, account] = parts as [string, string, string, string];
  return { partition, service, region, account, resource: s.slice(from) };
}

export interface ArnBucket {
  readonly partition: string;
  readonly service: string;
  readonly account: string;
  // keyed hash → raw ARN.
  readonly members: ReadonlyMap<KeyedHash, string>;
}

export class ArnRegistry {
  private readonly buckets = new Map<
    string,
    { partition: string; service: string; account: string; members: Map<KeyedHash, string> }
  >();
  private readonly byHash = new Map<KeyedHash, string>();

  // A concrete ARN only: a wildcard or a variable is a pattern, never a member.
  add(arn: string, h: KeyedHash): void {
    if (arn.length > REGISTRY_INPUT_MAX || /[*?]/.test(arn) || arn.includes("${")) return;
    const p = parseArn(arn);
    if (p === null) return;
    const key = `${p.partition}\u0000${p.service}\u0000${p.account}`;
    let b = this.buckets.get(key);
    if (b === undefined) {
      b = { partition: p.partition, service: p.service, account: p.account, members: new Map() };
      this.buckets.set(key, b);
    }
    b.members.set(h, arn);
    this.byHash.set(h, arn);
  }

  arnOf(h: KeyedHash): string | undefined {
    return this.byHash.get(h);
  }

  get size(): number {
    return this.byHash.size;
  }

  // In key order, members in hash order: the same estate resolves the same way every run.
  list(): ArnBucket[] {
    return [...this.buckets.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([, b]) => ({
        partition: b.partition,
        service: b.service,
        account: b.account,
        members: new Map([...b.members.entries()].sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0))),
      }));
  }
}

// The networks this run read, by the keyed hash each record stores in their place. In memory only, like the ARNs.
export class NetworkRegistry {
  private readonly byHash = new Map<string, Cidr>();

  add(h: KeyedHash, network: Cidr): void {
    if (!this.byHash.has(h)) this.byHash.set(h, network);
  }

  networkOf(h: string): Cidr | undefined {
    return this.byHash.get(h);
  }

  get size(): number {
    return this.byHash.size;
  }
}

export interface GlobRegistries {
  readonly patterns: PatternRegistry;
  readonly arns: ArnRegistry;
  readonly networks: NetworkRegistry;
}

export function newGlobRegistries(): GlobRegistries {
  return { patterns: new PatternRegistry(), arns: new ArnRegistry(), networks: new NetworkRegistry() };
}

// One pair per run, held against the run's own object (the run composition) so it dies with the run.
const OWNED = new WeakMap<object, GlobRegistries>();

export function globRegistriesFor(owner: object): GlobRegistries {
  let r = OWNED.get(owner);
  if (r === undefined) {
    r = newGlobRegistries();
    OWNED.set(owner, r);
  }
  return r;
}
