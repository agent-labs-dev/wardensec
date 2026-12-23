import { NETWORK_DOCUMENT_BUDGET, networkSlots } from "../src/install/approved-network.js";
import type { CfnObject, CfnValue, NormaliseMap, PolicyDoc } from "./cfn.js";

// The longest value a CloudFormation parameter accepts, read from its AllowedPattern and MaxLength, so the size gate
// renders every document at the largest value a stack can be given rather than at one representative.

type Node =
  | { k: "seq"; items: Node[] }
  | { k: "alt"; options: Node[] }
  | { k: "rep"; node: Node; max: number }
  | { k: "char"; c: string }
  | { k: "anchor" };

const WORD = "a";
// The characters a class's witness is chosen from, in order of preference: a name class here admits one of them.
const CANDIDATES = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-_.";

function escapeChar(e: string): string {
  return e === "w" ? WORD : e === "d" ? "0" : e === "s" ? " " : e;
}

/** The pattern's syntax tree; a construct outside the subset the templates use throws, so nothing is guessed. */
export function parsePattern(source: string): Node {
  let i = 0;
  const fail = (why: string): never => {
    throw new Error(`pattern ${source}: ${why} at ${i}`);
  };
  const cls = (): string => {
    const from = i;
    i++;
    while (i < source.length && (source[i] !== "]" || i === from + 1 || (i === from + 2 && source[from + 1] === "^")))
      i += source[i] === "\\" ? 2 : 1;
    if (source[i] !== "]") fail("an unclosed class");
    i++;
    const re = new RegExp(`^${source.slice(from, i)}$`);
    return [...CANDIDATES].find((c) => re.test(c)) ?? fail("a class no candidate character matches");
  };
  const atom = (): Node => {
    const c = source[i] as string;
    if (c === "^" || c === "$") {
      i++;
      return { k: "anchor" };
    }
    if (c === "(") {
      i++;
      if (source[i] === "?") {
        if (source[i + 1] !== ":") fail("a group other than (?:");
        i += 2;
      }
      const n = alt();
      if (source[i] !== ")") fail("an unclosed group");
      i++;
      return n;
    }
    if (c === "[") return { k: "char", c: cls() };
    if (c === "\\") {
      i += 2;
      return { k: "char", c: escapeChar(source[i - 1] as string) };
    }
    i++;
    return { k: "char", c: c === "." ? WORD : c };
  };
  const quantified = (n: Node): Node => {
    const c = source[i];
    if (c === "?") {
      i++;
      return { k: "rep", node: n, max: 1 };
    }
    if (c === "*" || c === "+") {
      i++;
      return { k: "rep", node: n, max: Number.POSITIVE_INFINITY };
    }
    if (c === "{") {
      const m = /^\{(\d+)(,(\d*))?\}/.exec(source.slice(i));
      if (m === null) return fail("a malformed bound");
      i += m[0].length;
      const max = m[2] === undefined ? Number(m[1]) : m[3] === "" ? Number.POSITIVE_INFINITY : Number(m[3]);
      return { k: "rep", node: n, max };
    }
    return n;
  };
  const seq = (): Node => {
    const items: Node[] = [];
    while (i < source.length && source[i] !== "|" && source[i] !== ")") items.push(quantified(atom()));
    return { k: "seq", items };
  };
  const alt = (): Node => {
    const options = [seq()];
    while (source[i] === "|") {
      i++;
      options.push(seq());
    }
    return options.length === 1 ? (options[0] as Node) : { k: "alt", options };
  };
  const out = alt();
  if (i !== source.length) fail("an unmatched )");
  return out;
}

/** The longest string the tree matches, or null when it matches strings of any length. */
function witness(n: Node): string | null {
  switch (n.k) {
    case "anchor":
      return "";
    case "char":
      return n.c;
    case "seq": {
      let out = "";
      for (const item of n.items) {
        const w = witness(item);
        if (w === null) return null;
        out += w;
      }
      return out;
    }
    case "alt": {
      let best = "";
      for (const o of n.options) {
        const w = witness(o);
        if (w === null) return null;
        if (w.length > best.length) best = w;
      }
      return best;
    }
    case "rep": {
      if (n.max === Number.POSITIVE_INFINITY) return null;
      const w = witness(n.node);
      return w === null ? null : w.repeat(n.max);
    }
  }
}

// An ARN's partition segment, as the templates spell it: the gate measures the partition itself, in every partition the
// product installs into, so the longest value names it as the <P> placeholder rather than as a pattern's longest word.
const PARTITION_FORMS = ["arn:aws(-[a-z]+)*:", "arn:aws[a-z-]*:", "arn:[a-z-]+:"] as const;
const PARTITION_MARK = "\u0001";

export interface ParameterSpec {
  Type?: CfnValue;
  AllowedPattern?: CfnValue;
  AllowedValues?: CfnValue;
  MaxLength?: CfnValue;
}

/**
 * The longest value (each element's, for a list) a parameter accepts and that matches its pattern; null when nothing
 * bounds it. Enumerated string choices have their own maximum, even when the map uses an empty default.
 */
export function longestAccepted(p: ParameterSpec): string | null | undefined {
  const choices = p.AllowedValues;
  if (choices !== undefined) {
    if (!Array.isArray(choices) || !choices.length || !choices.every((value) => typeof value === "string"))
      return undefined;
    return choices.reduce((longest, value) => (value.length > longest.length ? value : longest));
  }
  const max = p.MaxLength === undefined ? Number.POSITIVE_INFINITY : Number(p.MaxLength);
  if (p.AllowedPattern === undefined) return Number.isFinite(max) ? WORD.repeat(max) : null;
  let source = String(p.AllowedPattern);
  for (const form of PARTITION_FORMS) source = source.replaceAll(form, `arn:${PARTITION_MARK}:`);
  const w = witness(parsePattern(source));
  return w === null ? null : w.slice(0, max).replaceAll(PARTITION_MARK, "<P>");
}

/** `value` as a stack in `partition` would be given it: the partition placeholder filled. */
export function inPartitionValue(value: string, partition: string): string {
  return value.replaceAll("<P>", partition);
}

/** The Ref and ${} names a document reads. */
export function referencedNames(doc: CfnValue): Set<string> {
  const out = new Set<string>();
  const walk = (v: CfnValue): void => {
    if (Array.isArray(v)) for (const x of v) walk(x);
    else if (v !== null && typeof v === "object") {
      for (const [k, x] of Object.entries(v)) {
        if (k === "Ref" && typeof x === "string") out.add(x);
        const sub = k === "Fn::Sub" ? (Array.isArray(x) ? x[0] : x) : undefined;
        if (typeof sub === "string") for (const m of sub.matchAll(/\$\{([A-Za-z0-9]+)\}/g)) out.add(m[1] as string);
        walk(x as CfnValue);
      }
    }
  };
  walk(doc);
  return out;
}

// The Region portion of a Logs ARN and the hosted-zone ID are bounded by AWS outside CloudFormation's
// parameter regex. Keep these maxima for sizing while allowing handler simulations to use the actual
// approved groups and zone of their reference installation.
const approvedOutputMaxima: Readonly<Record<string, string>> = {
  ApprovedTrailLogGroupArn: `arn:aws:logs:<REGION>:<HUB_ACCT>:log-group:${"g".repeat(58)}:*`,
  ApprovedEksAuditLogGroupArn: `arn:aws:logs:<REGION>:<HUB_ACCT>:log-group:/aws/eks/${"c".repeat(100)}/cluster:*`,
  ApprovedPublicZoneId: "Z" + "A".repeat(31),
};

/** Fn::Split replaces commas with JSON separators and quotes, so the fullest list adds the most policy bytes. */
function longestParameter(name: string, p: ParameterSpec): string | null | undefined {
  const longest = longestAccepted(p);
  if (longest !== null || name !== "AuditorIamUser" || typeof p.MaxLength !== "number") return longest;
  const prefix = "arn:aws:iam::000000000000:user/";
  const width = p.MaxLength;
  const count = Math.floor((width + 1) / (prefix.length + 2));
  if (!Number.isSafeInteger(width) || count < 1 || count > CANDIDATES.length)
    throw new Error("Unsupported auditor principal list bound");
  const unused = width + 1 - count * (prefix.length + 2);
  const witness = Array.from(
    CANDIDATES.slice(0, count),
    (name, index) => prefix + name + (index === 0 ? WORD.repeat(unused) : ""),
  ).join(",");
  if (typeof p.AllowedPattern !== "string" || !new RegExp(p.AllowedPattern, "u").test(witness))
    throw new Error("The longest auditor principal list does not match its parameter");
  return witness;
}

/**
 * The map with every parameter a pattern or length bounds set to the longest value it accepts. A list keeps the map's
 * count, each element at the longest. Parameters nothing bounds keep the map's value.
 */
export function longestMap(map: NormaliseMap, template: CfnObject): NormaliseMap {
  const params = (template.Parameters ?? {}) as Record<string, ParameterSpec>;
  const refs: Record<string, string | readonly string[]> = { ...map.refs };
  for (const [name, p] of Object.entries(params)) {
    const current = refs[name];
    const w = longestParameter(name, p) ?? approvedOutputMaxima[name];
    if (current === undefined || typeof w !== "string") continue;
    refs[name] = Array.isArray(current) ? current.map(() => w) : w;
  }
  return { ...map, refs };
}

/** Parameters read without a CloudFormation bound or a matching signed network capacity. */
export function unboundedReads(
  name: string,
  template: CfnObject,
  { logicalId, doc }: Pick<PolicyDoc, "logicalId" | "doc">,
): string[] {
  const params = (template.Parameters ?? {}) as Record<string, ParameterSpec>;
  const slot = Number(/^DeployPolicy([1-9][0-9]*)$/.exec(logicalId)?.[1]);
  const resource = (template.Resources as Record<string, CfnObject> | undefined)?.[logicalId];
  const capacity = (resource?.Metadata as CfnObject | undefined)?.ApprovedNetworkCapacity;
  const boundedNetwork =
    name === "base-deploy" &&
    typeof capacity === "number" &&
    Number.isSafeInteger(capacity) &&
    capacity > 0 &&
    capacity <= NETWORK_DOCUMENT_BUDGET
      ? networkSlots[slot - 1]
      : undefined;
  return [...referencedNames(doc)]
    .filter(
      (n) =>
        n !== boundedNetwork && params[n] !== undefined && longestParameter(n, params[n] as ParameterSpec) === null,
    )
    .map((n) => `${name}.${n}`);
}
