import { readFailures } from "./read-failures.js";
import { STATUS_WORDS } from "./status.js";

// Whether the last full scan read everything it planned, in the one set of words every page that says it prints
// (model/completeness.ts): Now, Overview, Install, Runs, Settings › Watching and Rules.

const n = (k: number, one: string, many: string): string => `${k.toLocaleString("en-US")} ${k === 1 ? one : many}`;

/** The services AWS does not offer in every region, by the names a person knows them by. */
const SERVICE_WORDS: Readonly<Record<string, string>> = Object.freeze({
  memorydb: "MemoryDB",
  dax: "DynamoDB Accelerator",
  neptune: "Neptune",
  docdb: "DocumentDB",
  bedrock: "Bedrock",
  "bedrock-agent": "Bedrock Agents",
  sagemaker: "SageMaker",
  redshift: "Redshift",
  elasticache: "ElastiCache",
});

export function serviceWords(service: string): string {
  return SERVICE_WORDS[service] ?? service;
}

const list = (items: readonly string[]): string =>
  items.length <= 1 ? (items[0] ?? "") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`;

export const COMPLETENESS_WORDS = Object.freeze({
  /** The status word, as a pill. */
  whole: STATUS_WORDS.whole,
  partly: STATUS_WORDS.partly,
  /** "made all 400 of its reads": the API reads the scan planned and made. */
  reads: (made: number, tried: number): string =>
    made === tried
      ? `made all ${tried.toLocaleString("en-US")} of its reads`
      : `made ${made.toLocaleString("en-US")} of ${n(tried, "read", "reads")}`,
  where: (accounts: number, regions: number, clusters: number): string =>
    list([
      n(accounts, "account", "accounts"),
      n(regions, "region", "regions"),
      ...(clusters > 0 ? [n(clusters, "cluster", "clusters")] : []),
    ]),
  /** The one sentence: the read sentence every page prints, then what else was not read. */
  sentence: (read: string, extra: number, reads: boolean): string =>
    extra === 0
      ? reads
        ? read
        : `${read.replace(/\.$/, "")}, and nothing else it planned was left unread.`
      : `${read} ${n(extra, reads ? "other item" : "item", reads ? "other items" : "items")} ${extra === 1 ? "was" : "were"} left unread: check the scan in Runs.`,
  /** A scope with nothing to read: AWS does not offer the service there. Not a gap. */
  notOffered: (services: readonly string[], regions: readonly string[]): string =>
    `${list(services.map(serviceWords))} ${services.length === 1 ? "is" : "are"} not offered by AWS in ${list(regions)}, so there was nothing to read there.`,
  orgList: readFailures.accounts("incomplete"),
  orgListShort: "organization's account list incomplete",
  crdGroups: (clusters: readonly string[]): string =>
    clusters.length === 0
      ? "Some groups of cluster objects."
      : `Some groups of cluster objects in ${list(clusters.map((c) => `‹${c}›`))}.`,
  readGap: (what: string, where: string, why: string): string => `${what} in ${where}: ${why}.`,
  scopes: (missing: number, account: string): string =>
    `${n(missing, "planned service check", "planned service checks")} in account ${account}.`,
  stopped: "Part of the scan stopped before it finished.",
  checksNotRun: (checks: number, rules: readonly string[]): string =>
    `${n(checks, "check", "checks")} of ${n(rules.length, "rule", "rules")} (${list(rules)}), because a read ${checks === 1 ? "it needs" : "they need"} is off or was not made.`,
  /** Warden's own resources: not about your accounts, said apart. */
  unlisted: (places: number): string => readFailures.resources("incomplete", n(places, "place", "places")),
  lastFull: "Last read in full",
  lastFullAt: (when: string): string => `Last read in full: ${when}.`,
  notYetFull: "No full scan has read everything yet.",
  link: "See coverage gaps",
  /** Overview's Coverage tile when the organization's list could not be read: the count is a floor, not a total. */
  accountsSeen: (k: number): string => `${n(k, "account", "accounts")} watched`,
  accountsFloor: "others may exist",
  noScan: "No full scan has finished yet, so nothing has been read.",
});
