// What the resource, advisory and "Where do we run...?" pages draw. A reader that can only see the run's matches says
// so (`matches_only`); it never draws an empty list in place of a list it did not compute.

import type { AnswerReason } from "../../vulns/match/answers.js";
import type { Confidence } from "../../vulns/match/confidence.js";
import type { Band, Severity } from "../../vulns/rank.js";
import type { AcceptedRow, LongTailKind, WhyExposureReason } from "./vulns.js";

export const ANSWER_KINDS = ["affected", "not_affected", "scanner_reports_none", "could_not_tell"] as const;
export type AnswerKind = (typeof ANSWER_KINDS)[number];

/** Why one resource has one answer: the closed fields `answerFor` returns, and nothing a third party wrote. */
export type AnswerWhy =
  | { readonly kind: "affected"; readonly by: "match"; readonly confidence: Confidence }
  | { readonly kind: "affected"; readonly by: "scanner"; readonly confidence: "confirmed" }
  | {
      readonly kind: "not_affected";
      readonly by: "version" | "absence" | "distro";
      readonly narrowed: { readonly by: string; readonly at: string } | null;
    }
  | { readonly kind: "scanner_reports_none"; readonly source: "inspector" | "ecr_basic" | "sbom" }
  | {
      readonly kind: "could_not_tell";
      readonly reason: AnswerReason;
      /** The kind of software the advisory is about (a purl ecosystem word), for "SSM lists OS packages only ...". */
      readonly ecosystem: string | null;
      /** What read the resource: SSM's package list, which names the OS packages only, or something else. */
      readonly via: "ssm" | null;
    };

export interface AnswerLine {
  /** Warden's own handle for the resource. */
  readonly handle: string;
  /** The string the estate wrote. Drawn fenced. */
  readonly name: string;
  readonly kind: LongTailKind;
  readonly why: AnswerWhy;
}

export type AdvisoryAnswers =
  /** Every running resource answered for this id. */
  | { readonly state: "computed"; readonly lists: Readonly<Record<AnswerKind, readonly AnswerLine[]>> }
  /** Only the matches the run kept: the console holds no feed, so the other three lists were not computed here. */
  | { readonly state: "matches_only"; readonly affected: readonly AnswerLine[] };

export interface FixedVersion {
  /** The identity's product, as a grammar-checked token (a purl name, an engine name). */
  readonly identity: string;
  readonly version: string;
  /** Source ids that name it (feed `fixed_sources`); empty where the record is not held. */
  readonly sources: readonly string[];
}

export interface AdvisoryPageModel {
  readonly observed_at?: string;
  /** The canonical id (grammar-checked). */
  readonly id: string;
  /** Trusted aliases only: ids joined along a GitHub-reviewed, distro-feed or curator edge. */
  readonly aliases: readonly {
    readonly id: string;
    /** The trusted edge that joined it, or null where the run kept only the group. */
    readonly edge: "github_reviewed" | "distro_feed" | "curator" | null;
  }[];
  /** The record's title, written by a third party: drawn fenced. Null where the record is not held. */
  readonly title: string | null;
  readonly published: string | null;
  readonly first_in_feed: string | null;
  /** Listed by CISA, with the day it was added where that is held. */
  readonly kev: { readonly added: string | null; readonly ransomware: boolean | null } | null;
  /** EPSS in thousandths, with its percentile and day where those are held. */
  readonly epss: {
    readonly score: number;
    readonly percentile: number | null;
    readonly date: string | null;
  } | null;
  /** The strongest exploitation fact across the matches, where the record itself is not held. */
  readonly exploited: "here" | "wild" | "public" | "none" | null;
  readonly exploit_refs: readonly {
    readonly source: "metasploit" | "nuclei" | "exploitdb" | "curated";
    readonly date: string;
  }[];
  readonly fixed: readonly FixedVersion[];
  readonly answers: AdvisoryAnswers;
  /** When Warden learned of it (the first run that held it) and first matched it, epoch milliseconds. */
  readonly learned_ms: number | null;
  readonly first_matched_ms: number | null;
  /** A demonstration item: the page says so beside the id. */
  readonly demo: boolean;
}

export interface ResourceKnowledge {
  readonly state: "packages" | "sbom" | "scanner" | "versions" | "declared" | "none" | "unknown";
  /** The source word that read it (a receipt source), or null. */
  readonly source: string | null;
  readonly as_of_ms: number | null;
  readonly reason: string | null;
  readonly reported_by: "instance" | "node" | null;
}

export interface ResourceUnit {
  readonly id: string;
  readonly band: Band;
  readonly severity: Severity;
}

export interface ResourceMatch {
  readonly advisory: string;
  readonly confidence: Confidence;
  readonly band: Band;
  readonly installed: string | null;
  readonly fixed: string | null;
  readonly exploited: "here" | "wild" | "public" | "none";
}

export interface ResourceLifeRow {
  readonly check: string;
  readonly product: string;
  readonly source: "aws" | "feed";
  readonly support_ends: string | null;
  readonly extended_ends: string | null;
  readonly in_extended: boolean;
  readonly deprecated: boolean;
  /** What extended support adds to the monthly bill at list price, in US dollars, or null where it does not bill. */
  readonly extra_monthly_usd: number | null;
}

export interface ResourceUpdateRow {
  readonly check: "CACHE_SECURITY_UPDATE" | "DB_MAINTENANCE_PENDING" | "SEARCH_SOFTWARE_UPDATE" | "PATCHES_MISSING";
  /** The date AWS gives, or null. */
  readonly by: string | null;
  readonly patches: number | null;
}

export interface ResourceHistoryRow {
  readonly advisory: string;
  readonly first_seen: string;
  /** The last run that saw it affected, or null where the match is still reported. */
  readonly last_seen_affected: string | null;
  readonly state: "open" | "lost_sight" | "closed";
  /** For lost_sight, the closed reason word; for closed, the evidence that closed it. */
  readonly lost_reason: string | null;
  readonly closed: {
    readonly at: string;
    readonly by: "scanner" | "package_list" | "new_digest" | "new_ami" | "new_version" | "disposition";
    readonly was: string;
    readonly now_runs: string | null;
  } | null;
}

export interface ResourcePageModel {
  readonly handle: string;
  /** The string the estate wrote. Drawn fenced. */
  readonly name: string;
  readonly kind: LongTailKind;
  readonly account: string;
  readonly region: string;
  readonly knowledge: ResourceKnowledge;
  /** Which ecosystems the knowledge source can answer "not affected" for, and which it only reports on. */
  readonly can_answer: readonly { readonly ecosystem: string; readonly authoritative: boolean }[];
  readonly exposure: {
    readonly kind: "internet" | "inside" | "unknown" | "not_running";
    readonly reason: WhyExposureReason | null;
  } | null;
  readonly power: "admin_or_jewel" | "data" | "little" | null;
  /** The records the exposure and power facts stand on, as handles (links to the Risks page). */
  readonly graph: readonly string[];
  readonly units: readonly ResourceUnit[];
  readonly matches: readonly ResourceMatch[];
  readonly lifecycle: readonly ResourceLifeRow[];
  readonly updates: readonly ResourceUpdateRow[];
  readonly history: readonly ResourceHistoryRow[];
  readonly exceptions_unread?: boolean;
  readonly exceptions: readonly AcceptedRow[];
}

/** One product the inventory holds, for the picker of "Where do we run ...?". */
export interface ProductEntry {
  /** An opaque key: `p-` and eight hex digits of the identity's hash. The only thing a request may name. */
  readonly key: string;
  /** The product's name as the inventory wrote it. Drawn fenced. */
  readonly label: string;
  /** A purl ecosystem word, or `platform` for an engine, cluster or kernel. */
  readonly ecosystem: string;
  readonly resources: number;
}

export interface WhereRow {
  /** The resource's handle, or null where the run kept none (nothing matched it). */
  readonly handle: string | null;
  readonly name: string;
  readonly kind: LongTailKind;
  /** The version the resource reports, written by it or its package manager. Drawn fenced. */
  readonly version: string;
  readonly reported_by: string;
  readonly matched: number;
}

export interface WhereAnswer {
  readonly product: ProductEntry;
  readonly rows: readonly WhereRow[];
  /** How many resources the inventory could not read at all: "this is not the whole estate". */
  readonly unread: number;
}

export interface VulnDetailReader {
  readonly advisory: (id: string) => Promise<AdvisoryPageModel | null>;
  readonly resource: (handle: string) => Promise<ResourcePageModel | null>;
  readonly products: () => Promise<readonly ProductEntry[] | null>;
  readonly where: (key: string) => Promise<WhereAnswer | null>;
}
