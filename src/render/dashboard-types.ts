import { z } from "zod";
import { DetectorPack } from "../model/config.js";
import { OrganizationObservation } from "../model/manifest.js";
import { AccountId, FindingId } from "../model/primitives.js";
import { DetailFailure } from "../state/optional-details.js";

// The board and the day's page: one input built from the run's own artifacts (run/digest.ts), rendered pure
// (render/dashboard.ts).

export const BOARD_REFS = 12;

/** A row's refs as the board lists them: all, or past BOARD_REFS the first ones and the last. */
export function boardRefs(refs: readonly string[]): string[] {
  if (refs.length <= BOARD_REFS) return [...refs];
  return [...refs.slice(0, BOARD_REFS - 1), refs[refs.length - 1] as string];
}

export const DashboardVerdict = z.strictObject({
  verdict: z.enum(["supported", "contradicted", "unsupported"]),
  reason: z.string().max(400),
  ev: z.string().max(64),
});

export const DashboardResource = z.strictObject({
  type: z.string().max(80),
  handle: z.string().max(32),
  // The estate's own name for the resource (ARN, name, path) when the run's side table carries it.
  name: z.string().max(512).optional(),
});

const DashboardFindingAccount = z.strictObject({ id: z.string().max(12), alias: z.string().max(64).optional() });
const DASHBOARD_FINDING_RESOURCE_LIMIT = 20;

export const DashboardFinding = z.strictObject({
  fid: z.string().max(32),
  rule_id: z.string().max(16),
  title: z.string().max(200),
  severity: z.enum(["critical", "high", "medium", "low", "info"]),
  state: z.enum([
    "NEW",
    "CHANGED",
    "REOPENED",
    "PERSISTING",
    "OPEN",
    "UNOBSERVED",
    "RESOLVED",
    "SUPPRESSED",
    "BASELINE",
    "LEARNING",
    "SHADOW",
  ]),
  age_days: z.number().int().nonnegative(),
  first_seen: z.string().max(40),
  last_seen: z.string().max(40),
  account: DashboardFindingAccount,
  region: z.string().max(32).optional(),
  cluster: z.string().max(128).optional(),
  resources: z.array(DashboardResource).max(DASHBOARD_FINDING_RESOURCE_LIMIT),
  // The "Observed:" sentence with the estate's names in full (no ‹…› elision on this page).
  observed: z.string().max(2000),
  what: z.string().max(1000).optional(),
  why: z.string().max(1000).optional(),
  fix: z.string().max(1000).optional(),
  agent: z.string().max(16000).optional(),
  runbook: z.string().max(8).optional(),
  evidence: z.array(z.string().max(64)).max(BOARD_REFS),
  // The fields the finding cites on its first records (console/model/evidence-view.ts): its page reads those records
  // and shows the values that decided it, without reading the run's findings bundle. Optional so an older board parses.
  cited: z
    .array(z.strictObject({ ref: z.string().max(64), fields: z.array(z.string().max(160)).max(8) }))
    .max(6)
    .optional(),
  // For a row that counts bursts, when its latest burst began (facts.last_burst_at): the console shows the hourly row
  // over the full scan's while the hourly row has read a later burst (pages/findings.ts newerHourly).
  last_burst_at: z.string().max(40).optional(),
  // How many records the finding cites and how many actually match it, when either is more than the list above holds:
  // the page shows the refs boardRefs keeps and the first 20 resources, and a list that stops without saying so reads as
  // the whole join.
  evidence_cited: z.number().int().nonnegative().optional(),
  evidence_joined: z.number().int().nonnegative().optional(),
  resources_total: z.number().int().nonnegative().optional(),
  verdict: DashboardVerdict.optional(),
  // An open finding the owner has already dealt with and that asks for nothing today (run/digest.ts parkedOf): a
  // quarantine inside its watch, or an identity on the kept-idle-by-design list.
  parked: z.strictObject({ why: z.enum(["quarantine", "by_design"]), until: z.string().max(10).optional() }).optional(),
  // Why an UNOBSERVED finding is unobserved (run/digest.ts unobservedCause), when it is.
  cause: z.enum(["failure", "config", "policy", "build"]).optional(),
  suppression: z
    .strictObject({
      id: z.string().max(32),
      expires: z.string().max(40),
      owner: z.string().max(64),
      note: z.string().max(200).optional(),
    })
    .optional(),
});

/** The display reader accepts additional fields in stored finding rows and their account and resource records. */
export const DashboardDisplayFinding = z.object({
  ...DashboardFinding.shape,
  account: DashboardFindingAccount.strip(),
  resources: z.array(DashboardResource.strip()).max(DASHBOARD_FINDING_RESOURCE_LIMIT),
});

// The writer omits the unread cause when it assessed a cited direct NodePort path in this run.
export function isBoardNodePortAssessment(f: z.infer<typeof DashboardFinding>): boolean {
  return (
    f.rule_id === "V-014b" &&
    f.state === "UNOBSERVED" &&
    f.cause === undefined &&
    f.resources[0]?.type === "v1/Service" &&
    f.evidence.length >= 4
  );
}

// "Not re-checked", counted the one way every surface counts it: Overview, Runs, Findings and the stored board.
// A NodePort path assessment is a result the run read, so it is never counted here.
export function isNotRechecked(f: z.infer<typeof DashboardFinding>): boolean {
  return f.state === "UNOBSERVED" && !isBoardNodePortAssessment(f);
}

export function notRecheckedCount(findings: readonly z.infer<typeof DashboardFinding>[]): number {
  return findings.filter(isNotRechecked).length;
}

export const DashboardRunSummary = z.strictObject({
  run_id: z.string().max(32),
  started: z.string().max(40),
  state: z.string().max(16),
  layout: z.string().max(16),
  counts: z.strictObject({
    new: z.number().int().nonnegative(),
    changed: z.number().int().nonnegative(),
    reopened: z.number().int().nonnegative(),
    resolved: z.number().int().nonnegative(),
    open_critical: z.number().int().nonnegative(),
    open_high: z.number().int().nonnegative(),
    unobserved: z.number().int().nonnegative(),
    suppressed: z.number().int().nonnegative(),
    // Rows rules in shadow would have fired (policy/shadow.ts); optional so a history written before it parses.
    shadow: z.number().int().nonnegative().optional(),
    // The estate's own counts: Warden's checks on itself (rule V-025) left out, as every page counts the estate. The
    // counts above are the ledger's and include them. Absent on a run recorded before it was.
    estate: z
      .strictObject({
        new: z.number().int().nonnegative(),
        changed: z.number().int().nonnegative().optional(),
        reopened: z.number().int().nonnegative().optional(),
        unobserved: z.number().int().nonnegative().optional(),
        suppressed: z.number().int().nonnegative().optional(),
        resolved: z.number().int().nonnegative(),
        open_critical: z.number().int().nonnegative(),
        open_high: z.number().int().nonnegative(),
        open: z.number().int().nonnegative(),
      })
      .optional(),
  }),
  model: z.strictObject({
    asked: z.number().int().nonnegative(),
    verified: z.number().int().nonnegative(),
    disputed: z.number().int().nonnegative(),
    unsettled: z.number().int().nonnegative(),
    calls: z.number().int().nonnegative(),
    usd: z.number().nonnegative(),
  }),
  coverage_line: z.string().max(600),
});

// The state a run summary carries once a later run has set that run aside (state/manifest.ts): it wrote its manifest
// and stopped before the ledger recorded it.
export const STOPPED_RUN_STATE = "STOPPED";

export const DashboardHistory = z.strictObject({
  schema_version: z.literal(1),
  runs: z.array(DashboardRunSummary).max(400),
});
export type DashboardHistory = z.infer<typeof DashboardHistory>;

// Shadow mode and the precision ledger, one row per rule (policy/shadow.ts ruleStatusRows).
export const DashboardRuleStatus = z.strictObject({
  rule_id: z.string().max(16),
  status: z.enum(["shadow", "live"]),
  since: z.string().max(40),
  because: z.enum(["introduced", "seen", "bootstrap", "policy", "promoted", "demoted"]),
  shadow_days: z.number().int().nonnegative(),
  fired: z.number().int().nonnegative(),
  reviewed: z.number().int().nonnegative(),
  marked_false: z.number().int().nonnegative(),
  precision: z.number().min(0).max(1).nullable(),
  changed: z.enum(["promoted", "demoted"]).optional(),
});
export type DashboardRuleStatus = z.infer<typeof DashboardRuleStatus>;

export const StoredDashboard = z.strictObject({
  generated_at: z.string().max(40),
  run: z.strictObject({
    run_id: z.string().max(32),
    instance_id: z.string().max(64),
    started: z.string().max(40),
    finished: z.string().max(40),
    state: z.string().max(16),
    layout: z.string().max(16),
    degraded_by: z.array(z.string().max(64)).max(32),
  }),
  // The parent's sentences, as the Slack digest prints them (trust line, consequence, config fix lines, declared-gap
  // lines, the llm fine print); the page quotes them so the two surfaces never disagree.
  trust_line: z.string().max(600),
  consequence_line: z.string().max(600).optional(),
  config_lines: z.array(z.string().max(400)).max(40),
  declared_lines: z.array(z.string().max(400)).max(40),
  model_line: z.string().max(200).optional(),
  coverage: z.strictObject({
    organization: OrganizationObservation.optional(),
    // The replayed attack this build detects (src/replay): steps caught out of every step it knows, and the ones it
    // declares it cannot yet see. Optional so a board written before the harness parses.
    attack_replay: z
      .strictObject({
        scenario: z.string().max(64),
        detected: z.number().int().nonnegative(),
        total: z.number().int().nonnegative(),
        gaps: z.array(z.string().max(64)).max(64),
      })
      .optional(),
    accounts: z.tuple([z.number().int(), z.number().int()]),
    regions: z.tuple([z.number().int(), z.number().int()]),
    // Clusters read from inside, over every cluster discovery returned. The denominator is the estate,
    // never the readable part of it.
    clusters: z.tuple([z.number().int(), z.number().int()]),
    // The same denominator from the AWS side. Optional so an older board still parses as a baseline; the
    // pages fall back to the one ratio when it is absent.
    clusters_from_aws: z.tuple([z.number().int(), z.number().int()]).optional(),
    // One row per cluster in the estate, so the console can name all of them and say how each was read. Never a filter
    // and never the register's list: a cluster nobody reads has a row here like any other.
    cluster_rows: z
      .array(
        z.strictObject({
          account: z.string().max(12),
          region: z.string().max(32),
          name: z.string().max(128),
          observation: z.string().max(16),
          observed_from_aws: z.boolean(),
          inside_read_at: z.string().max(40).optional(),
          inside_attempted_at: z.string().max(40).optional(),
          inside_reason: z.string().max(48).optional(),
        }),
      )
      .max(200)
      .optional(),
    collectors: z.tuple([z.number().int(), z.number().int()]),
    controls: z.strictObject({ pass: z.number().int(), fail: z.number().int(), na: z.number().int() }),
    receipts: z
      .array(
        z.strictObject({
          collector: z.string().max(32),
          account: z.string().max(12),
          region: z.string().max(32).optional(),
          cluster: z.string().max(128).optional(),
          status: z.string().max(16),
          reason: z.string().max(48).optional(),
          // The call behind a reason (render/layouts.ts receiptDetail). Optional so an older board parses.
          detail: z.string().max(200).optional(),
          // Services named as not open from this install in this scope (model/receipt.ts ENDPOINT_NOT_OPEN).
          not_open: z.array(z.string().max(48)).max(16).optional(),
          // Services whose listed regional host had no address (model/receipt.ts ENDPOINT_UNRESOLVED).
          unresolved: z.array(z.string().max(48)).max(16).optional(),
        }),
      )
      .max(2000),
  }),
  accounts: z.array(z.strictObject({ id: z.string().max(12), alias: z.string().max(64).optional() })).max(200),
  // Every finding on today's board: NEW/CHANGED/REOPENED/PERSISTING/OPEN/UNOBSERVED/SUPPRESSED, and today's RESOLVED.
  findings: z.array(DashboardFinding).max(5000),
  // Optional so a board written before shadow mode parses.
  rules: z.array(DashboardRuleStatus).max(128).optional(),
  suppressions_expiring: z
    .array(
      z.strictObject({
        id: z.string().max(32),
        rule_id: z.string().max(16),
        owner: z.string().max(64),
        days_left: z.number().int(),
      }),
    )
    .max(100),
  links: z.strictObject({
    bundle_url: z.string().max(400),
    board_url: z.string().max(400),
    run_page_url: z.string().max(400),
    switch_role_url: z.string().max(400).optional(),
    runbooks_url: z.string().max(400).optional(),
  }),
  footer: z.strictObject({
    image_digest: z.string().max(80),
    rulepack_version: z.string().max(32),
    policy_git_sha: z.string().max(40),
    policy_hash: z.string().max(64),
    schedule: z.string().max(64).optional(),
  }),
  // The history including today's summary, appended by the caller before rendering.
  history: DashboardHistory,
  // Findings past the input cap, worst first: never dropped in silence (the page says how many are in the bundle).
  findings_truncated: z.number().int().nonnegative().optional(),
  // The install's detector packs (policy.detectors.packs): the board sweeps what Slack sweeps.
  detector_packs: z.array(DetectorPack).min(1).optional(),
  // When setup opened: the CreatedDate of the edge's bootstrap secret while it exists and is not deleted, else null.
  setup_open_since: z.string().max(40).nullable().optional(),
  console_dns_unchecked: z.literal(true).optional(),
});

export const DashboardExtras = z.strictObject({
  // Observed resource counts per pack in the registry whose rules read a kind this run observed (adopted or not).
  pack_inputs: z
    .array(
      z.strictObject({
        pack: z.string().min(1).max(64),
        kind: z.string().min(1).max(64),
        observed: z.number().int().min(0),
      }),
    )
    .max(64)
    .optional(),
  // Outside accounts from open V-009, V-023 and V-027 findings that a keeper can review as known-good candidates.
  known_good_candidates: z
    .array(
      z.strictObject({
        account: AccountId,
        rule_id: z.enum(["V-009", "V-023", "V-027"]),
        fid: FindingId,
      }),
    )
    .max(50)
    .optional(),
});
export const DashboardInput = StoredDashboard.extend({
  ...DashboardExtras.shape,
  extras_reason: DetailFailure.optional(),
  extras_unread: z.literal(true).optional(),
});
export type DashboardInput = z.infer<typeof DashboardInput>;

export interface DashboardPages {
  index: string;
  run: string;
  // Detector hits elided from the pages, by detector; empty when the sweep found nothing.
  elided: Record<string, number>;
}
