import { createHash } from "node:crypto";
import type { ProofOrderView } from "../../authority/kernel/kinds/proof.js";
import type { JsonValue } from "../../model/primitives.js";
import type { SealRequest } from "../attestor-fn.js";
import { ProofRenderError } from "../names.js";
import { orderFieldsOf, type ProofPlan, planOrder } from "../run-plan.js";
import type { RunState } from "../runner/tick.js";
import type { FootholdClass, RunFacts } from "../standard.js";
import { canonicalJson } from "../statement.js";
import type { Foothold as AttackFoothold, Pack, ProofRecord } from "../types.js";

// The attestor's seal input (attestor-fn.ts SealRequest), composed from what the run left and the install knows. Every
// field is read from a named source or refused: the run record (record.ts) from Warden's own state and the proof records
// bucket, the plan the keeper signed (checked against the signed order), the runner's state row (spend, stop, listers),
// the attestor's own start receipt, the folded ledger (licence, keepers, Defend), the release the install runs, and the
// Lake stores the run made. The attestor then holds the scope and the order to the ledger's own, so a wrong field here
// is refused there; and nothing here is a model's, or the keeper's word, or a default that makes a statement pass.

const sha256Hex = (s: string): string => createHash("sha256").update(s).digest("hex");

/** The Lake stores the run made, one per scope account, as the stores read found them. */
export interface RunStore {
  readonly account: string;
  readonly eventDataStoreId: string;
  readonly status: string;
}

export interface SealFacts {
  readonly order: ProofOrderView;
  /** The plan file the run was ordered from: its request names the footholds, the organisation and its size. */
  readonly plan: ProofPlan;
  readonly pack: Pack;
  readonly record: ProofRecord;
  readonly stores: readonly RunStore[];
  /** The runner's state row for the run. */
  readonly state: RunState;
  /** When the Proof log's receipt for the run's start commitment was issued; null when there is none. */
  readonly start_logged_at: string | null;
  readonly licence: { readonly id: string; readonly plan: string };
  readonly hub_account: string;
  readonly org_id: string;
  readonly domain: string | null;
  readonly release: { readonly version: string; readonly release_sig: string };
  readonly accounts_in_org: number;
  /** The clusters Watch covers in the estate, in or out of the order's scope. */
  readonly clusters_watched: number;
  readonly defend_on: boolean;
  readonly keepers: number;
  /** Whole days between the estate's first green Watch run and the window's opening. */
  readonly warm_days: number;
  readonly cloudtrail_validation: boolean;
  readonly partition: string;
  /** Fields the executor's redaction dropped, summed over the run's call log lines. */
  readonly fields_redacted: number;
  /** Earlier sealed runs of the cycle, oldest first, with each one's start commitment. */
  readonly previous: readonly {
    readonly id: string;
    readonly statement_sha256: string;
    readonly start_commitment: string;
    readonly window_from: string;
  }[];
}

const FOOTHOLD_ORDER: readonly FootholdClass[] = ["F1", "F2", "F3", "F4"];

/** The sources a log-shaped run reads: clean in the window unless a run's receipt for one was not OK. */
const SOURCES = ["cloudtrail-events", "cloudtrail-posture", "guardduty", "ec2", "eks-audit"] as const;

function footholdsOf(f: SealFacts): { inEstate: FootholdClass[]; list: RunFacts["footholds"] } {
  const ran = new Set<AttackFoothold>();
  for (const calls of Object.values(f.record.attacks)) for (const c of calls) ran.add(c.foothold);
  const present = new Set<FootholdClass>(ran);
  for (const h of f.plan.request.footholds) present.add(h.cls);
  if (f.plan.request.scope.clusters.length > 0) present.add("F1");
  const inEstate = FOOTHOLD_ORDER.filter((c) => present.has(c));
  return { inEstate, list: inEstate.map((c) => ({ class: c, ran: ran.has(c), change: null })) };
}

/** The Standard's run facts from the runner's row and the record. */
export function runFactsOf(f: SealFacts): RunFacts {
  const s = f.state;
  const lister = s.listers[s.listers.length - 1];
  if (lister === undefined) throw new ProofRenderError("the run has no lister result: teardown has not been proven");
  const calls = Object.values(f.record.attacks)
    .flat()
    .map((c) => c.at)
    .sort();
  const acts = new Set(
    f.record.ledger.filter((l) => l.kind === "applied" && l.action_id !== null).map((l) => l.action_id as string),
  );
  const signed = [...acts].filter((a) => f.record.keeper_signed_at[a] !== undefined).length;
  const { inEstate, list } = footholdsOf(f);
  return {
    footholds_in_estate: inEstate,
    footholds: list,
    // A run that ended at its window or on its own finish completed; a person's stop, the ceiling or a safety stop did not.
    completed: s.phase === "ended" && s.stop !== null && (s.stop.by === "done" || s.stop.by === "window"),
    start_logged_at: f.start_logged_at,
    first_attack_call_at: calls[0] ?? null,
    // Any active external-access finding on a scope resource stops the run (brief 6.4): a stop by the analyzer is one.
    external_access_findings: s.stop?.by === "analyzer" ? 1 : 0,
    safety_breach: s.safety_breach,
    spend_usd_cents: Math.ceil((s.spend_usd ?? Number.POSITIVE_INFINITY) * 100),
    teardown: {
      // The row keeps the lister's lines, not which source named each: any line left makes both counts non-zero.
      tagged_left: lister.left.length,
      create_rows_left: lister.left.length,
      lake_pending_deletion: f.stores.filter((x) => x.status === "PENDING_DELETION").length,
    },
    aws_anchor: s.anchor === "none" ? null : s.anchor,
    containment: { acts: acts.size, signed_by_keepers: signed },
  };
}

/** Composes the attestor's seal input for one finished run, or throws naming what is wrong. */
export function composeSealRequest(f: SealFacts): SealRequest {
  const o = f.order.order;
  // The plan must be the one that was signed, field for field, or its footholds and size are nobody's.
  const again = planOrder(f.plan);
  if (canonicalJson(again) !== canonicalJson(orderFieldsOf(o)))
    throw new ProofRenderError(`the plan file is not the one run ${o.run_id} was signed from`);
  if (sha256Hex(canonicalJson(f.pack as unknown as JsonValue)) !== o.pack_sha256)
    throw new ProofRenderError("the catalog this release carries is not the pack the order signed");
  if (f.record.run !== o.run_id) throw new ProofRenderError("the record is not this run's");
  if (f.state.run !== o.run_id) throw new ProofRenderError("the runner's state is not this run's");
  if (f.state.phase !== "ended") throw new ProofRenderError(`run ${o.run_id} has not ended (it is ${f.state.phase})`);

  const lake =
    o.anchor === "lake" ? f.stores.map((s) => ({ account: s.account, eventDataStoreId: s.eventDataStoreId })) : [];
  if (o.anchor === "lake") {
    const have = new Set(lake.map((s) => s.account));
    for (const a of o.scope.accounts)
      if (!have.has(a)) throw new ProofRenderError(`account ${a} has no Lake store of the run's to anchor on`);
  }
  const sources: Record<string, boolean> = {};
  for (const s of SOURCES) sources[s] = !f.record.runs.some((r) => r.receipts_not_ok.some((x) => x.collector === s));
  const facts = runFactsOf(f);
  const previous = [...f.previous].sort((a, b) => (a.window_from < b.window_from ? -1 : 1));
  const runFacts = facts;
  return {
    pack: f.pack,
    record: f.record,
    lake,
    id: `wdp-${o.run_id}`,
    assurance: "self-run",
    subject: {
      domain: f.domain,
      plan: f.licence.plan,
      hub_account: f.hub_account,
      org_id: f.org_id,
      licence_id: f.licence.id,
    },
    scope: {
      accounts: [...o.scope.accounts],
      regions: [...o.scope.regions],
      partition: f.partition,
      accounts_in_org: f.accounts_in_org,
      clusters_in_scope: o.scope.clusters.length,
      clusters_watched: f.clusters_watched,
    },
    release: { version: f.release.version, release_sig: f.release.release_sig },
    estate: {
      defend: f.defend_on,
      keepers: f.keepers,
      warm_days: f.warm_days,
      sources,
      cloudtrail_validation: f.cloudtrail_validation,
    },
    ...(previous.length === 0
      ? {}
      : {
          cycle: {
            first_run: previous[0]?.window_from ?? f.record.window.from,
            runs_in_cycle: previous.length + 1,
            previous: previous.map((p) => ({
              id: p.id,
              statement_sha256: p.statement_sha256,
              start_commitment: p.start_commitment,
            })),
          },
        }),
    // live_false_positives is left to the producer's own default: nothing in this tree computes it yet.
    fields_redacted: f.fields_redacted,
    lake_pending_deletion: runFacts.teardown.lake_pending_deletion,
    run_facts: runFacts,
  };
}
