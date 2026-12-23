import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { z } from "zod";
import { BlastRadius, Case, LiveSnapshot, PqReadinessDoc, PqReadinessOutcome } from "../src/console/model/cases.js";
import { InstallCheckRecord } from "../src/console/model/install-checks.js";
import { reachFields, SnapshotReach } from "../src/console/model/reach-storage.js";
import { InventoryExtras, StoredInventory } from "../src/footprint/record.js";
import { LaneCountedHitsRecord } from "../src/lane/counted-hits.js";
import { CustomObligationRecord } from "../src/lane/custom-obligation.js";
import {
  EventAdmissionRecord,
  EventOutcomeRecord,
  EventRuleAnswerRecord,
  EventWorkIndex,
} from "../src/lane/event-outcome.js";
import { CallToPlanRecord, ContainTimelineRecord } from "../src/lane/latency.js";
import { DashboardAccountReads } from "../src/model/account-reads.js";
import { AgentMemory } from "../src/model/agent-memory.js";
import { AgentsAddendum, AgentsResult } from "../src/model/agents-result.js";
import { BehavioralAggregates, ExcludedIndex, ExcludedSet } from "../src/model/aggregates.js";
import { SweepState } from "../src/model/blast-sweep.js";
import { CaseIndex, CasesCurrent } from "../src/model/case-index.js";
import { RunCheckpoint } from "../src/model/checkpoint.js";
import { EmberRegistry, ScannerSecrets, WardenConfig } from "../src/model/config.js";
import { EnrolmentHead, EnrolmentRecord } from "../src/model/enrolment.js";
import { EvidenceRecord } from "../src/model/evidence.js";
import { LaneCustomHitsRecord } from "../src/model/lane-custom-hits.js";
import { RunLedgerRecord, RunObjectsList } from "../src/model/ledger.js";
import { SnapshotManifest } from "../src/model/manifest.js";
import { DashboardReadManagement } from "../src/model/read-management.js";
import { ResolvedIndex, RevocationHistory } from "../src/model/resolved.js";
import { RuleSummary } from "../src/model/rule-summary.js";
import { RunContain } from "../src/model/run-contain.js";
import { RunDeliveryRecord } from "../src/model/run-delivery.js";
import { MeasureRequest, PreviewRequest, RunRequest, RunRequestRecord, RunStart } from "../src/model/run-request.js";
import { ScopedHistory } from "../src/model/scoped-history.js";
import { AdvisoryNoticeOutbox } from "../src/notify/advisory-notice.js";
import { AlertCheckpoint, AlertHistory } from "../src/notify/alert-publishes.js";
import { CaseNoticeLedger } from "../src/notify/case-notice.js";
import { CaseNoticeIntent, CaseNoticeOutbox } from "../src/notify/case-outbox-shapes.js";
import { DeliveryBook } from "../src/notify/delivery.js";
import { FirstNoticeBatch } from "../src/notify/first-notices.js";
import { CountersRead } from "../src/obs/counters.js";
import { DiedRun, RunTelemetry } from "../src/obs/telemetry.js";
import { LiveRecord, PostureRecord } from "../src/posture/store.js";
import { STORES } from "../src/release/text.js";
import { DashboardExtras, DashboardHistory, StoredDashboard } from "../src/render/dashboard-types.js";
import { PreviewFile } from "../src/rules/custom/preview.js";
import { RulesUpgradeRecord } from "../src/rules/custom/upgrade.js";
import { FlightMarker } from "../src/run/agents/ports.js";
import { StartedMarker } from "../src/run/agents/result.js";
import { CaseEvidencePage } from "../src/run/case-review.js";
import { CadenceStateShape } from "../src/run/tick.js";
import { TickRecords } from "../src/run/tick-records.js";
import { TickVulnHits } from "../src/run/tick-vuln-hits.js";
import { KnowledgeState } from "../src/run/vuln-chain.js";
import { WriteOutcome } from "../src/state/optional-details.js";
import { ConsoleIntentKey, FindingsBoard, PostRecord, Snapshot, UnrecordedRun } from "../src/state/s3.js";
import { OpenState } from "../src/vulns/open.js";
import { VulnInventoryDoc, VulnViewDoc } from "../src/vulns/read.js";

// Every shape a release persists, by the store it is persisted in, and the store's schema numbers. A store's `writes`
// rises in the release that first writes a shape the previous release's reader refuses; `reads_min` rises only when a
// release stops reading an older shape. tools/store-schemas.json holds the decided numbers and each shape's
// fingerprint; tools/store-schemas.test.ts fails when a shape moves and the table was not decided again.

export type Store = (typeof STORES)[number];
/** A shape's fingerprint input: its validator, or the source of the hand-written readers (files, or directories). */
export type Shape = z.ZodType | { readonly sources: readonly string[] };

export const consoleStoredShapes = {
  "live snapshot": LiveSnapshot.omit({ pq_readiness: true }).extend({
    cases: Case.extend({
      blast_radius: BlastRadius.omit(reachFields),
    })
      .array()
      .max(50),
    advisory_cases: Case.extend({ origin: z.literal("model-found"), blast_radius: BlastRadius.omit(reachFields) })
      .array()
      .max(30)
      .optional(),
  }),
  "snapshot reach": SnapshotReach,
  "snapshot pq readiness": PqReadinessDoc,
  "snapshot pq readiness outcome": PqReadinessOutcome,
  footprint: StoredInventory,
  "footprint extras": InventoryExtras,
  dashboard: StoredDashboard,
  "dashboard extras": DashboardExtras,
  "install check result": InstallCheckRecord,
  "lane counted hits": LaneCountedHitsRecord,
  "run delivery": RunDeliveryRecord,
  "blast sweep": SweepState,
};

export const SHAPES: Readonly<Record<Store, Readonly<Record<string, Shape>>>> = {
  authority: {
    records: {
      sources: ["src/authority/kernel/body.ts", "src/authority/kernel/record.ts", "src/authority/kernel/kinds/"],
    },
  },
  config: {
    "config.yaml": WardenConfig,
    "scanner secrets": ScannerSecrets,
    "ember registry": EmberRegistry,
    "egress.json": { sources: ["src/egress/config.ts"] },
  },
  ledger: {
    "run ledger record": RunLedgerRecord,
  },
  state: {
    ...consoleStoredShapes,
    "optional write outcome": WriteOutcome,
    "run manifest": SnapshotManifest,
    "run post record": PostRecord,
    "run start": RunStart,
    "run objects": RunObjectsList,
    "run telemetry": RunTelemetry,
    "run checkpoint": RunCheckpoint,
    "run excluded set": ExcludedSet,
    "run rule summary": RuleSummary,
    "run case index": CaseIndex,
    "run contain": RunContain,
    "died run": DiedRun,
    "unrecorded run": UnrecordedRun,
    "vuln view": VulnViewDoc,
    "vuln inventory": VulnInventoryDoc,
    snapshot: Snapshot,
    "findings board": FindingsBoard,
    evidence: EvidenceRecord,
    "behavioural aggregates": BehavioralAggregates,
    "scoped behaviour history": ScopedHistory,
    "excluded index": ExcludedIndex,
    "resolved index": ResolvedIndex,
    "revocation history": RevocationHistory,
    "cases current": CasesCurrent,
    "case evidence page": CaseEvidencePage,
    counters: CountersRead,
    "rules upgrade": RulesUpgradeRecord,
    "case notices": CaseNoticeLedger,
    "case notice intent": CaseNoticeIntent,
    "alert publication history": AlertHistory,
    "alert publication checkpoint": AlertCheckpoint,
    "case notice outbox": CaseNoticeOutbox,
    "advisory notice outbox": AdvisoryNoticeOutbox,
    "delivery book": DeliveryBook,
    "encrypted first Notice batch": FirstNoticeBatch,
    "posture assurance": PostureRecord,
    "posture live": LiveRecord,
    "vuln knowledge": KnowledgeState,
    "vuln open": OpenState,
    cadence: CadenceStateShape,
    "dashboard history": DashboardHistory,
    // Separate per-run projection keys. Alpha.2 reads the original dashboard and ignores these objects.
    "dashboard account reads": DashboardAccountReads,
    "dashboard management reads": DashboardReadManagement,
    "console run request": RunRequest,
    "console preview request": PreviewRequest,
    "console measure request": MeasureRequest,
    "requested run": RunRequestRecord,
    preview: PreviewFile,
    "console intent key": ConsoleIntentKey,
    "operator head": EnrolmentHead,
    "operator record": EnrolmentRecord,
    "agent memory": AgentMemory,
    "agent result": AgentsResult,
    "agent addendum": AgentsAddendum,
    "agent started": StartedMarker,
    "agent flight": FlightMarker,
    tick: TickRecords,
    "tick vulns": TickVulnHits,
    "lane receipt": { sources: ["src/lane/receipt.ts"] },
    "lane window": { sources: ["src/lane/window.ts"] },
    "lane customer obligation": CustomObligationRecord,
    "lane obligation limits": { sources: ["src/lane/custom-obligation.ts", "src/model/lane-custom-hits.ts"] },
    "lane event admission": EventAdmissionRecord,
    "lane event outcome": EventOutcomeRecord,
    "lane event outcome index": EventWorkIndex,
    "lane event rule answer": EventRuleAnswerRecord,
    "lane objects": { sources: ["src/lane/drain.ts"] },
    "defend records": {
      sources: [
        "src/verifier/parse.ts",
        "src/verifier/signed-request.ts",
        "src/verifier/actions/table.ts",
        "src/defend/creation-history-contract.ts",
        "src/verifier/plan/records.ts",
        "src/verifier/intake/event-index.ts",
        "src/verifier/intake/index.ts",
        "src/verifier/standing/night-baseline.ts",
        "src/rules/clauses/creator-digest.ts",
        "src/verifier/confirm.ts",
        "src/verifier/judge/plan-caps.ts",
      ],
    },
    "creator history pointer": {
      sources: [
        "src/rules/clauses/creation-history-record.ts",
        "src/rules/clauses/creation-history.ts",
        "src/authority/kernel/canon.ts",
        "src/authority/kernel/strictjson.ts",
        "src/authority/kernel/kinds/read.ts",
        "src/defend/creation-history-contract.ts",
      ],
    },
    "creator history generation": {
      sources: [
        "src/rules/clauses/creation-history-record.ts",
        "src/rules/clauses/creation-history.ts",
        "src/authority/kernel/canon.ts",
        "src/authority/kernel/strictjson.ts",
        "src/authority/kernel/kinds/read.ts",
      ],
    },
    "creator history slice": {
      sources: [
        "src/rules/clauses/creation-history-record.ts",
        "src/rules/clauses/creation-history.ts",
        "src/authority/kernel/canon.ts",
        "src/authority/kernel/strictjson.ts",
        "src/authority/kernel/kinds/read.ts",
      ],
    },
    "defend heartbeat": { sources: ["src/verifier/heartbeat.ts"] },
    "case proposals": {
      sources: ["src/run/plan-proposals.ts", "src/defend/case-input.ts", "src/lane/proposal-output.ts"],
    },
    "posture facts": { sources: ["src/posture/assurance.ts"] },
    "authority last known good": { sources: ["src/authority/lkg.ts"] },
    "removal attempts": { sources: ["src/gate/retire/freeze-attempt.ts"] },
    "uninstall progress": { sources: ["src/footprint/uninstall-progress.ts", "src/footprint/uninstall-namespace.ts"] },
    "lane call to plan": CallToPlanRecord,
    "lane custom hits": LaneCustomHitsRecord,
    "defend timeline": ContainTimelineRecord,
  },
};

/** A field a validator leaves unchecked (`{}` in its JSON Schema), by store/shape and path, and the shape that reads it. */
export const OPAQUE: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  "state/live snapshot": { "/properties/plans/items/properties/plan": "defend records" },
  "state/posture assurance": { "/properties/facts": "posture facts" },
};

const ROOT = fileURLToPath(new URL("..", import.meta.url));

/** The validator's input JSON Schema, with each regex's flags and each unchecked field marked. */
function schemaOf(s: z.ZodType): unknown {
  return z.toJSONSchema(s, {
    io: "input",
    unrepresentable: "any",
    override: ({ zodSchema, jsonSchema }) => {
      const def = (zodSchema as unknown as { _zod: { def: { type: string; checks?: unknown[] } } })._zod.def;
      const flags = (def.checks ?? [])
        .map((c) => (c as { _zod?: { def?: { pattern?: unknown } } })._zod?.def?.pattern)
        .filter((p): p is RegExp => p instanceof RegExp && p.flags !== "")
        .map((p) => p.flags);
      const j = jsonSchema as Record<string, unknown>;
      if (flags.length > 0) j.pattern_flags = flags;
      if (def.type === "custom" || def.type === "unknown" || def.type === "any") j.opaque = def.type;
    },
  });
}

/** JSON with keys (and required keys) sorted, descriptions dropped: the hash never moves with key order or prose. */
function sorted(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sorted);
  if (v !== null && typeof v === "object") {
    const o = v as Record<string, unknown>;
    // A string under `description` is prose; a property named description holds a schema object.
    return Object.fromEntries(
      Object.keys(o)
        .filter((k) => !(k === "description" && typeof o[k] === "string"))
        .sort()
        .map((k) => [k, k === "required" && Array.isArray(o[k]) ? [...(o[k] as string[])].sort() : sorted(o[k])]),
    );
  }
  return v;
}

/** The files a source entry names: each file, and every non-test `.ts` file directly in each directory, sorted. */
function files(sources: readonly string[]): string[] {
  return sources.flatMap((p) =>
    statSync(join(ROOT, p)).isDirectory()
      ? readdirSync(join(ROOT, p))
          .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"))
          .sort()
          .map((f) => `${p}${f}`)
      : [p],
  );
}

/** Code's tokens without comments or whitespace: they move with any code, never with a comment. */
export function tokensOf(text: string): string {
  const scan = ts.createScanner(ts.ScriptTarget.Latest, true, ts.LanguageVariant.Standard, text);
  const out: string[] = [];
  for (let k = scan.scan(); k !== ts.SyntaxKind.EndOfFileToken; k = scan.scan()) out.push(scan.getTokenText());
  return out.join("\n");
}

/**
 * sha256 of the shape's own schema: the validator's input JSON Schema (keys, enum members, patterns and their flags,
 * optionality; input, so a field behind a transform keeps its pattern), or its readers' code. Comments never reach it.
 */
export function fingerprint(s: Shape): string {
  const doc =
    s instanceof z.ZodType
      ? JSON.stringify(sorted(schemaOf(s)))
      : files(s.sources)
          .map((f) => `${f}\n${tokensOf(readFileSync(join(ROOT, f), "utf8"))}`)
          .join("\n");
  return createHash("sha256").update(doc).digest("hex");
}

/** The JSON paths of a validator's unchecked fields. */
export function opaquePaths(s: Shape): string[] {
  if (!(s instanceof z.ZodType)) return [];
  const out: string[] = [];
  const walk = (v: unknown, path: string) => {
    if (Array.isArray(v)) {
      for (const [i, x] of v.entries()) walk(x, `${path}/${i}`);
    } else if (v !== null && typeof v === "object") {
      if ("opaque" in v) out.push(path);
      for (const [k, x] of Object.entries(v)) walk(x, `${path}/${k}`);
    }
  };
  walk(schemaOf(s), "");
  return out.sort();
}

export type Numbers = { writes: number; reads_min: number };
export type StoreRow = Numbers & { shapes: Record<string, string> };
export type Table = {
  stores: Record<Store, StoreRow>;
  released: { release: string; schema: Record<Store, Numbers> }[];
};

export const TABLE_PATH = fileURLToPath(new URL("./store-schemas.json", import.meta.url));

export function readTable(path = TABLE_PATH): Table {
  return JSON.parse(readFileSync(path, "utf8")) as Table;
}

/** Each shape whose fingerprint differs from the table, or that only one side names, as one sentence. */
export function staleShapes(t: Table, shapes = SHAPES): string[] {
  const out: string[] = [];
  for (const store of STORES) {
    const pinned = t.stores[store]?.shapes ?? {};
    const live = shapes[store];
    for (const [name, shape] of Object.entries(live)) {
      const now = fingerprint(shape);
      if (pinned[name] === undefined)
        out.push(`${store} store: shape "${name}" is not in the table (fingerprint ${now})`);
      else if (pinned[name] !== now) {
        out.push(`${store} store: shape "${name}" changed (fingerprint ${now}, the table has ${pinned[name]})`);
      }
    }
    for (const name of Object.keys(pinned)) {
      if (!(name in live)) out.push(`${store} store: shape "${name}" is in the table but not persisted`);
    }
  }
  return out;
}

/** Each number that is not a positive integer, has reads_min above writes, or is below a released one. */
export function numberFaults(t: Table): string[] {
  const out: string[] = [];
  for (const [n, r] of t.released.entries()) {
    const before = t.released[n - 1];
    for (const store of STORES) {
      const [a, b] = [before?.schema[store], r.schema[store]];
      if (a !== undefined && b !== undefined && (b.writes < a.writes || b.reads_min < a.reads_min)) {
        out.push(`${store} store: ${r.release}'s numbers are below ${before?.release}'s`);
      }
    }
  }
  for (const store of STORES) {
    const row = t.stores[store];
    const ok = (n: unknown) => Number.isSafeInteger(n) && (n as number) >= 1;
    if (row === undefined || !ok(row.writes) || !ok(row.reads_min)) {
      out.push(`${store} store: writes and reads_min must be positive integers`);
      continue;
    }
    if (row.reads_min > row.writes)
      out.push(`${store} store: reads_min ${row.reads_min} is above writes ${row.writes}`);
    for (const r of t.released) {
      const was = r.schema[store];
      if (was === undefined) continue;
      if (row.writes < was.writes)
        out.push(`${store} store: writes ${row.writes} is below ${r.release}'s ${was.writes}`);
      if (row.reads_min < was.reads_min) {
        out.push(`${store} store: reads_min ${row.reads_min} is below ${r.release}'s ${was.reads_min}`);
      }
    }
  }
  return out;
}

/** The numbers in the form the release facts' `schema` takes, one line of JSON. */
export function factsSchema(t: Table): string {
  return `${JSON.stringify(Object.fromEntries(STORES.map((s) => [s, { writes: t.stores[s].writes, reads_min: t.stores[s].reads_min }])))}\n`;
}

export const DECIDE_AGAIN =
  "decide that store's writes and reads_min again (a new key in a strict object, a new enum member or a changed pattern raises writes; reads_min rises only when an older shape stops being read), then update tools/store-schemas.json (store-schemas.ts shapes prints every fingerprint now)";

// store-schemas.ts facts: prints the release facts' `schema` from the table, after checking the table still matches
// every persisted shape (exit 1, with each difference, when it does not). store-schemas.ts shapes: every fingerprint.
/** Every shape's fingerprint now, by store, in the table's form. */
export function currentShapes(shapes = SHAPES): Record<Store, Record<string, string>> {
  return Object.fromEntries(
    STORES.map((s) => [
      s,
      Object.fromEntries(
        Object.keys(shapes[s])
          .sort()
          .map((n) => [n, fingerprint(shapes[s][n] as Shape)]),
      ),
    ]),
  ) as Record<Store, Record<string, string>>;
}

export function main(argv: string[], write: (s: string) => void, table = readTable()): number {
  if (argv.length === 1 && argv[0] === "shapes") {
    write(`${JSON.stringify(currentShapes(), null, 2)}\n`);
    return 0;
  }
  if (argv[0] !== "facts" || argv.length !== 1) {
    write("usage: store-schemas.ts facts | shapes\n");
    return 1;
  }
  const faults = [...staleShapes(table), ...numberFaults(table)];
  if (faults.length > 0) {
    write(
      `store-schemas: the table is out of date:\n${faults.map((f) => `  ${f}\n`).join("")}For each, ${DECIDE_AGAIN}.\n`,
    );
    return 1;
  }
  write(factsSchema(table));
  return 0;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
