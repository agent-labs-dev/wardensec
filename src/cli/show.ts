import type { LoadedConfig } from "../model/config.js";
import { UsageError, WardenError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { type Finding, RuleId } from "../model/finding.js";
import { countOpenFindings } from "../model/finding-counts.js";
import { clusterObservation } from "../model/manifest.js";
import { isOwnFinding } from "../model/own-finding.js";
import { Eid, FindingId, type FindingId as FindingIdT, Gid, RunId, SuppressionId, Tid } from "../model/primitives.js";
import { type CollectorReceipt, receiptReadGaps } from "../model/receipt.js";
import type { Suppression } from "../model/suppression.js";
import { applySuppressions, type SuppressionOutcome } from "../policy/bind.js";
import { keyPostureWords } from "../render/key-posture.js";
import { clusterRatioNote, clusterRatios } from "../render/layouts.js";
import { catalogEntry, loadCatalog } from "../rules/catalog.js";
import {
  type EvidenceScan,
  evidenceLines,
  originalEvidenceRefs,
  projectEvent,
  projectEvidence,
  projectedScalars,
  projectRecord,
  projectRecordScope,
  safeEvidenceText,
  scanRecordedFinding,
  trailEvidenceRefs,
} from "../rules/evidence-view.js";
import {
  BundleReader,
  type EventView,
  type EvidenceView,
  type FindingView,
  type GroupView,
  type RunView,
  type SuppressionView,
} from "../state/show.js";
import { type BundleDeps, bundleUri, openStore, pretty, SEP, short } from "./bundle.js";
import { noticeRefusals } from "./read-refusal.js";
import type { CommandHandler } from "./types.js";

// `warden show <id>`: the bundle reader. Prints what the state bucket holds for an id — handles, keyed hashes and
// enum tokens, never a value (the bundle carries none) — and exits 1 when the id is unknown.

const DAY_MS = 24 * 3600 * 1000;

function notFound(id: string, where: string, reader: BundleReader): WardenError {
  return new WardenError("NOT_FOUND", ExitCode.FAILED, `${id}: not found in ${where} (${bundleUri(reader.store)})`);
}

function whenLatest(latest: boolean): string {
  return latest ? "latest bundle" : "older bundle";
}

function receiptScope(r: CollectorReceipt): string {
  return `${r.account}/${r.cluster ?? r.region ?? "?"}`;
}

function countBy<T>(items: readonly T[], key: (t: T) => string): string {
  const counts = new Map<string, number>();
  for (const item of items) counts.set(key(item), (counts.get(key(item)) ?? 0) + 1);
  return [...counts.entries()]
    .sort()
    .map(([k, n]) => `${k} ${n}`)
    .join(SEP);
}

export function renderRun(v: RunView): string {
  const lines: string[] = [];
  const m = v.manifest;
  if (m === null) {
    lines.push(`run ${v.run_id}${SEP}no manifest (crashed before step 10b)${SEP}${whenLatest(v.latest)}`);
  } else {
    lines.push(
      `run ${m.run_id}${SEP}${m.state}${SEP}started ${m.started}${SEP}finished ${m.finished}${SEP}${whenLatest(v.latest)}`,
    );
    const baseline = m.coverage.receipts.some((r) =>
      r.read_observations?.some((read) => read.subject === "baseline_history" && read.status === "unread"),
    )
      ? "baseline not compared in this run"
      : `baseline ${m.baseline_run_id ?? "none"} (${m.baseline_status})`;
    lines.push(
      `${baseline}${SEP}chain ${short(m.prev_chain_hash)}→${short(m.chain_hash)}${SEP}report ${short(m.report_hash)}${SEP}repost_next ${m.repost_next}`,
    );
    const c = m.coverage;
    const regions = Object.values(c.regions_by_account).reduce((n, r) => n + r.length, 0);
    // Both ratios over the discovered count, the same two the digest and the console print.
    const ratios = clusterRatios(c);
    const clusters = `clusters ${clusterRatioNote(ratios)}`;
    const receipts = c.receipts.map((r) => {
      const gaps = receiptReadGaps(r);
      return { receipt: r, gaps, status: r.status === "OK" && gaps.length > 0 ? "PARTIAL" : r.status };
    });
    lines.push(
      `coverage: accounts ${c.accounts.length}${SEP}regions ${regions}${SEP}${clusters}${SEP}collectors ${c.planned_collectors.join(",") || "none planned"}${SEP}receipts ${countBy(receipts, (r) => r.status) || "none"}${SEP}controls pass ${c.controls.pass} fail ${c.controls.fail} na ${c.controls.na}${SEP}org ${c.org_mode}`,
    );
    // One line per cluster, named, with how it was read: the CLI answers "which clusters, read how" without a console.
    // A cluster can be dark here, but it can never be absent.
    for (const x of c.clusters) {
      const inside =
        x.inside_read_at !== undefined ? `inside ${x.inside_read_at}` : `inside none (${x.inside_reason ?? "unknown"})`;
      lines.push(
        `cluster ${x.account}/${x.region}/${x.name}${SEP}${clusterObservation(x)}${SEP}aws ${x.observed_from_aws === true ? "OK" : "not confirmed"}${SEP}${inside}`,
      );
    }
    for (const { receipt: r, gaps, status } of receipts) {
      if (status === "OK") continue;
      const scope = `${r.collector} ${receiptScope(r)}`;
      lines.push(`receipt ${scope} ${status}${r.reason === undefined ? "" : ` ${r.reason}`}`);
      for (const { detail } of gaps) lines.push(`  ${detail}`);
    }
    lines.push(
      `evidence_index: ${Object.keys(m.evidence_index).length} records${SEP}events ${m.event_count} (${m.event_window.from} → ${m.event_window.to})`,
    );
  }
  const p = v.post;
  if (p === null) lines.push("post: none — unconfirmed delivery (the successor re-posts the NEW set once)");
  else {
    lines.push(
      `post: ${p.push_status} at ${p.posted_at}${SEP}attempts ${p.attempts}${SEP}payloads ${p.payloads}${SEP}digest ${short(p.digest_sha256)}`,
    );
  }
  const b = v.board;
  if (b === null) lines.push("board: absent");
  else {
    const estate = b.findings.filter((f) => !isOwnFinding(f));
    const { open, by } = countOpenFindings(estate, (f) => f.severity.assigned);
    const self = b.findings.length - estate.length;
    lines.push(
      `board: ${open} open of ${estate.length} estate findings (${by.critical} critical, ${by.high} high)${SEP}${self} Warden self-check rows${SEP}${countBy(estate, (f) => f.state) || "empty"}${SEP}report ${short(b.report_hash)}`,
    );
  }
  if (m !== null) {
    const { evidence_index: _index, ...rest } = m;
    lines.push("manifest (evidence_index omitted):", pretty(rest).trimEnd());
  }
  return `${lines.join("\n")}\n`;
}

function findingLine(f: Finding): string {
  return `${f.finding_id}${SEP}${f.rule_id}${SEP}${f.state}${SEP}${f.severity.assigned}${SEP}${f.title}`;
}

export function renderFinding(
  v: FindingView,
  origin?: { scan: EvidenceScan; records: FindingView["cited"] },
  events?: EventView["record"][],
): string {
  const f = v.finding;
  const evidence = projectEvidence(f, {
    records: v.cited,
    missing: v.scan && scanRecordedFinding(v.scan, f) ? v.missing : [],
    events,
    ...(v.scan === undefined ? {} : { scan: v.scan }),
    ...(origin === undefined ? {} : { origin }),
  });
  const scope = [
    `account ${evidence.scope?.account ?? "Unknown"}`,
    ...(evidence.scope?.region == null ? [] : [`region ${evidence.scope.region}`]),
    ...(evidence.scope?.cluster == null ? [] : [`cluster ${evidence.scope.cluster}`]),
  ].join(SEP);
  const lines = [
    `finding ${f.finding_id}${SEP}${f.rule_id} v${f.rule_version}${SEP}${f.title}`,
    `run ${v.run_id} (${whenLatest(v.latest)})${SEP}${f.state}${SEP}${f.severity.assigned} [${f.severity.floor}..${f.severity.ceiling}]${SEP}${scope}${SEP}first_seen ${f.first_seen}${SEP}last_seen ${f.last_seen}${SEP}age ${f.age_days} d`,
  ];
  if (f.resources.length > 0) {
    const events = new Map(evidence.sessions.map(({ resource, event }) => [resource, event]));
    const resources = f.resources.map((r) => {
      const event = r.type === "AWS::STS::Session" ? events.get(r.handle) : undefined;
      return `${r.handle} ${r.type} ${r.asset_class}${event === undefined ? "" : ` (${event})`}`;
    });
    lines.push(`resources: ${resources.join(SEP)}`);
  }
  if (f.suppression !== undefined) lines.push(`suppression: ${f.suppression.id} expires ${f.suppression.expires}`);
  if (f.group_id !== undefined) lines.push(`group: ${f.group_id}`);
  if (f.rule_id === "V-010") lines.push(...keyPostureWords(projectedScalars(f)));
  lines.push("Evidence:", ...evidenceLines(evidence));
  return `${lines.join("\n")}\n`;
}

export function renderEvidence(v: EvidenceView): string {
  const r = v.record;
  const scope = projectRecordScope(r.source);
  const cluster = scope.cluster === null ? "" : `${SEP}cluster ${scope.cluster}`;
  const lines = [
    `evidence ${r.eid}${SEP}${r.kind}${SEP}run ${v.run_id} (${whenLatest(v.latest)}, ${v.source === "evidence" ? "cited copy" : "snapshot"})`,
    `account ${scope.account}${SEP}region ${scope.region}${cluster}${SEP}${safeEvidenceText(r.source.api)} page ${r.source.page}${SEP}observed_at ${r.observed_at}${SEP}${safeEvidenceText(r.resource.type)} ${r.resource.handle}${SEP}asset ${r.asset_class}${SEP}ahash ${short(r.ahash)}`,
    pretty(projectRecord(r)).trimEnd(),
  ];
  return `${lines.join("\n")}\n`;
}

export function renderEvent(v: EventView): string {
  const t = v.record;
  const scope = projectRecordScope(t);
  const error = t.error_code === undefined ? "" : `${SEP}error ${safeEvidenceText(t.error_code)}`;
  const lines = [
    `event ${t.tid}${SEP}${safeEvidenceText(t.event_name)}${SEP}${safeEvidenceText(t.event_source)}${SEP}run ${v.run_id} (${whenLatest(v.latest)})`,
    `time ${t.time}${SEP}account ${scope.account}${SEP}region ${scope.region}${SEP}principal ${t.principal.handle} ${t.principal.type}${t.principal.is_deployer ? " deployer" : ""}${SEP}read_only ${t.read_only}${error}${SEP}src ${t.src.ip_class}${SEP}ua ${t.ua_class}`,
    pretty(projectEvent(t)).trimEnd(),
  ];
  return `${lines.join("\n")}\n`;
}

export function renderGroup(v: GroupView): string {
  const lines = [`group ${v.gid}${SEP}run ${v.run_id} (latest bundle)${SEP}${v.findings.length} findings`];
  for (const f of v.findings) lines.push(findingLine(f));
  return `${lines.join("\n")}\n`;
}

export function renderSuppression(
  s: Suppression,
  view: SuppressionView,
  outcomes: ReadonlyMap<FindingIdT, SuppressionOutcome>,
  now: Date,
): string {
  const left = Math.ceil((Date.parse(s.expires) - now.getTime()) / DAY_MS);
  const window = left > 0 ? `expires ${s.expires} (${left} d left)` : `expired ${s.expires}`;
  const lines = [
    `suppression ${s.id}${SEP}${s.rule_id}${SEP}${s.reason}${SEP}owner ${s.owner}${SEP}max ${s.max_severity}${SEP}${window}`,
  ];
  if (view.run_id === null) lines.push("board: no run in the bundle");
  else if (view.suppressed.length > 0) {
    lines.push(`run ${view.run_id}: applied to ${view.suppressed.map((f) => f.finding_id).join(", ")}`);
  } else if (view.matching.length === 0) {
    lines.push(`run ${view.run_id}: orphan — no finding carries this fingerprint (SUPPRESSION_ORPHAN, a V-025 line)`);
  } else {
    lines.push(`run ${view.run_id}: fingerprint present but not applied:`);
    for (const f of view.matching) lines.push(`  ${findingLine(f)}${SEP}${outcomes.get(f.finding_id) ?? "unknown"}`);
  }
  return `${lines.join("\n")}\n`;
}

export interface ShowDeps extends BundleDeps {
  now?: () => Date;
}

export async function showText(reader: BundleReader, config: LoadedConfig, id: string, now: Date): Promise<string> {
  if (FindingId.safeParse(id).success) {
    const v = await reader.finding(id);
    if (v === null) throw notFound(id, "the boards of the last runs", reader);
    const refs = originalEvidenceRefs(v.finding, v.cited);
    const trail = new Set(trailEvidenceRefs(v.finding));
    const own = v.scan !== undefined && scanRecordedFinding(v.scan, v.finding);
    const origin = !own && (refs.length || trail.size) ? await reader.originalEvidence(v, refs) : undefined;
    const run = own ? v.run_id : origin?.scan.run_id;
    const snapshot = run && trail.size ? await reader.store.getSnapshot(run).catch(() => null) : null;
    const events =
      snapshot && snapshot.run_id === run && snapshot.instance_id === config.config.instance_id
        ? snapshot.events.filter((event) => trail.has(event.tid))
        : undefined;
    return renderFinding(v, origin, events);
  }
  if (Eid.safeParse(id).success) {
    const v = await reader.evidence(id);
    if (v === null) throw notFound(id, "the cited records and the latest snapshot", reader);
    return renderEvidence(v);
  }
  if (Tid.safeParse(id).success) {
    const v = await reader.event(id);
    if (v === null) throw notFound(id, "the latest snapshots", reader);
    return renderEvent(v);
  }
  if (Gid.safeParse(id).success) {
    const v = await reader.group(id);
    if (v === null) throw notFound(id, "the latest board", reader);
    return renderGroup(v);
  }
  if (SuppressionId.safeParse(id).success) {
    const s = config.suppressions.find((x) => x.id === id);
    // a suppression is a signed ledger record; this command reads the configuration, which holds none of them.
    if (s === undefined) {
      throw new WardenError(
        "NOT_FOUND",
        ExitCode.FAILED,
        `${id}: not held by this configuration; suppressions are signed in the ledger: the console lists them under Settings, Exceptions`,
      );
    }
    const view = await reader.suppression(id, s.fingerprint);
    // The engine's own binding decides why a present fingerprint is not silenced (I8), on the same records.
    const outcomes = new Map<FindingIdT, SuppressionOutcome>();
    if (view.run_id !== null && view.matching.length > 0 && view.suppressed.length === 0) {
      const byEid = new Map<string, Awaited<ReturnType<BundleReader["citedRecords"]>>["records"][number]>();
      for (const f of view.matching) {
        for (const r of (await reader.citedRecords(view.run_id, f)).records) byEid.set(r.eid, r);
      }
      const report = applySuppressions(view.matching, [s], now.toISOString(), {
        records: { byEid: (eid) => byEid.get(eid) },
      });
      for (const d of report.decisions) outcomes.set(d.finding_id, d.outcome);
    }
    return renderSuppression(s, view, outcomes, now);
  }
  if (RunId.safeParse(id).success) {
    const v = await reader.run(id);
    if (v === null) throw notFound(id, "runs/", reader);
    return renderRun(v);
  }
  throw new UsageError(`show: ${id} is not a known id shape`);
}

export function makeShowCommand(deps: ShowDeps = {}): CommandHandler {
  return async (ctx) => {
    if (ctx.command.name !== "show") throw new UsageError("show handler invoked for another command");
    if (ctx.config === undefined) throw new UsageError("show needs a loaded configuration");
    const stdout = ctx.stdout ?? ((text: string) => void process.stdout.write(text));
    if (RuleId.safeParse(ctx.command.id).success) {
      const row = catalogEntry(loadCatalog(), ctx.command.id);
      if (row === undefined)
        throw new WardenError("NOT_FOUND", ExitCode.FAILED, `${ctx.command.id}: not in the built-in rule catalog`);
      stdout(`${row.id}${SEP}${row.title}\n${row.what}\n`);
      return { kind: "exit", code: ExitCode.OK };
    }
    const handle = openStore(ctx.config, ctx.env ?? process.env, ctx.log, deps);
    const seen: { refusal?: unknown } = {};
    const store = noticeRefusals(handle.store, seen);
    try {
      const reader = new BundleReader(store);
      const text = await showText(reader, ctx.config, ctx.command.id, deps.now?.() ?? new Date());
      if (seen.refusal !== undefined) throw seen.refusal;
      stdout(text);
      return { kind: "exit", code: ExitCode.OK };
    } catch (e) {
      if (seen.refusal !== undefined) throw seen.refusal;
      throw e;
    } finally {
      handle.close();
    }
  };
}

export const showCommand: CommandHandler = makeShowCommand();
