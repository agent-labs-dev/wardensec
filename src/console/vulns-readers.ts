import { createHash } from "node:crypto";
import type { S3Client } from "@aws-sdk/client-s3";
import { CHECKED_SENTENCE } from "../agent/jobs/vulns.js";
import { basisId } from "../authority/kernel/effect.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { restJsonClient, restPath } from "../awslite/restjson.js";
import { struct } from "../awslite/shape.js";
import { clientOptions } from "../awslite/svc/service.js";
import { awsCredentials } from "../cli/authority.js";
import { AgentsResult } from "../model/agents-result.js";
import type { AdvisoriesFetchMode } from "../model/config.js";
import { type Finding, fingerprintFor, ruleMajor } from "../model/finding.js";
import type { KnowledgeRecord } from "../model/knowledge.js";
import { type SnapshotManifest, stateKeys } from "../model/manifest.js";
import type { RunId } from "../model/primitives.js";
import { VULN_NOTICE_RULES } from "../notify/vulns.js";
import { errorInfo } from "../obs/errors.js";
import type { ObsLog } from "../obs/log.js";
import { projectedScalars, projectRefs, projectScope } from "../rules/evidence-view.js";
import { resolveHomeRegion } from "../run/lifecycle.js";
import { FetchStatusSchema, STATUS_OBJECT } from "../run/vuln-chain.js";
import type { StateStore } from "../state/s3.js";
import {
  advisoryModelFromRun,
  type DetailInput,
  productsFromRun,
  resourceModelFromRun,
  whereFromRun,
} from "../vulns/detail.js";
import { vulnPageModel } from "../vulns/page-model.js";
import {
  type FirstMatch,
  isDated,
  readFeedState,
  readFirstMatch,
  readOpenMatches,
  readVulnView,
  VulnInventoryDoc,
  type VulnViewDoc,
} from "../vulns/read.js";
import type { SelfVulnView } from "../vulns/self.js";
import type { VulnItem } from "../vulns/view.js";
import { classMatches } from "./authority/exceptions.js";
import type { VulnDetailReader } from "./model/vuln-detail.js";
import type {
  AcceptedRow,
  AdvisoryStatus,
  VulnPageModel,
  VulnReadState,
  VulnSourceReads,
  VulnUnmatchedReason,
  VulnUnreadPart,
} from "./model/vulns.js";
import { readOptionalObject } from "./optional-object.js";
import { keeperName } from "./pages/ledger.js";

// The Vulnerabilities page, Settings › Advisory knowledge and Install › Version's own vulnerabilities on a real install
// Everything is read from what the scanner's newest chained full run persisted in the state bucket (its view,
// inventory, open matches and knowledge state) and the fetch function's status object; nothing here writes to AWS.

type State = Pick<StateStore, "getLedgerHead" | "getManifest" | "getJson" | "scope"> &
  Partial<Pick<StateStore, "getFindings">>;
type ReadFold = () => Promise<FoldState>;

class NotRead extends Error {}

type Newest =
  | { readonly kind: "none" }
  | {
      readonly kind: "view";
      readonly run: RunId;
      readonly manifest: SnapshotManifest;
      readonly view: VulnViewDoc;
      readonly knowledge: KnowledgeRecord | undefined;
      /** A 5-minute check matched what the run recorded, after a run that could match nothing: no finding is filed yet. */
      readonly first_match: boolean;
    }
  | {
      readonly kind: "unmatched";
      readonly run: RunId;
      readonly reason: VulnUnmatchedReason;
      readonly scan_ms: number | null;
    }
  | { readonly kind: "unread"; readonly part: VulnUnreadPart; readonly error: unknown };

/**
 * Why a run that recorded knowledge `k` matched nothing. A run before the first signature has no adopted release, so it
 * cannot verify any advisory list (run/steps/vulns.ts adoptedRelease): that is said as such, not as an unreadable root.
 */
export function unmatchedReason(
  k: KnowledgeRecord | undefined,
  genesis: string | null | undefined,
): VulnUnmatchedReason {
  switch (k?.none_reason) {
    case undefined:
      return "not_matched";
    case "no_root":
      return genesis === null ? "before_first_signature" : "release_unverified";
    case "no_feed":
      return "feed_not_fetched";
    case "rejected":
      return "feed_rejected";
    case "no_source":
    case "unread":
      return "feed_unread";
  }
}

const startedMs = (m: SnapshotManifest): number | null => {
  const t = Date.parse(m.started);
  return Number.isFinite(t) ? t : null;
};

/** What a first match stood on, as a run would have recorded it; null when its state does not date its list. */
function firstMatchKnowledge(
  { view, knowledge }: FirstMatch,
  run: KnowledgeRecord | undefined,
): KnowledgeRecord | null {
  if (!isDated(knowledge)) return null;
  return {
    source: "feed",
    watermark: {
      feed_seq: knowledge.held.feedSeq,
      head_sha256: knowledge.chain.last.sha256,
      delegation_serial: knowledge.held.delegation?.serial ?? null,
      issued: knowledge.chain.lastIssued,
      baseline_release: null,
      source: "feed",
      age_ms: 0,
    },
    fallback: null,
    inventory: run?.inventory ?? { resources: 0, identities: 0 },
    records: 0,
    matches: view.view.items.length,
    held: knowledge.guard.length,
  };
}

/**
 * The newest full run (the ledger head) and its view. A run that stood on no knowledge wrote no view, and one that never
 * ran its match step wrote none either: each is a state of that run, not a failed read and never "none found". Once a
 * 5-minute check has matched what such a run recorded (run/first-match.ts), that match is the view.
 */
async function newest(state: State): Promise<Newest> {
  let head: Awaited<ReturnType<State["getLedgerHead"]>>;
  let manifest: SnapshotManifest | null;
  try {
    head = await state.getLedgerHead();
    if (head === null) return { kind: "none" };
    manifest = await state.getManifest(head.run_id as RunId);
  } catch (e) {
    return { kind: "unread", part: "scan_record", error: e };
  }
  if (manifest === null) return { kind: "unread", part: "scan_record", error: new NotRead("manifest missing") };
  const run = head.run_id as RunId;
  if (manifest.run_id !== run || manifest.report_hash !== head.report_hash)
    return { kind: "unread", part: "results", error: new NotRead("scan record mismatch") };
  const k = manifest.knowledge;
  if (k === undefined || k.source === "none") {
    const first = await readFirstMatch(state, state.scope, run);
    if (!first.read && first.reason === "unreadable")
      return { kind: "unread", part: "results", error: new NotRead("first match unreadable") };
    const knowledge = first.read ? firstMatchKnowledge(first.value, k) : null;
    if (first.read && knowledge !== null)
      return { kind: "view", run, manifest, view: first.value.view, knowledge, first_match: true };
    return {
      kind: "unmatched",
      run,
      reason: unmatchedReason(k, head.authority?.genesis_hash),
      scan_ms: startedMs(manifest),
    };
  }
  const view = await readVulnView(state, state.scope, run);
  if (!view.read) return { kind: "unread", part: "results", error: new NotRead(`view ${view.reason}`) };
  if (view.value.run_id !== run) return { kind: "unread", part: "results", error: new NotRead("scan record mismatch") };
  return { kind: "view", run, manifest, view: view.value, knowledge: k, first_match: false };
}

// The check runs every 5 minutes. A first match not there an hour after the first signature is not "now" any more.
const MATCHING_NOW_MS = 60 * 60_000;

/** The run could match nothing before the first signature, and that signature is now there and recent. */
async function matchingNow(fold: ReadFold | undefined, now_ms: number): Promise<boolean> {
  const ledger = await fold?.().catch(() => null);
  if (ledger?.status !== "folded" || ledger.degraded !== null) return false;
  const signed = ledger.install?.genesis_lm;
  return signed !== undefined && now_ms - signed < MATCHING_NOW_MS;
}

async function newestView(state: State) {
  const n = await newest(state);
  if (n.kind === "none") return null;
  if (n.kind === "view") return n;
  throw n.kind === "unread" ? n.error : new NotRead(n.reason);
}

/**
 * ConsoleDeps.vulnsState: the newest full run's vulnerability match as one state, for the Vulnerabilities page, Now and
 * Health alike. It never throws: a read that fails is `unread`, logged at warn with its reason, and dated from the first
 * failure since the last good read. A run that matched nothing is a state that run recorded, not a failed read, and
 * carries when the next full scan starts (`nextFull`), the scan that can fill it in.
 */
export function vulnStateReader(
  state: State,
  mode: () => AdvisoriesFetchMode,
  now: () => number,
  log?: ObsLog,
  nextFull?: () => Promise<number | null>,
  fold?: ReadFold,
) {
  let failingSince: number | null = null;
  return async (purpose: "summary" | "decisions" = "decisions"): Promise<VulnReadState> => {
    const unread = (part: VulnUnreadPart, e: unknown): VulnReadState => {
      failingSince ??= now();
      log?.warn("console.read.failed", { read: "vulns", part, error: errorInfo(e) });
      return { kind: "unread", part, since_ms: failingSince };
    };
    let n: Newest;
    try {
      n = await newest(state);
    } catch (e) {
      return unread("results", e);
    }
    if (n.kind === "unread") return unread(n.part, n.error);
    let read: VulnReadState;
    if (n.kind === "none") read = { kind: "first_run" };
    else if (n.kind === "unmatched") {
      const [next, inventory, matching] = await Promise.all([
        (nextFull?.() ?? Promise.resolve(null)).catch((e: unknown) => {
          log?.debug("console.read.failed", { read: "vulns.next_scan", error: errorInfo(e) });
          return null;
        }),
        readInventory(state, n.run),
        n.reason === "before_first_signature" ? matchingNow(fold, now()) : false,
      ]);
      const source_reads = sourceReads(inventory);
      read = {
        kind: "unmatched",
        // The check matches the inventory the scan stored: with none to read, only the next full scan can match.
        reason: !matching ? n.reason : inventory === null ? "not_matched" : "matching_now",
        scan_ms: n.scan_ms,
        next_scan_ms: next,
        ...(source_reads === undefined ? {} : { source_reads }),
      };
    } else {
      try {
        read = { kind: "model", model: await modelOf(state, n, mode(), now(), purpose, fold) };
      } catch (e) {
        return unread("results", e);
      }
    }
    failingSince = null;
    return read;
  };
}

async function readInventory(state: State, run: RunId): Promise<VulnInventoryDoc | null> {
  const inventory = await state.getJson(VulnInventoryDoc, stateKeys.vulnsInventory(state.scope, run)).catch(() => null);
  return inventory?.run_id === run ? inventory : null;
}

function sourceReads(inventory: VulnInventoryDoc | null): VulnSourceReads | undefined {
  const receipts = inventory?.receipts;
  if (inventory === null || receipts === undefined || receipts.run_id !== inventory.run_id) return undefined;
  return { at: inventory.at, receipts: receipts.receipts };
}

// The rules cite the inventory record first. Later citations describe the exposure path.
async function decisions(
  state: State,
  n: Extract<Newest, { kind: "view" }>,
  now: number,
  fold?: ReadFold,
  resource?: string,
): Promise<{
  findings: Map<VulnItem["match"], string | null>;
  accepted: AcceptedRow[];
  exceptions_unread: boolean;
}> {
  // Nothing is filed for a first match yet, so there is no finding to link and none an exception could name.
  if (n.first_match) return { findings: new Map(), accepted: [], exceptions_unread: false };
  const [board, ledger] = await Promise.all([state.getFindings?.(n.run).catch(() => null), fold?.().catch(() => null)]);
  const findings = new Map<VulnItem["match"], string | null>();
  const accepted: AcceptedRow[] = [];
  if (
    !board ||
    board.run_id !== n.run ||
    board.report_hash !== n.manifest.report_hash ||
    board.instance_id !== n.manifest.instance_id
  )
    return { findings, accepted, exceptions_unread: true };
  const rules: readonly string[] = VULN_NOTICE_RULES;
  const byMatch = new Map<string, { finding: Finding; check: string }[]>();
  const byId = new Map<string, Finding>();
  for (const finding of board.findings) {
    if (!rules.includes(finding.rule_id)) continue;
    byId.set(basisId(finding.finding_id), finding);
    if (finding.state === "RESOLVED" || finding.state === "SHADOW") continue;
    const ref = projectRefs(finding)[0];
    if (!ref || (resource !== undefined && ref !== resource)) continue;
    const { advisory, check } = projectedScalars(finding);
    if (typeof advisory !== "string" || typeof check !== "string" || check === "NEW_TODAY" || check === "CODE_WEAKNESS")
      continue;
    const key = JSON.stringify([ref, advisory]);
    const rows = byMatch.get(key) ?? [];
    rows.push({ finding, check });
    byMatch.set(key, rows);
  }
  const complete = n.manifest.state === "COMPLETE";
  const links = new Map<string, { item: VulnItem; finding: Finding }>();
  for (const item of n.view.view.items) {
    if (resource !== undefined && item.eid !== resource) continue;
    if (complete) findings.set(item.match, null);
    if (item.held || item.match.status !== "affected") continue;
    const { advisory, identity } = item.match;
    const candidates = byMatch.get(JSON.stringify([item.eid, advisory]));
    if (!candidates) continue;
    // Both vulnerability rules bind the same five condition keys. Check the inventory
    // identity against the stored fingerprint without constructing a new finding.
    const identity_h = createHash("sha256").update(identity).digest("hex").slice(0, 32);
    let primary: Finding | undefined;
    for (const { finding, check } of candidates) {
      const expected = fingerprintFor(finding.rule_id, ruleMajor(finding.rule_version), [
        check,
        `account:${projectScope(finding).account}`,
        `record:${item.eid}`,
        `advisory:${advisory}`,
        `identity:${identity_h}`,
      ]);
      if (expected !== finding.fingerprint) continue;
      if (finding.state === "UNOBSERVED") {
        findings.delete(item.match);
        continue;
      }
      links.set(basisId(finding.finding_id), { item, finding });
      if (!primary || finding.rule_id === "V-047") primary = finding;
    }
    if (primary) findings.set(item.match, primary.finding_id);
  }
  if (ledger?.status !== "folded" || ledger.degraded !== null) return { findings, accepted, exceptions_unread: true };
  let exceptions_unread = false;
  // An exception can outlive a patched package. Only an incomplete read, or
  // an unobserved record for this resource, leaves its current status unknown.
  const linked = (id: string) => {
    const key = basisId(id);
    const link = links.get(key);
    if (link) return link;
    const row = byId.get(key);
    if (row?.state === "RESOLVED") return;
    if (complete && row?.state !== "UNOBSERVED") return;
    const ref = row && projectRefs(row)[0];
    if (resource === undefined || !ref || ref === resource) exceptions_unread = true;
    return undefined;
  };
  for (const x of ledger.exceptions) {
    if (x.expires_ms <= now || (x.effective_at != null && x.effective_at > now)) continue;
    const add = (item: VulnItem) =>
      accepted.push({
        source: "exception",
        seq: x.seq,
        reason: x.reason_code ?? "documented_exception",
        handle: item.eid,
        advisory: item.match.advisory,
        signer: x.signers.map((k) => keeperName(ledger, k)).join(", ") || keeperName(ledger, x.author),
        ends_ms: x.expires_ms,
      });
    if (x.kind === "accept_class") {
      if (!x.accept || !rules.includes(x.accept.rule_id)) continue;
      for (const id of x.quiets) {
        const link = linked(id);
        if (link && classMatches([link.finding], x.accept, `K-${x.seq}`).length) add(link.item);
      }
      continue;
    }
    const t = x.target;
    if (!t || !rules.includes(t.rule_id)) continue;
    const link = linked(t.finding_id);
    if (!link) continue;
    if (link.finding.rule_id !== t.rule_id || link.finding.fingerprint !== t.fingerprint) {
      exceptions_unread = true;
      continue;
    }
    add(link.item);
  }
  accepted.sort((a, b) => (a.ends_ms ?? 0) - (b.ends_ms ?? 0));
  return { findings, accepted, exceptions_unread };
}

async function modelOf(
  state: State,
  n: Extract<Newest, { kind: "view" }>,
  mode: AdvisoriesFetchMode,
  now_ms: number,
  purpose: "summary" | "decisions",
  fold?: ReadFold,
): Promise<VulnPageModel> {
  const inventory = await readInventory(state, n.run);
  const open = await readOpenMatches(state, state.scope);
  // the sentences the run's INVESTIGATE wrote for the units it looked at; a sentence that is not code's is none.
  const agents = await state.getJson(AgentsResult, stateKeys.agentRun(state.scope, n.run)).catch(() => null);
  const checks = new Map(
    (agents?.vuln_checks ?? []).filter((v) => CHECKED_SENTENCE.test(v.sentence)).map((v) => [v.unit, v.sentence]),
  );
  const model = vulnPageModel({
    checks,
    ...(purpose === "decisions" ? await decisions(state, n, now_ms, fold) : {}),
    view: n.view,
    inventory,
    open: open.read ? open.value : null,
    knowledge: n.knowledge,
    first_match: n.first_match,
    mode,
    now_ms,
  });
  const source_reads = sourceReads(inventory);
  return { ...model, ...(source_reads === undefined ? {} : { source_reads }) };
}

/**
 * ConsoleDeps.vulns over ConsoleDeps.vulnsState: the page's model, null before any full run, and a throw for every
 * state the model cannot carry, naming that state. It reads through the one state reader, so a failed read is logged
 * once, at warn, and dated by one clock, whichever page asked.
 */
export function vulnPageReaderOf(read: () => Promise<VulnReadState>) {
  return async (): Promise<VulnPageModel | null> => {
    const s = await read();
    switch (s.kind) {
      case "model":
        return s.model;
      case "first_run":
        return null;
      case "unmatched":
        throw new NotRead(`unmatched: ${s.reason}`);
      case "unread":
        throw new NotRead(`unread: ${s.part}`);
    }
  };
}

/** The console's two vulnerability readers over one state reader: `warden console` and the fresh-install tool wire these. */
export function vulnReaders(
  state: State,
  mode: () => AdvisoriesFetchMode,
  now: () => number,
  log?: ObsLog,
  nextFull?: () => Promise<number | null>,
  fold?: ReadFold,
): {
  readonly vulnsState: ReturnType<typeof vulnStateReader>;
  readonly vulns: () => Promise<VulnPageModel | null>;
} {
  const vulnsState = vulnStateReader(state, mode, now, log, nextFull, fold);
  return { vulnsState, vulns: vulnPageReaderOf(vulnsState) };
}

/**
 * ConsoleDeps.vulnDetail: the advisory, resource and "Where do we run...?" pages from the same persisted run the
 * Vulnerabilities page reads.
 */
export function vulnDetailReader(state: State, now: () => number, fold?: ReadFold): VulnDetailReader {
  // A missing inventory and an unreadable or mismatched one have different recovery steps.
  async function read(resource?: string): Promise<{ readonly input: DetailInput; readonly failed: boolean } | null> {
    const n = await newestView(state);
    if (n === null) return null;
    let failed = false;
    const inventory = await state.getJson(VulnInventoryDoc, stateKeys.vulnsInventory(state.scope, n.run)).catch(() => {
      failed = true;
      return null;
    });
    if (inventory !== null && inventory.run_id !== n.run) failed = true;
    const open = await readOpenMatches(state, state.scope);
    const now_ms = now();
    return {
      input: {
        view: n.view,
        inventory: inventory?.run_id === n.run ? inventory : null,
        open: open.read ? open.value : null,
        now_ms,
        ...(resource !== undefined ? await decisions(state, n, now_ms, fold, resource) : {}),
      },
      failed,
    };
  }
  async function input(): Promise<DetailInput | null> {
    return (await read())?.input ?? null;
  }
  return {
    advisory: async (id) => {
      const i = await input();
      return i === null ? null : advisoryModelFromRun(id, i);
    },
    resource: async (handle) => {
      const i = (await read(handle))?.input;
      return i === undefined ? null : resourceModelFromRun(handle, i);
    },
    products: async () => {
      const r = await read();
      if (r?.failed === true)
        throw new Error(
          "the run's inventory could not be read. The inventory request failed. Check the full scan in Runs.",
        );
      return r === null ? null : productsFromRun(r.input.inventory);
    },
    where: async (key) => {
      const i = await input();
      return i === null ? null : whereFromRun(key, i);
    },
  };
}

/** ConsoleDeps.selfVulns: what the newest run found in the adopted release's own software; null is "not checked". */
export function selfVulnsReader(state: State) {
  return async (): Promise<SelfVulnView | null> => {
    const n = await newestView(state).catch(() => null);
    return n?.view.self ?? null;
  };
}

const STATUS_BYTES = 16 * 1024;

/**
 * ConsoleDeps.advisoryStatus: the fetch function's `status/fetch` in the advisories bucket (the console role reads that
 * one key) and the delegation the scanner last verified (vulns/knowledge.json).
 */
export function advisoryStatusReader(s3: S3Client, bucket: string, owner: string, state: State) {
  return async (): Promise<AdvisoryStatus | null> => {
    const bytes = await readOptionalObject(s3, bucket, owner, STATUS_OBJECT, STATUS_BYTES);
    if (bytes === null) return null;
    let status: unknown;
    try {
      status = JSON.parse(bytes.toString("utf8"));
    } catch {
      return null;
    }
    const parsed = FetchStatusSchema.safeParse(status);
    if (!parsed.success) return null;
    const feed = await readFeedState(state, state.scope);
    const notAfter = feed.read ? feed.value.held?.delegation?.notAfter : undefined;
    const last = parsed.data.last_success === null ? null : Date.parse(parsed.data.last_success);
    const failing = parsed.data.failing_since === null ? null : Date.parse(parsed.data.failing_since);
    const ms = (iso: string | null | undefined) => (iso == null ? null : Date.parse(iso));
    const head = parsed.data.head ?? null;
    // A run that ended without failing and left a head fetched at its attempt, even when the head it found is out of
    // date (that is no success, and last_success does not move): the stale computation keeps last_success, the page
    // shows when the function last fetched.
    const kept = head !== null && failing === null ? ms(parsed.data.last_attempt) : null;
    const fetchedAt = kept ?? last;
    // The one source is wardensec.ai/feed; the status names it among the failed when the last run could not read it.
    const failed = new Set(parsed.data.failed.map((f) => f.source));
    const source = fetchedAt === null || failed.has("r2") ? null : "wardensec_ai";
    return {
      last_fetch_ms: fetchedAt,
      source,
      delegation_until_ms: notAfter === undefined ? null : Date.parse(notAfter),
      failing_since_ms: failing,
      last_error: parsed.data.last_error,
      last_attempt_ms: ms(parsed.data.last_attempt),
      head_issued_ms: ms(head?.issued),
      head_expired_since_ms: ms(head?.expired_since),
      mode: parsed.data.mode,
      rejected:
        parsed.data.rejected == null
          ? null
          : {
              kind: parsed.data.rejected.kind,
              check: parsed.data.rejected.check,
              since_ms: Date.parse(parsed.data.rejected.since),
            },
    };
  };
}

export const ADVISORIES_FUNCTION = "wardensec-advisories";
export const ADVISORIES_ALIAS = "live";
const ADVISORIES_DEADLINE_MS = 10_000;
// An Event invocation answers 202 with no body: the shape declares no field.
const NO_ANSWER = struct({});

/**
 * ConsoleDeps.checkAdvisories: "Check now", one asynchronous invocation of the fetch function's live alias with `{op:
 * "now"}` (the console role's AdvisoriesInvoke).
 */
export function advisoriesCaller(env: NodeJS.ProcessEnv, log: ObsLog): () => Promise<boolean> {
  return async () => {
    const region = resolveHomeRegion(env);
    const creds = await awsCredentials(env, log);
    const client = restJsonClient(
      clientOptions("lambda", { region, credentials: () => creds, deadlineMs: ADVISORIES_DEADLINE_MS }),
    );
    const path = restPath("/2015-03-31/functions/{FunctionName}/invocations", { FunctionName: ADVISORIES_FUNCTION });
    try {
      const r = await client.call(
        "Invoke",
        {
          method: "POST",
          path,
          query: [["Qualifier", ADVISORIES_ALIAS]],
          headers: { "X-Amz-Invocation-Type": "Event" },
          body: { op: "now" },
        },
        NO_ANSWER,
      );
      return r.headers["x-amz-function-error"] === undefined;
    } catch {
      return false;
    }
  };
}
