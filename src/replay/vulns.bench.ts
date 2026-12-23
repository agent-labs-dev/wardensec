// The vulnerability scanner's precision corpus and whole-run benchmark.

import { type AddedMatch, measureSurge } from "../advisories/surge.js";
import type { Eid } from "../model/index.js";
import { CORPUS, type CorpusCase, type Expect } from "../selfplay/vuln-corpus.js";
import { advisoryOf, affectOf } from "../selfplay/vuln-feed.js";
import { factsOf } from "../vulns/facts.js";
import { type Knowledge, knowledgeStates } from "../vulns/knowledge.js";
import { type Answer, answerFor } from "../vulns/match/answers.js";
import {
  type Component,
  indexFeed,
  matchAll,
  type ResourceInventory,
  type VulnMatch,
  wantedIdentities,
} from "../vulns/match/index.js";
import { precedence } from "../vulns/match/precedence.js";
import { resolve } from "../vulns/match/resolve.js";
import { rank } from "../vulns/rank.js";
import { buildItem } from "../vulns/view-build.js";

// ---- the corpus ----

export interface CorpusScore {
  cases: number;
  /** Every question asked of every case. */
  expectations: number;
  /** Questions that came out exactly as the design says. */
  passed: number;
  /** Of the questions whose answer is "affected": the share the chain answered so. */
  recall: number;
  /** Of the answers the chain gave as "affected": the share that are. */
  precision: number;
  /** Each case, pass only when every one of its questions did. */
  results: Record<string, "pass" | "fail">;
}

export interface Failure {
  case: string;
  question: number;
  expected: string;
  got: string;
}

const round4 = (n: number): number => Math.round(n * 10_000) / 10_000;

const NO_POWER = { admin_paths: 0, jewels: 0, data_stores: 0, privileged_workload: false } as const;

function describeAnswer(a: Answer): string {
  switch (a.answer) {
    case "affected":
      return a.by === "scanner" ? "affected by scanner" : `affected by match (${a.confidence})`;
    case "not_affected":
      return `not affected by ${a.by}`;
    case "scanner_reports_none":
      return `scanner reports none (${a.source})`;
    case "could_not_tell":
      return `could not tell (${a.reason})`;
  }
}

interface Ctx {
  c: CorpusCase;
  knowledge: Map<string, Knowledge>;
  matches: VulnMatch[];
  index: ReturnType<typeof indexFeed>;
}

function ask(x: Ctx, e: Extract<Expect, { kind: "answer" }>): { ok: boolean; got: string; predicted: boolean } {
  const inv = x.c.inventory.find((r) => r.resource === e.resource) as ResourceInventory;
  const reads = x.c.reads.find((r) => r.resource === e.resource);
  const k = x.knowledge.get(e.resource);
  if (reads === undefined || k === undefined) return { ok: false, got: "no reads for the resource", predicted: false };
  const a = answerFor(e.advisory, {
    resource: inv,
    knowledge: k,
    reads,
    matches: x.matches,
    findings: new Set((x.c.findings ?? []).filter((f) => f.resource === e.resource).map((f) => f.advisory)),
    records: x.c.feed.filter((r) => r.advisory.id === e.advisory),
  });
  const got = describeAnswer(a);
  let ok = a.answer === e.answer;
  if (ok && e.reason !== undefined) ok = a.answer === "could_not_tell" && a.reason === e.reason;
  if (ok && e.confidence !== undefined) ok = a.answer === "affected" && a.confidence === e.confidence;
  if (ok && e.by !== undefined) {
    ok =
      (e.by === "match" && a.answer === "affected" && a.by === "match") ||
      (e.by === "scanner" && a.answer === "affected" && a.by === "scanner") ||
      (a.answer === "not_affected" && a.by === e.by);
  }
  if (ok && e.band !== undefined) {
    const m = x.matches.find((y) => y.resource === e.resource && y.advisory === e.advisory && y.status === "affected");
    const adv = x.c.feed.find((r) => r.advisory.id === e.advisory)?.advisory;
    if (m === undefined || adv === undefined) ok = false;
    else {
      const f = factsOf({
        match: m,
        advisory: adv,
        running: "running",
        evidence: [],
        graph: { complete: true, internet: [] },
        power: NO_POWER,
      });
      const ranked = rank(f, m);
      ok = ranked.band === e.band;
      if (!ok) return { ok, got: `${got}, band ${ranked.band}`, predicted: a.answer === "affected" };
    }
  }
  return { ok, got, predicted: a.answer === "affected" };
}

function check(x: Ctx, e: Expect): { ok: boolean; got: string; label?: "affected" | "other"; predicted?: boolean } {
  switch (e.kind) {
    case "answer": {
      const r = ask(x, e);
      return { ...r, label: e.answer === "affected" ? "affected" : "other" };
    }
    case "matches": {
      const n = x.matches.filter((m) => m.resource === e.resource && m.status === "affected").length;
      return { ok: n === e.count, got: `${n} matches` };
    }
    case "row": {
      const rows = precedence({
        matches: x.matches,
        findings: x.c.findings ?? [],
        now: new Date(x.c.now ?? "2026-03-10T00:00:00Z"),
        firstInFeed: (id) => x.c.feed.find((r) => r.advisory.id === id)?.advisory.first_in_feed,
        covered: (res) =>
          x.c.reads
            .find((r) => r.resource === res)
            ?.scanners?.some((s) => s.read === "complete" && s.status === "ACTIVE")
            ? "inspector"
            : null,
        scannerOnly: () => false,
        curated: () => false,
      });
      const row = rows.find((r) => r.resource === e.resource && r.advisory === e.advisory);
      return { ok: row?.label === e.label, got: row === undefined ? "no row" : row.label };
    }
    case "resolution": {
      const r = resolve(e.match, e.observation);
      const open = r.state === "open";
      const label = r.state === "open" ? r.label : undefined;
      const reason = r.state === "open" && r.label === "last_seen_affected" ? r.reason : undefined;
      const ok =
        open === e.open &&
        (e.label === undefined || label === e.label) &&
        (e.reason === undefined || reason === e.reason);
      return {
        ok,
        got: open ? `open ${label ?? ""} ${reason ?? ""}`.trim() : `closed by ${r.state === "closed" ? r.by : "?"}`,
      };
    }
    case "surge": {
      const s = x.c.surge;
      if (s === undefined) return { ok: false, got: "no head to measure" };
      const added: AddedMatch[] = Array.from({ length: s.added }, (_, i) => ({
        resource: `r${i}`,
        advisory: `CVE-2026-${String(9000 + i)}`,
        severity: s.severity,
        kind: s.kind,
        curated_active: false,
      }));
      const out = measureSurge({ head: { seq: 1, sha256: "a".repeat(64) }, added, running: s.running });
      return { ok: out.surge === e.held, got: out.surge ? `surge (${out.reasons.join(", ")})` : "no surge" };
    }
    case "exploited": {
      const m = x.matches.find(
        (y) => y.resource === e.resource && y.advisory === e.advisory && y.status === "affected",
      );
      const adv = x.c.feed.find((r) => r.advisory.id === e.advisory)?.advisory;
      if (m === undefined || adv === undefined) return { ok: false, got: "no match" };
      const f = factsOf({
        match: m,
        advisory: adv,
        running: "running",
        evidence: x.c.evidence?.[e.resource] ?? [],
        first_seen_running: "2026-03-01T00:00:00Z",
        graph: { complete: true, internet: [] },
        power: NO_POWER,
      });
      return { ok: f.exploited === e.exploited, got: `exploited ${f.exploited}` };
    }
  }
}

/** Ask every question of every case and score the answers. */
export function runCorpus(cases: readonly CorpusCase[] = CORPUS): { score: CorpusScore; failures: Failure[] } {
  const failures: Failure[] = [];
  const results: Record<string, "pass" | "fail"> = {};
  let expectations = 0;
  let passed = 0;
  let tp = 0;
  let fp = 0;
  let fn = 0;
  for (const c of cases) {
    const knowledge = new Map(knowledgeStates(c.reads).map((k) => [k.resource, k]));
    const index = indexFeed(c.feed);
    const x: Ctx = { c, knowledge, matches: matchAll(c.inventory, index), index };
    let ok = true;
    c.expect.forEach((e, q) => {
      expectations += 1;
      const r = check(x, e);
      if (r.ok) passed += 1;
      else {
        ok = false;
        failures.push({ case: c.id, question: q, expected: JSON.stringify(e), got: r.got });
      }
      if (r.label !== undefined) {
        if (r.label === "affected" && r.predicted === true) tp += 1;
        else if (r.label === "affected") fn += 1;
        else if (r.predicted === true) fp += 1;
      }
    });
    results[c.id] = ok ? "pass" : "fail";
  }
  return {
    score: {
      cases: cases.length,
      expectations,
      passed,
      recall: round4(tp + fn === 0 ? 1 : tp / (tp + fn)),
      precision: round4(tp + fp === 0 ? 1 : tp / (tp + fp)),
      results: Object.fromEntries(Object.entries(results).sort(([a], [b]) => (a < b ? -1 : 1))),
    },
    failures,
  };
}

// ---- the benchmark ----

/** The bounds of 2.4 and 4.8, the figures every release is held to. */
export const BOUNDS = {
  rows: 2_000_000,
  /** The scanner's whole-run heap budget. */
  heap_mib: 1536,
  /** The matcher alone: heap growth and wall time for the rows against a full snapshot. */
  matcher_mib: 384,
  matcher_seconds: 30,
  /** A new advisory reaches the page within this many runs (ticks). */
  delta_ticks: 1,
} as const;

const MIB = 1024 * 1024;

// A deterministic Eid for a synthetic record: the benchmark stands for the rules' input without a snapshot.
const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function eidOf(n: number): Eid {
  let s = "";
  let v = n;
  for (let i = 0; i < 12; i += 1) {
    s = BASE58[v % 58] + s;
    v = Math.floor(v / 58);
  }
  return `e/${s}` as Eid;
}

export interface WholeRun {
  rows: number;
  resources: number;
  matches: number;
  items: number;
  ms: number;
  matcher_ms: number;
  /** Highest heap seen above the start, in MiB, over the whole chain. */
  peak_mib: number;
  /** Heap growth over the matcher alone, in MiB. */
  matcher_mib: number;
}

/**
 * The scanner's chain over `rows` package rows streamed from resources of `per` packages each, against a feed index
 * that holds the identities the inventory names: wantedIdentities (the store's filter), indexFeed, matchAll, facts and
 * the ranking of every match, and the items the rules read.
 */
export function measureWholeRun(
  rows: number = BOUNDS.rows,
  per = 1_000,
  names = 20_000,
  startMatcherTimer = () => {
    const start = performance.now();
    return () => performance.now() - start;
  },
): WholeRun {
  const resources = Math.ceil(rows / per);
  const inventory = function* (): Generator<ResourceInventory> {
    for (let r = 0; r < resources; r += 1) {
      const packages: Component[] = [];
      for (let j = 0; j < Math.min(per, rows - r * per); j += 1) {
        packages.push({
          kind: "package",
          purl: { ecosystem: "npm", name: `p${(r * 7 + j) % names}`, version: `1.${j % 9}.0` },
          source: "sbom",
          reported_by: "scanner",
        });
      }
      yield { resource: `i-${r}`, receipt: "c".repeat(64), packages, platforms: [] };
    }
  };
  const start = process.memoryUsage().heapUsed;
  let peak = start;
  const sample = (): void => {
    peak = Math.max(peak, process.memoryUsage().heapUsed);
  };
  const t0 = performance.now();
  // The store keeps only the identities the inventory names.
  const wanted = wantedIdentities(inventory());
  sample();
  const records = [];
  for (let i = 0; i < names; i += 10) {
    const identity = `purl:pkg:npm/p${i}`;
    if (!wanted.has(identity)) continue;
    records.push({
      identity,
      advisory: advisoryOf({
        id: `GHSA-${"23456789cfghjmpqrvwx"[i % 20]}${"cfgh"[((i / 20) % 4) | 0]}${"2345"[((i / 80) % 4) | 0]}${"mpqr"[((i / 320) % 4) | 0]}-2222-2222`,
        first_in_feed: "2026-03-01T00:00:00Z",
        impact: "takeover",
        cvss: { v3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
        affects: [affectOf({ purl: `pkg:npm/p${i}` }, [{ introduced: "0", fixed: "1.5.0" }])],
      }),
      cite: { file_sha256: "a".repeat(64), index: i },
    });
  }
  const index = indexFeed(records);
  sample();
  const m0 = process.memoryUsage().heapUsed;
  let matcherPeak = m0;
  const elapsedMatcherMs = startMatcherTimer();
  let n = 0;
  const watched = function* (): Generator<ResourceInventory> {
    for (const r of inventory()) {
      n += 1;
      if (n % 100 === 0) matcherPeak = Math.max(matcherPeak, process.memoryUsage().heapUsed);
      yield r;
    }
  };
  const matches = matchAll(watched(), index);
  const matcher_ms = elapsedMatcherMs();
  matcherPeak = Math.max(matcherPeak, process.memoryUsage().heapUsed);
  sample();
  // Facts, ranking and the items the rules read, for every match.
  let items = 0;
  const byAdvisory = new Map(records.map((r) => [r.advisory.id, r.advisory]));
  for (const m of matches) {
    const adv = byAdvisory.get(m.advisory);
    if (adv === undefined) continue;
    buildItem(m, {
      advisory: adv,
      running: "running",
      evidence: [],
      graph: { complete: true, internet: [] },
      power: NO_POWER,
      eid: eidOf(items),
      path: [],
      held: false,
      corroborated: false,
    });
    items += 1;
    if (items % 5_000 === 0) sample();
  }
  sample();
  return {
    rows,
    resources,
    matches: matches.length,
    items,
    ms: performance.now() - t0,
    matcher_ms,
    peak_mib: Math.max(0, peak - start) / MIB,
    matcher_mib: Math.max(0, matcherPeak - m0) / MIB,
  };
}

// ---- a new delta, to the page ----

export interface DeltaRun {
  /** Runs (ticks) from the delta's arrival to the finding on the board: 1 is the very next run. */
  ticks: number;
  /** Wall time of the run that made the finding, in milliseconds. */
  ms: number;
  /** The findings of the run before the delta and of the run after it, as rule and title. */
  before: string[];
  after: string[];
}

/** The full-pipeline harness over two days. */
export async function measureDelta(): Promise<DeltaRun> {
  const { runFullPipeline, memoryStore } = await import("./fullpipe.js");
  const { seededRng } = await import("../testing/rng.js");
  const ACCOUNT = "123456789012";
  const REGION = "us-east-1";
  const estate = {
    hub_account: ACCOUNT,
    accounts: [ACCOUNT],
    regions_by_account: { [ACCOUNT]: [REGION] },
    fingerprint_key: new Uint8Array(32).fill(0x2a),
  };
  const row = {
    resource: "i-0delta0000000001",
    ecosystem: "deb" as const,
    distro: "ubuntu-24.04",
    name: "openssl",
    version: "3.0.13-0ubuntu3.1",
    source: "ssm" as const,
    captured_at: "2026-04-06T05:00:00Z" as const,
    reported_by: "instance" as const,
  };
  const arrives = {
    identity: "purl:pkg:deb/ubuntu/openssl?distro=ubuntu-24.04",
    advisory: advisoryOf({
      id: "USN-9100-1",
      source: "ubuntu",
      impact: "takeover",
      cvss: { v3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
      exploitation: { kev: { added: "2026-04-07", ransomware: false }, refs: [] },
      first_in_feed: "2026-04-07T05:30:00Z",
      affects: [
        affectOf({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [
          { introduced: "0", fixed: "3.0.13-0ubuntu3.4" },
        ]),
      ],
    }),
  };
  const store = memoryStore();
  const rng = seededRng(41);
  const T0 = Date.parse("2026-04-06T06:00:00Z");
  const at = (day: number) => ({ now: () => T0 + day * 86_400_000 });
  const first = await runFullPipeline({
    estate,
    clock: at(0),
    store,
    rng,
    day: { run_id: "01J0000000000000000000000A", vulns: { feed: [], resources: [{ row }] } },
  });
  const t0 = performance.now();
  const second = await runFullPipeline({
    estate,
    clock: at(1),
    store,
    rng,
    day: { run_id: "01J0000000000000000000000B", vulns: { feed: [arrives], resources: [{ row }] } },
  });
  const ms = performance.now() - t0;
  const label = (f: { rule_id: string; title: string; state: string }) => `${f.rule_id} ${f.title}`;
  const live = (fs: typeof second.findings) =>
    fs
      .filter((f) => f.state !== "UNOBSERVED" && f.rule_id.startsWith("V-04"))
      .map(label)
      .sort();
  const before = live(first.findings);
  const after = live(second.findings);
  return { ticks: after.length > before.length ? 1 : Number.POSITIVE_INFINITY, ms, before, after };
}
