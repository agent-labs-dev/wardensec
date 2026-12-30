import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { createServer, type IncomingHttpHeaders, type IncomingMessage } from "node:http";
import { fileURLToPath, pathToFileURL } from "node:url";
import { canon } from "../src/authority/kernel/canon.js";
import licenseKeyFile from "../src/authority/kernel/data/license-keys.json" with { type: "json" };
import { defendOn } from "../src/authority/kernel/defend-on.js";
import { describeWarrant, type WarrantFacts } from "../src/authority/kernel/describe.js";
import { ENROLLING_KINDS } from "../src/authority/kernel/enrol.js";
import { type ParamsManifest, readParamsManifest } from "../src/authority/kernel/kinds/install-params.js";
import { manifestJson } from "../src/authority/kernel/kinds/release-adopt.js";
import { parseLicenseKeys } from "../src/authority/kernel/license.js";
import { usableLicenseKeys } from "../src/authority/kernel/licstate.js";
import { POLICY_KEY_TABLE } from "../src/authority/kernel/policykeys.js";
import { demoEstateBoard } from "../src/console/__fixtures__/big-board.js";
import { demoChatResponder } from "../src/console/__fixtures__/demo-chat.js";
import {
  DEMO_HUB,
  DEMO_OBS_SELF,
  DEMO_POSTURE_FACTS,
  DEMO_RELEASE,
  DEMO_RELEASE_TRUST,
  DEMO_SETUP_PARAMS,
  DEMO_WHO_CAN_CHANGE,
  demoAdoption,
  demoCheck,
  demoContainRead,
  demoDefendRecord,
  demoDoors,
  demoEstateChange,
  demoFootprintOf,
  demoInventory,
  demoLaneRead,
  demoPlanSlots,
  demoRunUsd,
  demoTelemetry,
} from "../src/console/__fixtures__/demo-install.js";
import { demoUlid, demoUuid } from "../src/console/__fixtures__/demo-plans.js";
import { findingHistoryState } from "../src/console/__fixtures__/demo-reconcile.js";
import {
  type DemoSingle,
  demoSingle,
  SINGLE_FID,
  SINGLE_RULE,
  SINGLE_SESSION,
  SINGLE_TITLE,
  singleFacts,
  singleGoneFacts,
} from "../src/console/__fixtures__/demo-single.js";
import {
  type LocalAuthority,
  type LocalSuppressionInput,
  localAuthority,
  localRecord,
  type SignedLocalSuppression,
} from "../src/console/__fixtures__/local-authority.js";
import {
  DEMO_LABEL,
  DemoScenario,
  FIRST_SIGN_WINDOW_S,
  isScenarioName,
  PLAN_READY_S,
  SCENARIO_NAMES,
  type ScenarioName,
} from "../src/console/__fixtures__/scenarios.js";
import {
  ALICE,
  BOB,
  consoleHarness,
  type Harness,
  HOST,
  INSTANCE,
  SIGN_HOST,
  stubToken,
  VIEWER,
} from "../src/console/__fixtures__/signing.js";
import { wireAuthority } from "../src/console/command.js";
import { DEMO_SIGNER_CSS } from "../src/console/demo/signer.js";
import { demoSeedPaths, demoVulns } from "../src/console/demo/vulns.js";
import { MAX_FORM_BYTES } from "../src/console/http.js";
import { type BlastRadius, estate, type LiveSnapshot, say } from "../src/console/model/cases.js";
import type { VulnPageModel } from "../src/console/model/vulns.js";
import { RunbookBook } from "../src/console/pages/runbook.js";
import { previewLines } from "../src/console/plan/words.js";
import type { SignHandoff } from "../src/console/review.js";
import { planKeys } from "../src/console/routes/defend.js";
import { handleConsoleRequest } from "../src/console/server.js";
import { ConsoleStore } from "../src/console/store.js";
import { THEME_COLOR_META, THEME_JS, THEME_TOGGLE_HTML } from "../src/console/theme.js";
import type { AuthorityConsoleDeps, ConsoleHealthRead, ConsoleLicenseRead, KubeReads } from "../src/console/types.js";
import { CASE_PAGE_WORDS } from "../src/console/words/case-response.js";
import { evidence, manifest, RUN_ID } from "../src/model/__fixtures__/samples.js";
import { chainHash, statePrefix } from "../src/model/manifest.js";
import type { InstanceId, IsoDateTime, RunId } from "../src/model/primitives.js";
import { healthVerdict } from "../src/obs/__fixtures__/telemetry.js";
import { dashboardHistory } from "../src/render/__fixtures__/dashboard.js";
import { type DashboardInput, DashboardInput as DashboardInputSchema } from "../src/render/dashboard-types.js";
import { REPLY_COPY } from "../src/render/templates.js";
import { loadCatalog } from "../src/rules/catalog.js";
import { OPEN_STATES } from "../src/run/digest.js";
import type { TestAuthenticator } from "../src/signer/__fixtures__/browser.js";
import { SIGNER_CSS } from "../src/signer/page.js";
import { boardFor } from "../src/state/__fixtures__/fakes.js";
import type { PostRecord } from "../src/state/s3.js";
import type { Key } from "../src/testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, testLicense } from "../src/testing/authority-run.js";
import { planSig } from "../src/testing/defend-authority.js";
import { HEARTBEAT_REL, heartbeatBytes } from "../src/verifier/heartbeat.js";
import { planHash, planLabel, planSeal } from "../src/verifier/plan/challenge.js";
import { readResponsePlan } from "../src/verifier/plan/records.js";
import { SLOTS_PREFIX } from "../src/verifier/store/slots.js";
import { HEAD_KEY, LEDGER_PREFIX } from "../src/verifier/store.js";
import { buildRunbooks } from "./build-runbooks.js";
import { paramsJson } from "./param-class.js";

// `npm run console:local` — the real console, on fixtures, with the sign-in stubbed, so the screens can be opened in a
// browser without an AWS account. WHAT IS FAKE, AND WHY IT CAN NEVER SERVE ANYTHING REAL.

const DEFAULT_PORT = 8787;
export const LOOPBACK = "127.0.0.1";
export const AS_COOKIE = "wardensec_local_as";

export const PEOPLE: Readonly<Record<string, { email: string; what: string }>> = {
  alice: { email: ALICE, what: "approver: founded the install, signs" },
  bob: { email: BOB, what: "approver: invited by alice and confirmed, signs" },
  viewer: { email: VIEWER, what: "viewer: read-only, no Change or Decide forms" },
};

export function personOf(cookie: string | undefined): keyof typeof PEOPLE {
  const found = /(?:^|;\s*)wardensec_local_as=([a-z]+)/.exec(cookie ?? "")?.[1];
  return found !== undefined && found in PEOPLE ? (found as keyof typeof PEOPLE) : "alice";
}

export async function readBody(req: IncomingMessage): Promise<string | null> {
  let size = 0;
  const chunks: Buffer[] = [];
  let over = false;
  for await (const chunk of req) {
    const b = chunk as Buffer;
    size += b.length;
    if (size > MAX_FORM_BYTES) {
      over = true;
      continue;
    }
    chunks.push(b);
  }
  return over ? null : Buffer.concat(chunks).toString("utf8");
}

export function kubeStub(now: () => Date): KubeReads {
  return {
    cronJob: () =>
      Promise.resolve({
        schedule: "0 6 * * *",
        suspend: false,
        lastScheduleTime: lastFireAt(now()).toISOString(),
      }),
    activeJobs: () => Promise.resolve([]),
  };
}

export const DAY_MS = 86_400_000;

export function lastFireAt(now: Date): Date {
  const at = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), 6, 0, 0);
  return new Date(at <= now.getTime() ? at : at - DAY_MS);
}

// WARDEN_LOCAL_HOURLY: `overran` (read, rules step late), `missed` (the newest hourly failed its read 20 minutes after
// a full scan read) or `cut` (rules step stopped, newest read 95 minutes old).
function demoHourly(
  mode: string | undefined,
  atMs: number,
  newest: number,
): Pick<ConsoleHealthRead, "change_read"> | null {
  const iso = (ago: number) => new Date(atMs - ago * 60_000).toISOString();
  const rules = [{ step: "rules" as const, duration_ms: 15_848, wall_ms: 15_000 }];
  if (mode === "overran")
    return {
      change_read: {
        at: new Date(newest).toISOString(),
        by: "change",
        overran: { started: iso(42), limited: true, steps: rules },
      },
    };
  if (mode === "missed") {
    const missed = { started: iso(12), state: "FAILED", failed: "collect_aws" as const, cut: [], marks: [] };
    return { change_read: { at: iso(20), by: "full", started: iso(46), missed } };
  }
  if (mode === "cut") {
    const steps = [{ ...rules[0], duration_ms: 20_002 }] as typeof rules;
    const missed = { started: iso(42), state: "DEGRADED", cut: steps, marks: ["STEP_RULES_BREACHED"] };
    return { change_read: { at: iso(95), by: "change", started: iso(105), missed } };
  }
  return null;
}

function demoHealth(
  now: Date,
  defend: boolean,
  record: { at: string; changeCheckAt: string | null } | null,
  hourly?: string,
): ConsoleHealthRead {
  const atMs = record === null ? now.getTime() : Math.max(now.getTime(), Date.parse(record.at));
  const at = new Date(atMs).toISOString();
  const fullAgo = Math.max(0, Math.floor((atMs - lastFireAt(new Date(atMs)).getTime()) / 1000));
  const checked = record?.changeCheckAt === null || record === null ? Number.NaN : Date.parse(record.changeCheckAt);
  const logAgo = Number.isFinite(checked) ? Math.max(0, Math.floor((atMs - checked) / 1000)) : 120;
  const slots = { full_ago_s: fullAgo, ok: 900, wanted: 900, log_ago_s: logAgo };
  const withoutWitness = <V extends { checks: readonly { id: string }[] }>(v: V): V => ({
    ...v,
    checks: v.checks.filter((c) => !c.id.startsWith("witness.")),
  });
  const full = withoutWitness({ ...healthVerdict("full"), as_of: at, slots });
  const integrity = withoutWitness({ ...healthVerdict("integrity"), as_of: at, slots });
  const change = demoHourly(hourly, atMs, Number.isFinite(checked) ? checked : atMs - 120_000);
  const base = { full, integrity, reads: { ok: 900, wanted: 900, unwatched: 0 }, defend_on: defend };
  if (change === null || hourly === "overran") return change === null ? base : { ...base, ...change };
  const fail = hourly === "cut";
  const since = new Date(atMs - 5 * 60_000).toISOString();
  const judged = <V extends typeof full | typeof integrity>(v: V): V => ({
    ...v,
    verdict: fail ? "failing" : "attention",
    headline: fail ? "failing" : "attention",
    driver: fail ? "clock" : "none",
    slots: { check: "cadence.log", n: 1, ...(fail ? { since } : {}) },
    checks: v.checks.map((c) =>
      c.id === "cadence.log"
        ? { ...c, status: fail ? "fail" : "attention", since: fail ? since : null, value: 1_200 }
        : c,
    ),
  });
  return { ...base, full: judged(full), integrity: judged(integrity), ...change };
}

function onDemoClock(
  input: DashboardInput,
  history: DashboardInput["history"],
  now: Date,
): { input: DashboardInput; history: DashboardInput["history"] } {
  const finished = Date.parse(input.run.finished);
  if (!Number.isFinite(finished) || finished > now.getTime()) return { input, history };
  const delta = Math.floor((now.getTime() - finished) / DAY_MS) * DAY_MS;
  const move = (iso: string): string => {
    const ms = Date.parse(iso);
    return Number.isFinite(ms) && ms + delta <= now.getTime() ? new Date(ms + delta).toISOString() : iso;
  };
  const later = (iso: string): string => {
    const ms = Date.parse(iso);
    return Number.isFinite(ms) ? new Date(ms + delta).toISOString() : iso;
  };
  const runs = history.runs.map((r) => ({ ...r, started: move(r.started) }));
  return {
    input: {
      ...input,
      generated_at: move(input.generated_at),
      run: { ...input.run, started: move(input.run.started), finished: move(input.run.finished) },
      coverage:
        input.coverage.cluster_rows === undefined
          ? input.coverage
          : {
              ...input.coverage,
              cluster_rows: input.coverage.cluster_rows.map((r) =>
                r.inside_read_at === undefined ? r : { ...r, inside_read_at: move(r.inside_read_at) },
              ),
            },
      history: { ...input.history, runs },
      findings: input.findings.map((f) => {
        // A row the newest scan calls new was first seen by it; a suppression ends as far after the demo's day as it
        // did after the fixture's, so nothing on the board is held by one that has already ended.
        const isNew = f.state === "NEW";
        return {
          ...f,
          first_seen: isNew ? move(input.run.started) : move(f.first_seen),
          ...(isNew ? { age_days: 0 } : {}),
          ...(f.last_seen === undefined ? {} : { last_seen: move(f.last_seen) }),
          ...(f.suppression === undefined
            ? {}
            : { suppression: { ...f.suppression, expires: later(f.suppression.expires) } }),
        };
      }),
    },
    history: { ...history, runs },
  };
}

// The demo's change checks run every fifteen minutes on the scenario's clock; Now, Install and Health name the newest.
const CHANGE_CHECK_MS = 900_000;

/**
 * The change checks since the board's full scan, oldest first, ending at the one the live record names: the log
 * profile's own history, so Runs lists the check Now names. Each found nothing new and holds the full scan's open count.
 */
export function demoChangeChecks(board: DashboardInput, newest: string | null): DashboardInput["history"]["runs"] {
  const last = newest === null ? Number.NaN : Date.parse(newest);
  const after = Date.parse(board.run.finished);
  const full = board.history.runs.at(-1);
  if (!Number.isFinite(last) || !Number.isFinite(after) || full === undefined) return [];
  const runs: DashboardInput["history"]["runs"] = [];
  for (let at = last; at > after && runs.length < 400; at -= CHANGE_CHECK_MS) {
    runs.unshift({
      ...full,
      run_id: demoUlid(at, `change check ${at}`),
      started: new Date(at).toISOString().replace(".000Z", "Z"),
      state: "COMPLETE",
      counts: { ...full.counts, new: 0, changed: 0, reopened: 0, resolved: 0 },
      model: { asked: 0, verified: 0, disputed: 0, unsettled: 0, calls: 0, usd: 0 },
    });
  }
  return runs;
}

type Row = DashboardInput["findings"][number];
const FIRST_USE = "A principal used a privilege tier for the first time";

function bareRow(f: Row): Row {
  const {
    region: _region,
    cluster: _cluster,
    verdict: _verdict,
    what: _what,
    why: _why,
    fix: _fix,
    agent: _agent,
    runbook: _runbook,
    parked: _parked,
    suppression: _suppression,
    last_burst_at: _burst,
    ...rest
  } = f;
  return rest;
}

// WARDEN_LOCAL_SINCE_ROWS=1: a live install's first hour; six first uses filed as history on an earlier install's acts.
export function sinceRowsBoard(board: DashboardInput, check: { run_id: string; started: string }): DashboardInput {
  const open = board.findings.filter((f) => OPEN_STATES.has(f.state));
  const base = bareRow(open[0] as Row);
  const account = base.account;
  const ref = (n: number) => `t/5b0c1d2e-3f40-4a51-8b62-00000000${String(800 + n).padStart(4, "0")}`;
  const row = (n: number, over: Partial<Row>): Row => ({
    ...base,
    fid: `f/SinceRowA${n}`,
    state: "NEW",
    first_seen: check.started,
    last_seen: check.started,
    age_days: 0,
    evidence: [ref(n)],
    ...over,
  });
  const session = (n: number) => {
    const act = `${String(n).repeat(8)}${"c0ffee".repeat(4)}`.slice(0, 32);
    return `arn:aws:sts::${account.id}:assumed-role/Wardensec-Defend-Act/wd-${n % 2 === 0 ? "r" : "a"}-${act}`;
  };
  const uses = [1, 2, 3, 4, 5, 6].map((n) =>
    row(n, {
      rule_id: "V-043",
      title: FIRST_USE,
      severity: "info",
      resources: [{ type: "AWS::IAM::Principal", handle: `pr-${n}`, name: session(n) }],
      observed: `${FIRST_USE}: iam:AttachRolePolicy.`,
    }),
  );
  const created = row(7, {
    rule_id: "V-003",
    title: "IAM role created by a non-deployer principal",
    severity: "critical",
    resources: [{ type: "AWS::IAM::Role", handle: "ro-7", name: `arn:aws:iam::${account.id}:role/ci-temp-admin` }],
    observed: "IAM role created by a non-deployer principal: ci-temp-admin.",
  });
  const held = board.findings.find((f) => f.fid === HELD_FID);
  const again =
    held === undefined
      ? []
      : [{ ...held, severity: "high" as const, state: "PERSISTING" as const, evidence: [ref(8)] }];
  return {
    ...board,
    run: { ...board.run, run_id: check.run_id, started: check.started },
    findings: [...uses, created, ...again],
  };
}

const HELD_FID = "f/SinceRowAB";

// The same switch on the full scan: a fixed trail finding, and a row the change check files again at high.
export function withFixedTrail(board: DashboardInput): DashboardInput {
  const base = bareRow(board.findings[0] as Row);
  const fixed: Row = {
    ...base,
    fid: "f/SinceRowA9",
    rule_id: "V-002",
    title: "No multi-region organization trail",
    severity: "high",
    state: "RESOLVED",
    resources: [],
    observed: "No multi-region organization trail.",
  };
  const lifecycle: Row = {
    ...base,
    fid: HELD_FID,
    rule_id: "V-027",
    title: "Lifecycle rule set to expire a bucket's objects by a non-deployer",
    severity: "info",
    state: "BASELINE",
    resources: [{ type: "AWS::S3::Bucket", handle: "bu-1", name: "arn:aws:s3:::prod-audit-exports" }],
    evidence: ["t/5b0c1d2e-3f40-4a51-8b62-000000000899"],
    observed: "Lifecycle rule set to expire a bucket's objects by a non-deployer: prod-audit-exports.",
  };
  return { ...board, findings: [...board.findings, fixed, lifecycle] };
}

// The log profile's history is read from the live record each time, so it moves on with the demo's clock.
function wireChangeChecks(
  h: Harness,
  board: DashboardInput,
  newest: () => Promise<string | null>,
  since = false,
): void {
  const withProfile = h.state.withProfile.bind(h.state);
  h.state.withProfile = (profile) => {
    const st = withProfile(profile);
    if (profile !== "log") return st;
    if (since) {
      st.getDashboardCurrent = async () => {
        const check = demoChangeChecks(board, await newest()).at(-1);
        return check === undefined ? null : { input: sinceRowsBoard(board, check), etag: `"since-${check.run_id}"` };
      };
    }
    st.getDashboardHistory = async () => {
      const runs = demoChangeChecks(board, await newest());
      return runs.length === 0 ? null : { schema_version: 1, runs };
    };
    // Each check's start marker: the hourly read at the top of the hour, a check of live events between.
    st.getRunStart = async (runId) => {
      const r = demoChangeChecks(board, await newest()).find((x) => x.run_id === runId);
      if (r === undefined) return null;
      const hourly = new Date(r.started).getUTCMinutes() < 15;
      return {
        v: 1,
        run_id: r.run_id as RunId,
        instance_id: "wardensec" as InstanceId,
        started: r.started as IsoDateTime,
        trigger: hourly ? "scheduled" : "tick",
        profile: "log",
      };
    };
    return st;
  };
}

function postFor(runId: string, postedAt: string): PostRecord {
  return {
    run_id: runId,
    instance_id: "wardensec",
    posted_at: postedAt,
    push_status: 200,
    digest_sha256: "a".repeat(64),
    attempts: 1,
    payloads: 2,
  } as PostRecord;
}

/** The demo's daily full scan `back` days before the newest: one run id everywhere (Runs, Agents, Health, rules). */
export function demoRunId(fireMs: number, back: number): string {
  return demoUlid(fireMs - back * DAY_MS, `full ${back}`);
}

/** The AI checks of the daily scan `back` days back: every question asked answered, at the price Health reports. */
function demoRunModel(back: number): DashboardInput["history"]["runs"][number]["model"] {
  const verified = back === 0 ? 3 : 1 + (back % 3);
  const disputed = back % 5 === 2 ? 1 : 0;
  const unsettled = back % 2;
  return {
    asked: verified + disputed + unsettled,
    verified,
    disputed,
    unsettled,
    calls: 3 + (back % 3),
    usd: demoRunUsd(back),
  };
}

async function seedBigBoard(
  h: Harness,
  env: NodeJS.ProcessEnv,
  size?: LocalConsoleOptions["board"],
  extra: (findings: DashboardInput["findings"], nowMs: number) => DashboardInput["findings"] = () => [],
  prebuilt?: ReturnType<typeof demoEstateBoard>,
  signedSuppressions: readonly SignedLocalSuppression[] = [],
): Promise<DashboardInput> {
  const seeded = await h.state.getDashboardCurrent();
  const kept = seeded?.input.findings ?? [];
  const big = prebuilt ?? (size === undefined ? demoEstateBoard() : demoEstateBoard(size.total, size.critical));
  const signedByFinding = new Map(signedSuppressions.map((s) => [s.finding_id, s]));
  // The board's runs are the daily full scans the rest of the demo names: the same ids, at 06:00 each day, with the
  // AI checks Health reports for each; the newest is the run this board is.
  const fire = lastFireAt(h.clock.now).getTime();
  const runId = demoRunId(fire, 0) as RunId;
  const history = { ...dashboardHistory(), runs: big.input.history.runs };
  const runs = history.runs.map((r, i, all) => {
    const back = all.length - 1 - i;
    return {
      ...r,
      run_id: demoRunId(fire, back),
      started: new Date(fire - back * DAY_MS).toISOString(),
      model: demoRunModel(back),
    };
  });
  const real = env.WARDEN_LOCAL_BOARD;
  const loaded =
    real === undefined || real === "" ? null : DashboardInputSchema.parse(JSON.parse(readFileSync(real, "utf8")));
  const board: DashboardInput =
    loaded === null ? big.input : { ...loaded, findings: [...kept, ...loaded.findings].slice(0, 5000) };
  // WARDEN_LOCAL_LATE_STEP=vulns: the newest full scan read everything and its vulnerability match returned past its
  // budget, so it is marked down by that step alone.
  const late = env.WARDEN_LOCAL_LATE_STEP;
  const marked =
    late === undefined || !/^[a-z_]{1,32}$/.test(late)
      ? board
      : { ...board, run: { ...board.run, state: "DEGRADED", degraded_by: [`STEP_${late.toUpperCase()}_OVERRAN`] } };
  const base = { ...marked, findings: [...marked.findings, ...extra(marked.findings, h.clock.now.getTime())] };
  const timed = onDemoClock(
    {
      ...base,
      run: { ...base.run, run_id: runId, started: new Date(fire).toISOString() },
      history: { ...history, runs },
    },
    { ...history, runs },
    h.clock.now,
  );
  // Bind every suppressed board finding to its signed ledger record (seq, expiry, owner), never a separate fixture.
  const boundFindings = timed.input.findings.map((f) => {
    const signed = signedByFinding.get(f.fid);
    if (f.state !== "SUPPRESSED" || signed === undefined) return f;
    return {
      ...f,
      suppression: { id: `K-${signed.seq}`, expires: signed.expires, owner: signed.owner, note: signed.reason },
    };
  });
  // The daily runs are on the demo clock already: only the board's own times move.
  const input = { ...timed.input, findings: boundFindings, history: { ...timed.input.history, runs } };
  const existing = (await h.state.getFindings(RUN_ID))?.findings ?? [];
  const boundBundle = big.bundle.map((f) => {
    const signed = signedByFinding.get(f.finding_id);
    if (f.state !== "SUPPRESSED" || signed === undefined) return f;
    return {
      ...f,
      suppression: {
        id: `K-${signed.seq}` as NonNullable<(typeof f)["suppression"]>["id"],
        expires: signed.expires,
      },
    };
  });
  await h.state.putFindings(boardFor(runId, [...existing, ...boundBundle]));
  await h.state.putEvidence(runId, [evidence(), ...(big.evidence ?? [])]);
  // Each earlier daily scan's own board, derived from the finding's state transition schedule; current is written last.
  for (const r of runs.slice(-31, -1)) {
    const at = Date.parse(r.started);
    const findings = input.findings.flatMap((f) => {
      const first = Date.parse(f.first_seen);
      const signed = signedByFinding.get(f.fid);
      const suppressedSinceMs = signed === undefined ? undefined : Date.parse(signed.signed_at);
      const state = findingHistoryState(f.state, at, first, fire, suppressedSinceMs);
      if (state === null) return [];
      return [{ ...f, state, last_seen: r.started }];
    });
    await h.state.putDashboardInput(r.run_id as RunId, { ...input, run: { ...input.run, run_id: r.run_id }, findings });
  }
  await h.state.putDashboardInput(runId, input);
  await h.state.putDashboardHistory({ ...timed.history, runs });
  // Every daily scan pushed its digest a minute after it finished, as the newest did.
  for (const r of runs) {
    const back = Math.round((fire - Date.parse(r.started)) / DAY_MS);
    const finished = back === 0 ? Date.parse(input.run.finished) : Date.parse(r.started) + 252_000;
    await h.state.putPost(postFor(r.run_id, new Date(finished + 60_000).toISOString()));
  }
  return input;
}

function banner(port: number, board: DashboardInput, decisions: readonly string[], scenario: ScenarioName): string {
  const bytes = Buffer.byteLength(JSON.stringify(board));
  const critical = board.findings.filter((f) => f.severity === "critical").length;
  const lines = [
    "",
    "  ###################################################################",
    "  #  WARDEN CONSOLE - LOCAL HARNESS - AUTHENTICATION IS STUBBED     #",
    "  #                                                                 #",
    "  #  There is no sign-in. Every request to this port is served as   #",
    "  #  a demo approver, and a POST's Origin and Sec-Fetch-Site are      #",
    "  #  forged for it, which is the console's CSRF check. This is a    #",
    "  #  way to LOOK at the console, never a way to run one. It binds   #",
    "  #  to 127.0.0.1 only, holds no AWS credential, and reads a fake   #",
    "  #  bucket in memory: nothing it shows came from an environment.        #",
    "  ###################################################################",
    "",
    `  open      http://${LOOPBACK}:${port}/`,
    "",
    "  who you are (no password; the switcher sets a cookie and nothing else):",
    ...Object.entries(PEOPLE).map(
      ([who, p]) => `    http://${LOOPBACK}:${port}/__local/as?who=${who.padEnd(7)} ${p.what}`,
    ),
    "  alice until you choose otherwise.",
    "",
    `  board     ${board.findings.length} findings, ${critical} critical, ${(bytes / 1024 / 1024).toFixed(2)} MB of board input`,
    `  ledger    ${decisions.length} earlier decision${decisions.length === 1 ? "" : "s"} (the decision ledger is frozen history)`,
    "",
    `  live      ${DEMO_LABEL}: scenario "${scenario}" on the demo clock (WARDEN_LOCAL_SCENARIO=${SCENARIO_NAMES.join("|")})`,
    `            others:  WARDEN_LOCAL_SCENARIO=${LOCAL_SCENARIOS.filter((n) => !(SCENARIO_NAMES as readonly string[]).includes(n)).join("|")}`,
    `            replay:  curl -X POST http://${LOOPBACK}:${port}/__local/reset`,
    `            switch:  http://${LOOPBACK}:${port}/__local/scenario?name=<${SCENARIO_NAMES.join("|")}>`,
    `            polled:  /live.json (ETag on the scenario's version)`,
    `            signing: the attack's first plan is ready ${PLAN_READY_S} s after a reset and stands for ${FIRST_SIGN_WINDOW_S} s;`,
    "                     after that each new actor redrafts it, and a signature over a replaced draft does",
    "                     nothing (you are sent to the new one). Reset just before you present.",
    "",
    "  pages     /  (Now)  /cases  /c/<case_id>  /chat  /posture  /footprint  /agents",
    "            /overview  /findings  /f/<id>  /coverage  /clusters  /runs  /ledger",
    "            /config  /passkeys  /setup  /settings  /defend  /keepers  /ledger",
    "",
    "  signer    the real signer's page and layout at /__local/sign: every link to sign.<host> is",
    "            pointed there, and the switcher's FIXTURE passkey signs; the console verifies it.",
    "  plans     /plans/<id>, and in the case page's Response: sign, live steps, undo, stop.",
    "  settings  a Change is drafted by the real authority routes and signed at /__local/warrant with the",
    "            switcher's FIXTURE ledger key; the real ledger writer writes it to the in-memory ledger.",
    "",
  ];
  return lines.join("\n");
}

// ---- the demo signer ------------------------------------------------------------------------------------------------
//
// DEMO ONLY.

const DEMO_SIGNER_JS = `(function () {
  'use strict';
  var root = document.getElementById('signer');
  var lede = document.getElementById('signer-lede');
  var raw = location.hash.replace(/^#/, '');
  var el = function (tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  var fail = function (words) { lede.textContent = words; lede.className = 'flash error'; };
  if (raw === '') { fail('This link carries nothing to sign. Go back to the console and open Sign again.'); return; }
  fetch('/__local/sign/describe', { method: 'POST', body: raw }).then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
    if (!d) { fail('This link is not one the console wrote, so nothing is signed.'); return; }
    document.title = d.title + ' · Warden AI signer';
    root.querySelector('h1').textContent = d.heading;
    lede.textContent = d.lede;
    var seals = el('section', 'seals');
    var box = el('div', 'seal');
    box.appendChild(el('p', 'seal-label', 'Check words: the console showed the same six'));
    box.appendChild(el('p', 'seal-words', d.seal));
    var grid = el('div', 'sigil');
    d.sigil.forEach(function (row) {
      for (var i = 0; i < row.length; i++) grid.appendChild(el('span', row.charAt(i) === 'E' ? 'cell ember' : 'cell bone'));
    });
    box.appendChild(grid);
    seals.appendChild(box);
    root.appendChild(seals);
    var s = el('section', 'decision warrant');
    s.appendChild(el('h2', null, d.sentence));
    if (d.class_words) s.appendChild(el('p', 'class-words', d.class_words));
    var dl = el('dl');
    d.rows.forEach(function (r) { dl.appendChild(el('dt', null, r[0])); dl.appendChild(el('dd', null, r[1])); });
    s.appendChild(dl);
    if (d.steps.length > 0) {
      var ol = el('ol', 'sign-steps');
      d.steps.forEach(function (st) {
        var li = el('li');
        li.appendChild(el('span', 'n', String(st.n)));
        var body = el('div');
        body.appendChild(el('p', null, st.line));
        st.notes.forEach(function (n) { body.appendChild(el('p', 'note', n)); });
        li.appendChild(body);
        ol.appendChild(li);
      });
      s.appendChild(ol);
    }
    if (d.tail.length > 0) {
      var tail = el('div', 'sign-tail');
      d.tail.forEach(function (t) { tail.appendChild(el('p', null, t)); });
      s.appendChild(tail);
    }
    var form = el('form', 'sign-act');
    form.method = 'post';
    form.action = '/__local/sign';
    var input = el('input');
    input.type = 'hidden';
    input.name = 'handoff';
    input.value = raw;
    form.appendChild(input);
    var button = el('button', 'primary', 'Touch your key');
    button.type = 'submit';
    form.appendChild(button);
    var status = el('p', 'status', d.can_sign ? 'One touch signs all of it.' : d.why);
    status.setAttribute('role', 'status');
    form.appendChild(status);
    if (!d.can_sign) button.disabled = true;
    form.addEventListener('submit', function () {
      button.disabled = true;
      status.textContent = 'Signing with the demo passkey…';
    });
    s.appendChild(form);
    var back = el('p', 'sign-back');
    var a = el('a', null, 'Back to the console without signing');
    a.setAttribute('href', d.back);
    back.appendChild(a);
    s.appendChild(back);
    root.appendChild(s);
  }, function () { fail('The demo signer did not answer. Nothing was signed.'); });
})();`;

export function demoSignerPage(): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="strict-origin"><title>Sign · Warden AI signer</title>${THEME_COLOR_META}<script data-wd-theme>${THEME_JS}</script><style>@media (min-width:721px) and (prefers-reduced-motion:no-preference){@view-transition{navigation:auto}}${SIGNER_CSS}${DEMO_SIGNER_CSS}</style></head><body><header class="top"><span class="brand">Warden signer<small>${INSTANCE}</small></span><span class="demo-mark" title="${DEMO_LABEL}: a fixture passkey signs">${DEMO_LABEL}</span><span class="who">${SIGN_HOST}</span>${THEME_TOGGLE_HTML}</header><main id="signer" data-page="sign"><h1>Sign</h1><p class="lede" id="signer-lede" role="status">Reading what you are about to sign.</p></main><script>${DEMO_SIGNER_JS}</script></body></html>`;
}

export interface Described {
  kind: "decision";
  title: string;
  seal: string;
  sigil: readonly string[];
  words: string[];
  hash: string;
  fields: Record<string, string>;
  return: string;
}

export function describeHandoff(fragment: string, device: TestAuthenticator | null): Described | null {
  let h: SignHandoff;
  try {
    h = JSON.parse(Buffer.from(fragment, "base64url").toString("utf8"));
  } catch {
    return null;
  }
  if (typeof h?.return !== "string" || !h.return.startsWith("/") || typeof h.intent !== "string") return null;
  if ("kind" in h || h.return.startsWith("/plans/")) return null;
  const sign = (hash: string) => (device === null ? null : device.sign(hash));
  const sigFields = (sig: ReturnType<typeof sign>): Record<string, string> =>
    sig === null
      ? {}
      : {
          sig_credential_id: sig.credential_id,
          sig_authenticator_data: sig.authenticator_data,
          sig_client_data_json: sig.client_data_json,
          sig_signature: sig.signature,
        };
  const text = canon(h.body);
  const hash = createHash("sha256").update(text, "utf8").digest("hex");
  return {
    kind: "decision",
    title: h.context?.title ?? "Decision",
    seal: planSeal(hash).words.join(" "),
    sigil: planSeal(hash).sigil,
    words: text.length > 4000 ? [`${text.slice(0, 4000)}…`] : [text],
    hash,
    return: h.return,
    fields: { intent: h.intent, body: text, ...sigFields(sign(hash)) },
  };
}

export function describeView(d: Described, who: keyof typeof PEOPLE, canSign: boolean) {
  const person = PEOPLE[who];
  const back = d.return.replace(/\/decide$/, "") || "/";
  return {
    title: d.title,
    heading: "Sign a decision",
    lede: "Read what it does. One touch of your passkey signs it, exactly as written.",
    seal: d.seal,
    sigil: d.sigil,
    sentence: d.title,
    class_words: "",
    rows: [
      ["Signing as", person?.email ?? who],
      ["Hash", d.hash.slice(0, 12)],
    ],
    steps: [],
    tail: d.words,
    back,
    can_sign: canSign,
    why: "A viewer holds no passkey: switch to alice or bob to sign.",
  };
}

// ---- the local warrant signer --------------------------------------------------------------------------------
//
// DEMO ONLY.

// the page shows the kernel's own words for the record (describeWarrant over the body and the facts the link carries,
// worked out by this harness and never taken from the console's page), and under "Show the exact record" the exact
// canonical text, which is the text the fixture key signs.
const WARRANT_JS = `(function () {
  'use strict';
  var raw = location.hash.replace(/^#/, '');
  var body = document.getElementById('warrant-body');
  var field = document.getElementById('warrant-handoff');
  var lede = document.getElementById('warrant-lede');
  var said = document.getElementById('warrant-said');
  var el = function (tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  var none = function () {
    lede.textContent = 'This link carries nothing to sign. Go back to the console and open Sign again.';
    document.getElementById('warrant-form').hidden = true;
  };
  try {
    var h = JSON.parse(atob(raw.replace(/-/g, '+').replace(/_/g, '/')));
    if (typeof h.body !== 'string') throw new Error('no body');
    body.textContent = h.body;
    field.value = raw;
  } catch (e) { none(); return; }
  fetch('/__local/warrant/describe', { method: 'POST', body: raw }).then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
    if (d === null) { none(); return; }
    said.appendChild(el('h2', null, d.sentence));
    d.lines.forEach(function (l) { said.appendChild(el('p', 'line', l)); });
    var dl = el('dl');
    d.rows.forEach(function (r) { dl.appendChild(el('dt', null, r[0])); dl.appendChild(el('dd', null, r[1])); });
    said.appendChild(dl);
    said.appendChild(el('p', 'line check', 'Check words for this record: ' + d.check));
  }, none);
})();`;

export function warrantPage(who: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign · Warden AI signer</title>${THEME_COLOR_META}<script data-wd-theme>${THEME_JS}</script><style>@media (min-width:721px) and (prefers-reduced-motion:no-preference){@view-transition{navigation:auto}}${SIGNER_CSS}${DEMO_SIGNER_CSS}pre.warrant{white-space:pre-wrap;overflow-wrap:anywhere;font:var(--w-regular) var(--t-13)/1.5 var(--mono);border:var(--hairline) solid var(--line-1);border-radius:var(--r);padding:var(--s-3)}</style></head><body><header class="top"><span class="brand">Warden signer<small>${INSTANCE}</small></span><span class="demo-mark" title="${DEMO_LABEL}: a fixture passkey signs">${DEMO_LABEL}</span><span class="who">${SIGN_HOST}</span>${THEME_TOGGLE_HTML}</header><main id="signer" data-page="warrant"><h1>Sign this record</h1><p class="lede" id="warrant-lede" role="status">You are signing as ${who}. Read this. If it is what you mean, touch your key.</p><section class="decision warrant" id="warrant-said"></section><details class="exact-record"><summary>Show the exact record</summary><pre class="warrant" id="warrant-body"></pre></details><form id="warrant-form" method="post" action="/__local/warrant"><input type="hidden" id="warrant-handoff" name="handoff" value=""><div class="sign-act"><button type="submit" class="primary">Touch your key</button></div></form></main><script>${WARRANT_JS}</script></body></html>`;
}

export function warrantWords(fragment: string): {
  sentence: string;
  lines: string[];
  rows: [string, string][];
  check: string;
  exact: string;
  plan?: { plan_id: string; case_id: string };
  aliases?: Record<string, string>;
} | null {
  try {
    const h = JSON.parse(Buffer.from(fragment.trim(), "base64url").toString("utf8")) as Record<string, unknown>;
    if (typeof h.body !== "string" || typeof h.facts !== "object" || h.facts === null) return null;
    const kind = (JSON.parse(h.body) as { kind?: unknown }).kind;
    if (kind === PLAN_KIND) {
      const words = planWarrantWords(h.body);
      const aliases = h.aliases;
      return words === null || typeof aliases !== "object" || aliases === null
        ? words
        : { ...words, aliases: aliases as Record<string, string> };
    }
    const enrolling = (ENROLLING_KINDS as readonly unknown[]).includes(kind);
    const d = describeWarrant(h.body, h.facts as WarrantFacts, { enrolling });
    if (!d.ok) return null;
    const w = d.warrant;
    const lines = [w.class_words, w.quorum_line, w.lock_line, w.blast_line, w.license_line, w.census_line];
    return {
      sentence: w.sentence,
      lines: lines.filter((l): l is string => typeof l === "string" && l !== ""),
      rows: w.rows.map((r) => [r.label, r.value]),
      check: w.decision_seal.words.join(" "),
      exact: h.body,
    };
  } catch {
    return null;
  }
}

function planWarrantWords(c14n: string): {
  sentence: string;
  lines: string[];
  rows: [string, string][];
  check: string;
  exact: string;
  plan: { plan_id: string; case_id: string };
} | null {
  const plan = JSON.parse(c14n) as {
    plan_id?: unknown;
    case_id?: unknown;
    preview?: unknown;
    steps?: unknown;
    created?: unknown;
    expires_at?: unknown;
  };
  if (typeof plan.plan_id !== "string" || typeof plan.case_id !== "string") return null;
  if (!Array.isArray(plan.preview) || !plan.preview.every((l) => typeof l === "string")) return null;
  const checked = readResponsePlan(plan);
  if (!checked.ok) return null;
  const hash = planHash(c14n);
  const steps = Array.isArray(plan.steps) ? plan.steps.length : 0;
  const timeRows: [string, string][] = [
    ...(typeof plan.created === "string" ? ([["Created", plan.created]] as [string, string][]) : []),
    ...(typeof plan.expires_at === "string" ? ([["Expires", plan.expires_at]] as [string, string][]) : []),
  ];
  return {
    sentence: "Review the plan",
    lines: previewLines(checked.value),
    rows: [["Plan", planLabel(hash)], ["Steps", String(steps)], ...timeRows],
    check: planSeal(hash).words.join(" "),
    exact: c14n,
    plan: { plan_id: plan.plan_id, case_id: plan.case_id },
  };
}

const PLAN_KIND = "defend.plan";
const PLAN_SIGN_RETURN = /^\/defend\/plans\/([0-9A-HJKMNP-TV-Z]{26})\/sign$/;

export function warrantHandoff(fragment: string): { body: string; intent: string; return: string } | null {
  try {
    const h = JSON.parse(Buffer.from(fragment, "base64url").toString("utf8")) as Record<string, unknown>;
    if (typeof h.body !== "string" || typeof h.intent !== "string" || typeof h.return !== "string") return null;
    if (!/^\/authority\/[a-z.]+\/decide$/.test(h.return) && !PLAN_SIGN_RETURN.test(h.return)) return null;
    return { body: h.body, intent: h.intent, return: h.return };
  } catch {
    return null;
  }
}

function localPlanReply(key: Key, c14n: string): string {
  const plan = JSON.parse(c14n) as { plan_id: string };
  // As a real authenticator answers the plan page: the challenge is the plan hash (response-plan tag), not an authority
  // record's challenge, which the console now refuses as the verifier would.
  const sig = planSig(key, planHash(c14n));
  return canon({ v: 1, plan_id: plan.plan_id, plan_hash: planHash(c14n), sigs: [sig] });
}

export interface LocalRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: IncomingHttpHeaders;
  readonly body: string | null;
}

export interface LocalResponse {
  status: number;
  headers: Record<string, string | readonly string[]>;
  body: string | Buffer;
}

export interface LocalConsole {
  readonly harness: Harness;
  readonly board?: DashboardInput;
  readonly suppressions?: readonly SignedLocalSuppression[];
  readonly ledger?: LocalAuthority["ledger"];
  readonly scenario?: DemoScenario;
  readonly vulnPaths: readonly string[];
  serve(req: LocalRequest): Promise<LocalResponse>;
  banner(port: number): string;
}

export interface DemoLicence {
  readonly mint: (hub: string, atMs: number) => string;
  readonly read: (authority: AuthorityConsoleDeps, nowMs: () => number) => () => Promise<ConsoleLicenseRead>;
  readonly quietBasis: (h: Harness) => NonNullable<AuthorityConsoleDeps["quietBasis"]>;
}

export const DEMO_DEFEND_CLASSES = ["identity", "contain", "exposure"] as const;

export function demoLicence(defend: boolean, days = 365): DemoLicence {
  const list = (licenseKeyFile as { keys: Record<string, string>[] }).keys;
  for (const k of TEST_LICENSE_KEY_FILE) if (!list.some((x) => x.kid === k.kid)) list.push({ ...k });
  return {
    mint: (hub, atMs) =>
      testLicense({
        hub,
        issued: atMs - DAY_MS,
        expires: atMs + days * DAY_MS,
        ...(defend ? { plan: "defend-early", features: ["watch", "defend"] } : { features: ["watch"] }),
      }),
    read: (authority, nowMs) => async () => {
      const t = nowMs();
      return {
        status: (await authority.fold()).license,
        now: { early: t, late: t } as ConsoleLicenseRead["now"],
        keys: usableLicenseKeys(parseLicenseKeys(licenseKeyFile)),
      };
    },
    quietBasis: (h) => async (change) => {
      if (POLICY_KEY_TABLE[change.key]?.ceiling === true) return null;
      const runId = (await h.deps.store.dashboard())?.run.run_id;
      const board = runId === undefined ? null : await h.deps.store.state.getFindings(runId);
      return board === null
        ? null
        : { run_id: board.run_id, report_hash: board.report_hash, quiets: [], quiets_total: 0 };
    },
  };
}

export const SIGNER_LINKS = [`https://${SIGN_HOST}/sign#`, `https://${SIGN_HOST}/warrant#`] as const;
export const LOCAL_LINKS = ["/__local/sign#", "/__local/warrant#"] as const;

/**
 * A new install's first minutes over an empty bucket (console-fresh.ts): Defend on, one full scan started
 * WARDEN_LOCAL_STARTED_MIN minutes earlier (6.5 by default) with only its start marker; WARDEN_LOCAL_DEFEND_READBACK=0:
 * Defend chosen, not set up.
 */
export const STARTING = "starting";

/**
 * Its first full scan ended WARDEN_LOCAL_ENDED_SEC (60) seconds earlier, after a page was served; Defend on, no heartbeat;
 * WARDEN_LOCAL_DEFEND_REPORTED=1 adds the hour's probe; WARDEN_LOCAL_DEFEND_ALARM=1, its dead-man alarm read in alarm;
 * WARDEN_LOCAL_DEFEND_YOUNG=1, the scan read Defend on and standing, after its first probe, before its first healthy sweep;
 * WARDEN_LOCAL_DEFEND_READBACK=0 as there; WARDEN_LOCAL_LEDGER_LATE=1, the scan's ledger record read back too late, so the
 * run held its record of cases and the console has no live record.
 */
export const FIRST_ENDED = "first-ended";

/**
 * A fresh install right after its first full scan, as the first live install of the alpha.3 candidate read
 * (__fixtures__/first-scan.ts): one account in 17 regions and one cluster, 400 of 400 reads, 133 findings about the
 * estate (19 critical, 11 high, 29 medium, 27 low, 47 info) and 8 rows of Warden's checks on itself, GuardDuty off in
 * every region, no case, alerts not confirmed, the agents allowed with no model granted, Defend chosen and not set up.
 * No live record, as that install had none; WARDEN_LOCAL_LIVE_RECORD=1 keeps the one the run wrote.
 */
export const FIRST_SCAN = "first-scan";

/**
 * The first scan of an install whose first day said something false, each built from the inputs that install read and
 * run through the product's own checks (console-fresh.ts SCAN_VARIANTS, __fixtures__/scenario-checks.ts):
 * `ecs` (Warden on ECS on Fargate, with all three of the inputs below, as the live ECS install had them),
 * `org-trail-member`, `edge-in-parent-zone` and `lane-startup-backlog`.
 */
export const ECS = "ecs";
export const ORG_TRAIL_MEMBER = "org-trail-member";
export const EDGE_IN_PARENT_ZONE = "edge-in-parent-zone";
export const LANE_STARTUP_BACKLOG = "lane-startup-backlog";
const SCAN_VARIANT_NAMES: readonly string[] = [ECS, ORG_TRAIL_MEMBER, EDGE_IN_PARENT_ZONE, LANE_STARTUP_BACKLOG];

/**
 * The suspected story with its role contained by one single action an approver signed from the case's finding, and its
 * undo signed and in its hold (__fixtures__/demo-single.ts).
 */
export const SINGLE = "single";
/** The same story an hour on: the action undone by its signed undo, nothing of it in force. */
export const SINGLE_ENDED = "single-ended";
/** The attack story with a role its case's finding names contained by the same single action, in force. */
export const ATTACK_SINGLE = "attack-single";
/**
 * The attack story whose case was opened as suspected 2 h 25 min before it became an attack, rated as its trail-stop
 * finding is; that finding's stop and start are the case's own (the closed window).
 */
export const ATTACK_SUSPECTED = "attack-suspected";
/** The suspected story whose case's reach is a full scan's estimate from an administrator's privilege tier. */
export const SUSPECTED_ESTIMATE = "suspected-estimate";
const OPENED_BEFORE_MS = (2 * 60 + 25) * 60_000;

/** The trail-stop finding the attack story's StopLogging opened, on today's board. */
export const TRAIL_STOP_FID = "f/TraiLStop7";
const TRAIL_STOP_TITLE = "CloudTrail logging stopped or trail deleted";

/** Every case's reach as a tier estimate: 12 signing keys, 4 administrator identities and 1 audit log, unnamed. */
function tierEstimate(s: LiveSnapshot): LiveSnapshot {
  const row = (cls: BlastRadius["jewels"][number]["class"], n: number, since: string) => ({
    jewel: estate(`res-${n}`),
    class: cls,
    how: say`Estimated from an actor's privilege tier, not checked.`,
    certainty: "possible" as const,
    since,
    evidence: [],
  });
  const kinds = [...Array(12).fill("signing_key"), ...Array(4).fill("admin_principal"), "audit_log"] as const;
  return {
    ...s,
    cases: s.cases.map((c) => ({
      ...c,
      blast_radius: {
        ...c.blast_radius,
        basis: "tier_only",
        complete: false,
        jewels: kinds.map((k, i) => row(k, i + 1, c.updated_at)),
      },
    })),
  };
}

function trailStopFinding(findings: DashboardInput["findings"], nowMs: number): DashboardInput["findings"] {
  const found = findings[0];
  if (found === undefined) return [];
  const { verdict: _verdict, agent: _agent, ...like } = found;
  const day = `${new Date(lastFireAt(new Date(nowMs)).getTime()).toISOString().slice(0, 19)}Z`;
  const copy = REPLY_COPY["R-03"];
  return [
    {
      ...like,
      what: copy.what,
      why: copy.why,
      fid: TRAIL_STOP_FID,
      rule_id: "V-002",
      title: TRAIL_STOP_TITLE,
      severity: "critical",
      state: "NEW",
      age_days: 0,
      first_seen: day,
      last_seen: day,
      account: { id: "123456789012", alias: "prod-acct" },
      resources: [{ type: "cloudtrail_trail", handle: "res-1301", name: "audit-local" }],
      observed: "CloudTrail logging stopped or trail deleted: audit-local (prod-acct).",
      fix: copy.fix,
      evidence: [`t/${demoUuid("ev/ct-trail-stop")}`],
      evidence_cited: 1,
      evidence_joined: 1,
      resources_total: 1,
    },
  ];
}

/** The attack case as one opened as suspected before it became an attack, rated by its trail-stop finding. */
function suspectedFirst(s: LiveSnapshot): LiveSnapshot {
  return {
    ...s,
    cases: s.cases.map((c) => {
      if (c.status !== "active_attack" || c.active_since === undefined) return c;
      const finding = { id: TRAIL_STOP_FID as never, rule: "V-002", title: TRAIL_STOP_TITLE };
      return {
        ...c,
        opened_at: new Date(Date.parse(c.active_since) - OPENED_BEFORE_MS).toISOString(),
        findings: [...c.findings, TRAIL_STOP_FID as never],
        severity: {
          ...c.severity,
          because: say`${CASE_PAGE_WORDS.severity_finding} ${TRAIL_STOP_TITLE} (V-002).`,
          finding,
        },
      };
    }),
  };
}

/** The case's finding: the role's unexplained creation, new on today's board, shaped as the board's own findings. */
function singleFinding(findings: DashboardInput["findings"], nowMs: number, gone = false): DashboardInput["findings"] {
  const like = findings[0];
  if (like === undefined) return [];
  const day = `${new Date(lastFireAt(new Date(nowMs)).getTime()).toISOString().slice(0, 19)}Z`;
  return [
    {
      ...like,
      fid: SINGLE_FID,
      rule_id: SINGLE_RULE,
      title: SINGLE_TITLE,
      severity: "high",
      state: "NEW",
      age_days: 0,
      first_seen: day,
      last_seen: day,
      account: { id: "123456789012", alias: "prod-acct" },
      // WARDEN_LOCAL_ROLE_GONE=1: the row as a later change check carries it, the session and the role both named.
      resources: [
        { type: "iam_role", handle: "res-1201", name: "arn:aws:iam::123456789012:role/etl-runner-temp" },
        ...(gone ? [{ type: "AssumedRole", handle: "user-1202", name: SINGLE_SESSION }] : []),
      ],
      observed: "An IAM role was created by a principal that is not the deployer: etl-runner-temp (prod-acct).",
      resources_total: gone ? 2 : 1,
    },
  ];
}

/**
 * The single action's objects in the state bucket, its live item on the head and its two ledger entries at the head's
 * last numbers; the suspected case holds its finding, and the finding's facts name the role.
 */
function wireDemoSingle(
  h: Harness,
  scenario: DemoScenario,
  credentialId: string,
  runId: string,
  ended: boolean,
  status: "suspected" | "active_attack" = "suspected",
  gone = false,
): DemoSingle {
  const x = demoSingle(h.clock.now.getTime(), credentialId, runId, ended);
  const root = `${statePrefix(h.state.scope)}/`;
  for (const [k, v] of x.objects)
    void h.state.putBytesConditional(`${root}${k}`, Buffer.from(v, "utf8"), "application/json", { ifNoneMatch: true });
  const facts = () => (gone ? singleGoneFacts(runId, h.clock.now.getTime(), 40 * 60_000) : singleFacts(runId));
  h.deps.defend = { facts: (fid) => Promise.resolve(fid === SINGLE_FID ? facts() : null) };
  const snapshot = scenario.snapshot.bind(scenario);
  scenario.snapshot = async () => {
    const s = await snapshot();
    return {
      ...s,
      cases: s.cases.map((c) => (c.status === status ? { ...c, findings: [...c.findings, SINGLE_FID as never] } : c)),
    };
  };
  return x;
}

/** Every scenario WARDEN_LOCAL_SCENARIO names, in the order the banner lists them. */
export const LOCAL_SCENARIOS = [
  ...SCENARIO_NAMES,
  STARTING,
  FIRST_ENDED,
  FIRST_SCAN,
  SINGLE,
  SINGLE_ENDED,
  ATTACK_SINGLE,
  ATTACK_SUSPECTED,
  SUSPECTED_ESTIMATE,
  ECS,
  ORG_TRAIL_MEMBER,
  EDGE_IN_PARENT_ZONE,
  LANE_STARTUP_BACKLOG,
] as const;

export interface LocalConsoleOptions {
  readonly wall?: () => number;
  readonly board?: { readonly total: number; readonly critical: number };
  /** Reuse a verified authority read while the export holds its clock at one instant. */
  readonly cacheAuthorityAtSameTime?: boolean;
}

export async function localConsole(
  env: NodeJS.ProcessEnv = process.env,
  opts: LocalConsoleOptions = {},
): Promise<LocalConsole> {
  const scenarioName = env.WARDEN_LOCAL_SCENARIO;
  if (scenarioName === FIRST_SCAN || SCAN_VARIANT_NAMES.includes(scenarioName ?? "")) {
    const { freshConsole, SCAN_VARIANTS } = await import("./console-fresh.js");
    const v = scenarioName === FIRST_SCAN ? undefined : SCAN_VARIANTS[scenarioName as keyof typeof SCAN_VARIANTS];
    return freshConsole({
      defend: true,
      ...(opts.wall === undefined ? {} : { wall: opts.wall }),
      ended: { agoMs: 18 * 60_000, reported: false },
      noReadback: true,
      firstScan: {
        liveRecord: env.WARDEN_LOCAL_LIVE_RECORD === "1",
        ...(v === undefined ? {} : { variant: v.variant, named: { name: scenarioName ?? "", said: v.said } }),
      },
      // That install's alert subscription waited for its confirmation click (WARDEN_LOCAL_PAGER=none: no subscriber).
      pager: env.WARDEN_LOCAL_PAGER === "none" ? "none" : "pending",
    });
  }
  if (env.WARDEN_LOCAL_SCENARIO === FIRST_ENDED) {
    const sec = Number(env.WARDEN_LOCAL_ENDED_SEC ?? "60");
    const { freshConsole } = await import("./console-fresh.js");
    return freshConsole({
      defend: true,
      ...(opts.wall === undefined ? {} : { wall: opts.wall }),
      ended: {
        agoMs: Math.round((Number.isFinite(sec) && sec >= 0 ? sec : 60) * 1000),
        reported: env.WARDEN_LOCAL_DEFEND_REPORTED === "1",
        alarm: env.WARDEN_LOCAL_DEFEND_ALARM === "1",
        young: env.WARDEN_LOCAL_DEFEND_YOUNG === "1",
        ledgerLate: env.WARDEN_LOCAL_LEDGER_LATE === "1",
      },
      ...(env.WARDEN_LOCAL_DEFEND_READBACK === "0" ? { noReadback: true as const } : {}),
      ...(env.WARDEN_LOCAL_PAGER === "none" || env.WARDEN_LOCAL_PAGER === "pending"
        ? { pager: env.WARDEN_LOCAL_PAGER }
        : {}),
    });
  }
  if (env.WARDEN_LOCAL_SCENARIO === STARTING) {
    const minutes = Number(env.WARDEN_LOCAL_STARTED_MIN ?? "6.5");
    const { freshConsole } = await import("./console-fresh.js");
    return freshConsole({
      defend: true,
      ...(opts.wall === undefined ? {} : { wall: opts.wall }),
      startedAgoMs: Math.round((Number.isFinite(minutes) && minutes >= 0 ? minutes : 6.5) * 60_000),
      ...(env.WARDEN_LOCAL_DEFEND_READBACK === "0" ? { noReadback: true as const } : {}),
    });
  }
  // Each demo approver's passkey is named for the device it is on, as a person names it when registering.
  const h = await consoleHarness(undefined, { labels: { [ALICE]: "Alice's laptop", [BOB]: "Bob's laptop" } });
  // The fixture clock is left where it is. A harness whose "3 days ago" changes with the wall clock cannot be compared
  // between two runs, and every screenshot taken from it would date itself. A demo clock the caller drives (the export,
  // frame by frame) is the console's clock too: the live record and every page then name one time, so Defend's "ends at",
  // its self-check's age and the case's clock agree.
  // With no clock given, the demo runs on from the fixture moment at the wall clock's pace: the board, the runs and the
  // rules were written on that day, so the live scenario, Health and the vulnerability reads name that day too, and a
  // page never says the full scan is hours old while the next says it is weeks old.
  const at = h.clock.now.getTime();
  const boot = Date.now();
  const wall = opts.wall ?? (() => at + (Date.now() - boot));
  Object.defineProperty(h.clock, "now", { get: () => new Date(Math.max(at, wall())), configurable: true });
  h.deps.kube = kubeStub(() => h.clock.now);
  const cold = (env.WARDEN_CONSOLE_LOCAL_CACHE ?? "") === "off";
  h.deps.store = cold
    ? new ConsoleStore(h.state, h.deps.config, () => h.clock.now, 0)
    : new ConsoleStore(h.state, h.deps.config, () => h.clock.now);
  // who may come in, Settings, Defend and the ledger pages read a real ledger through the same wireAuthority the
  // deployed console's prepareConsole uses.
  const named = env.WARDEN_LOCAL_SCENARIO;
  const single = named === SINGLE || named === SINGLE_ENDED || named === ATTACK_SINGLE;
  const first: ScenarioName =
    named === ATTACK_SINGLE || named === ATTACK_SUSPECTED
      ? "attack"
      : single || named === SUSPECTED_ESTIMATE
        ? "suspected"
        : isScenarioName(named)
          ? named
          : "attack";
  const defend = first !== "quiet";
  const licence = demoLicence(defend);
  const prebuiltBig =
    opts.board === undefined ? demoEstateBoard() : demoEstateBoard(opts.board.total, opts.board.critical);
  const fireForBasis = lastFireAt(h.clock.now).getTime();
  const basisRunId = demoRunId(fireForBasis, 0);
  const basisReportHash = createHash("sha256").update(`wardensec demo report ${basisRunId}`).digest("hex");
  const suppressionInputs: LocalSuppressionInput[] = prebuiltBig.bundle
    .filter((f) => f.state === "SUPPRESSED" && f.severity.assigned !== "critical")
    .map((f) => ({
      finding_id: f.finding_id,
      rule_id: f.rule_id,
      fingerprint: f.fingerprint,
      ahash: f.evidence[0]?.ahash_at_eval ?? createHash("sha256").update(f.finding_id).digest("hex"),
      severity: f.severity.assigned as LocalSuppressionInput["severity"],
      reason: "Approved compensating control recorded by the platform team.",
      run_id: basisRunId,
      report_hash: basisReportHash,
    }));
  const local = localAuthority(() => h.clock.now.getTime(), {
    release: DEMO_RELEASE,
    params: DEMO_SETUP_PARAMS,
    hub: DEMO_HUB,
    license: licence.mint,
    suppressions: suppressionInputs,
    ...(defend ? { defend: DEMO_DEFEND_CLASSES } : {}),
  });
  const wired = wireAuthority(
    local.source,
    () => h.clock.now.getTime(),
    h.deps.log,
    opts.cacheAuthorityAtSameTime ? 1 : 0,
  );
  h.deps.authority = {
    ...wired.authority,
    quietBasis: licence.quietBasis(h),
    release: { ...DEMO_RELEASE },
    releaseTrust: () => Promise.resolve(DEMO_RELEASE_TRUST),
    paramsManifest: () => Promise.resolve(treeParamsManifest()),
  };
  h.deps.license = licence.read(wired.authority, () => h.clock.now.getTime());
  h.deps.people = wired.people;
  h.deps.health = async () => {
    const authority = h.deps.authority;
    const state = authority === undefined ? null : await authority.fold();
    const s = await scenario.snapshot();
    return demoHealth(
      h.clock.now,
      state !== null && defendOn(state),
      { at: s.at, changeCheckAt: s.now.last_full_read_at },
      env.WARDEN_LOCAL_HOURLY,
    );
  };
  const sinceRows = env.WARDEN_LOCAL_SINCE_ROWS === "1";
  const gone = single && env.WARDEN_LOCAL_ROLE_GONE === "1";
  const seeded = await seedBigBoard(
    h,
    env,
    opts.board,
    (f, nowMs) => [
      ...(single ? singleFinding(f, nowMs, gone) : []),
      ...(named === ATTACK_SUSPECTED ? trailStopFinding(f, nowMs) : []),
    ],
    prebuiltBig,
    local.suppressions,
  );
  const board = sinceRows ? withFixedTrail(seeded) : seeded;
  if (sinceRows) await h.state.putDashboardInput(board.run.run_id as RunId, board);
  const vulns = demoVulns({ now_ms: wall() });
  await seedRuleSummaries(h, board, h.clock.now.getTime(), vulnRuleCounts(vulns.page));
  const decisions: string[] = [];

  // The live command center: DEMO ONLY.
  const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 } as const;
  const worst = [...board.findings]
    .sort((a, b) => (rank[a.severity as keyof typeof rank] ?? 5) - (rank[b.severity as keyof typeof rank] ?? 5))
    .map((f) => f.fid);
  // The demo executor verifies every signature itself against the operators file and the signing hostname, as Defend's
  // executor must (src/console/plan/check.ts): the console's own check is never its reason to act.
  const scenario = new DemoScenario(first, {
    wall,
    findingIds: worst.slice(0, 40),
    board: board.findings,
    trust: async () => ({
      operators: await h.deps.store.operators(),
      rpId: h.deps.config.config.console.signing_hostname ?? "",
      instanceId: h.deps.config.config.instance_id,
    }),
  });
  h.deps.live = scenario;
  const singleHead = single
    ? wireDemoSingle(
        h,
        scenario,
        local.keys.alice.credential_id,
        board.run.run_id,
        named === SINGLE_ENDED,
        named === ATTACK_SINGLE ? "active_attack" : "suspected",
        gone,
      )
    : null;
  if (sinceRows) {
    // No feature read, as on a new install.
    const read = scenario.snapshot.bind(scenario);
    scenario.snapshot = async () => ({ ...(await read()), features: [] });
  }
  if (named === ATTACK_SUSPECTED) {
    const drawn = scenario.snapshot.bind(scenario);
    scenario.snapshot = async () => suspectedFirst(await drawn());
  }
  if (named === SUSPECTED_ESTIMATE) {
    const drawn = scenario.snapshot.bind(scenario);
    scenario.snapshot = async () => tierEstimate(await drawn());
  }
  wireChangeChecks(h, board, async () => (await scenario.snapshot()).now.last_full_read_at, sinceRows);
  h.deps.vulns = () => Promise.resolve(vulns.page);
  h.deps.vulnDetail = vulns.reader;
  const runbooks = RunbookBook.parse(buildRunbooks(fileURLToPath(new URL("../runbooks", import.meta.url))));
  h.deps.runbooks = () => runbooks;
  h.deps.chat = demoChatResponder;
  wireDemoInstall(h, scenario, board, defend, singleHead);
  await scenario.snapshot();

  const redirect = (location: string, extra: Record<string, string> = {}): LocalResponse => ({
    status: 303,
    headers: { location, "content-length": "0", ...extra },
    body: "",
  });
  const text = (status: number, body: string, type = "text/plain; charset=utf-8"): LocalResponse => ({
    status,
    headers: { "content-type": type, "cache-control": "no-store" },
    body,
  });

  const published = new Set<string>();
  const publishedCurrent = new Map<string, string>();
  const publishPlans = async (): Promise<void> => {
    const snap = await scenario.snapshot();
    for (const p of snap.plans) {
      if (published.has(p.plan_id)) continue;
      published.add(p.plan_id);
      const key = `${statePrefix(h.state.scope)}/${planKeys.plan(p.plan_id)}`;
      try {
        await h.state.putBytesConditional(key, Buffer.from(canon(p.plan as never), "utf8"), "application/json", {
          ifNoneMatch: true,
        });
      } catch {
        // Already there: the same plan id is the same bytes.
      }
    }
    for (const c of snap.cases) {
      const current = c.response.secure_plan_id ?? c.response.contain_plan_id;
      if (current === null || publishedCurrent.get(c.case_id) === current) continue;
      publishedCurrent.set(c.case_id, current);
      await h.state.putBytes(
        `${statePrefix(h.state.scope)}/defend/plans/current/${c.case_id}.json`,
        Buffer.from(JSON.stringify({ case_id: c.case_id, plan_id: current, v: 1 }), "utf8"),
        "application/json",
      );
    }
  };

  const serve = async (req: LocalRequest): Promise<LocalResponse> => {
    await publishPlans();
    const url = new URL(req.url, `http://${LOOPBACK}`);
    const method = req.method.toUpperCase();
    const cookie = typeof req.headers.cookie === "string" ? req.headers.cookie : undefined;
    // Replay the demo: the scenario's clock restarts and every signature is forgotten. POST, so a link preview or a
    // prefetch cannot restart a demo in the middle of a meeting.
    if (url.pathname === "/__local/reset" && method === "POST") {
      scenario.reset();
      return redirect("/");
    }
    if (url.pathname === "/__local/scenario") {
      const name = url.searchParams.get("name") ?? undefined;
      scenario.reset(isScenarioName(name) ? name : scenario.name);
      await scenario.snapshot();
      return redirect("/");
    }
    if (url.pathname === "/__local/sign" && method === "GET")
      return text(200, demoSignerPage(), "text/html; charset=utf-8");
    if (url.pathname === "/__local/warrant" && method === "GET") {
      return text(200, warrantPage(personOf(cookie)), "text/html; charset=utf-8");
    }
    if (url.pathname === "/__local/warrant/describe" && method === "POST") {
      const d = warrantWords(req.body ?? "");
      return d === null
        ? text(400, "That hand-off is not one this console wrote.")
        : text(200, JSON.stringify(d), "application/json");
    }
    if (url.pathname === "/__local/warrant" && method === "POST") {
      const who = personOf(cookie);
      const key = who === "alice" ? local.keys.alice : who === "bob" ? local.keys.bob : null;
      const link = warrantHandoff(new URLSearchParams(req.body ?? "").get("handoff") ?? "");
      if (link === null) return text(400, "That hand-off is not one this console wrote.");
      if (key === null)
        return text(403, "The viewer holds no passkey. Switch to alice or bob at /__local/as?who=alice.");
      const email = PEOPLE[who]?.email ?? ALICE;
      const plan = PLAN_SIGN_RETURN.test(link.return);
      const out = await handleConsoleRequest(
        {
          method: "POST",
          url: link.return,
          headers: {
            host: HOST,
            origin: `https://${SIGN_HOST}`,
            "sec-fetch-site": "same-site",
            "content-type": "application/x-www-form-urlencoded",
            [h.deps.identity.header]: stubToken(email),
          },
          body: new URLSearchParams({
            intent: link.intent,
            record: plan ? localPlanReply(key, link.body) : localRecord(key, link.body),
          }).toString(),
        },
        h.deps,
      );
      if (plan && out.status === 200) {
        const id = PLAN_SIGN_RETURN.exec(link.return)?.[1] ?? "";
        await scenario.planFiled(id, planHash(link.body), email);
      }
      return { status: out.status, headers: out.headers, body: out.body };
    }
    if (url.pathname.startsWith("/__local/sign") && method === "POST") {
      const who = personOf(cookie);
      const device = who === "alice" ? h.alice : who === "bob" ? h.bob : null;
      const raw = req.body ?? "";
      const describing = url.pathname === "/__local/sign/describe";
      const fragment = describing ? raw.trim() : (new URLSearchParams(raw).get("handoff") ?? "");
      const d = describeHandoff(fragment, describing ? null : device);
      if (d === null) return text(400, "That hand-off is not one this console wrote.");
      if (describing) return text(200, JSON.stringify(describeView(d, who, device !== null)), "application/json");
      if (device === null)
        return text(403, "The viewer holds no passkey. Switch to alice or bob at /__local/as?who=alice.");
      const email = PEOPLE[who]?.email ?? ALICE;
      const out = await handleConsoleRequest(
        {
          method: "POST",
          url: d.return,
          headers: {
            host: HOST,
            origin: `https://${SIGN_HOST}`,
            "sec-fetch-site": "same-site",
            "content-type": "application/x-www-form-urlencoded",
            [h.deps.identity.header]: stubToken(email),
          },
          body: new URLSearchParams(d.fields).toString(),
        },
        h.deps,
      );
      return { status: out.status, headers: out.headers, body: out.body };
    }
    if (url.pathname === "/__local/as") {
      const who = url.searchParams.get("who") ?? "";
      const person = who in PEOPLE ? who : "alice";
      return redirect("/", { "set-cookie": `${AS_COOKIE}=${person}; Path=/; SameSite=Lax` });
    }
    const email = PEOPLE[personOf(cookie)]?.email ?? ALICE;
    const headers: Record<string, string | string[] | undefined> = {
      ...req.headers,
      host: HOST,
      [h.deps.identity.header]: stubToken(email),
    };
    if (method === "POST") {
      const signer = /\/decide$/.test(url.pathname);
      headers.origin = `https://${signer ? SIGN_HOST : HOST}`;
      headers["sec-fetch-site"] = signer ? "same-site" : "same-origin";
      headers["content-type"] = "application/x-www-form-urlencoded";
    }
    const out = await handleConsoleRequest({ method, url: req.url, headers, body: req.body }, h.deps);
    if (out.bytes === undefined && SIGNER_LINKS.some((l) => out.body.includes(l))) {
      // The fixture can demonstrate the review. Testing a person's own approval passkey needs their installation.
      if (url.pathname === "/defend/test-run") {
        out.body = out.body.replace(
          /<a class="button primary" href="[^"]+">Sign test run<\/a>/,
          "Open your installed console to test your passkey.",
        );
      }
      SIGNER_LINKS.forEach((l, i) => {
        out.body = out.body.split(l).join(LOCAL_LINKS[i] ?? l);
      });
      if (out.headers["content-length"] !== undefined) {
        out.headers["content-length"] = String(Buffer.byteLength(out.body));
      }
    }
    return {
      status: out.status,
      headers: out.headers,
      body: out.bytes === undefined ? out.body : Buffer.from(out.bytes),
    };
  };

  return {
    harness: h,
    board,
    suppressions: local.suppressions,
    ledger: local.ledger,
    scenario,
    vulnPaths: demoSeedPaths(vulns),
    serve,
    banner: (port) => banner(port, board, decisions, scenario.name),
  };
}

function wireDemoInstall(
  h: Harness,
  scenario: DemoScenario,
  board: DashboardInput,
  defend: boolean,
  singleHead: DemoSingle | null = null,
): void {
  const now = () => h.clock.now.getTime();
  const genesis = now() - 35 * DAY_MS;
  const inventory = () => demoInventory(lastFireAt(h.clock.now).getTime() + 252_000, defend);
  h.deps.footprint = () => Promise.resolve(inventory());
  const snapshot = scenario.snapshot.bind(scenario);
  scenario.snapshot = async () => {
    const s = await snapshot();
    return { ...s, footprint: demoFootprintOf(inventory(), s.footprint) };
  };
  // What Defend holds, counted from the demo head as the deployed console counts the ledger's live items.
  const headKey = `${statePrefix(h.state.scope)}/${HEAD_KEY}`;
  const defendLive = async () => {
    const bytes = await h.state.getBytes(headKey);
    return bytes === null
      ? 0
      : (JSON.parse(Buffer.from(bytes).toString("utf8")) as { active: unknown[] }).active.length;
  };
  h.deps.uninstall = { defendLive, progress: () => Promise.resolve(null) };
  h.deps.checks = (check) => Promise.resolve(demoCheck(check, now()));
  h.deps.installTopics = () => {
    const check = demoCheck("email_confirmed", now());
    if (check.at === null) throw new Error("Missing demonstration email check time");
    const count = (topic: "wardensec-pager" | "wardensec-notice") => {
      const recipients = check.email_recipients?.[topic];
      if (!recipients) return null;
      return {
        confirmed: recipients.filter((r) => r.state === "confirmed").length,
        pending: recipients.filter((r) => r.state === "pending").length,
      };
    };
    return Promise.resolve({ at: check.at, pager: count("wardensec-pager"), notice: count("wardensec-notice") });
  };
  h.deps.selfVulns = () => Promise.resolve({ release: DEMO_RELEASE.version, vulns: [], unread_components: 0 });
  h.deps.gateAdoption = () => Promise.resolve(demoAdoption(genesis));
  h.deps.gateDoors = async () => {
    const state = await h.deps.authority?.fold();
    return demoDoors(
      now() - 3_600_000,
      (state?.roster.keepers ?? []).map((k) => k.keeper_id),
    );
  };
  h.deps.signInCallbacks = () =>
    Promise.resolve([
      `https://${HOST}/oauth2/idpresponse`,
      `https://${SIGN_HOST}/oauth2/idpresponse`,
      `https://${HOST}/sign-in/passkey/return`,
    ]);
  h.deps.whoCanChange = () => Promise.resolve(DEMO_WHO_CAN_CHANGE);
  h.deps.gateSteps = () => Promise.resolve({ at_ms: now() - ((now() - 240_000) % 3_600_000), steps: [] });
  h.deps.healthDetail = () => Promise.resolve({ runs: demoTelemetry(now()), self: DEMO_OBS_SELF });
  h.deps.containTimelines = async () => demoContainRead(now(), await scenario.snapshot());
  h.deps.laneHealth = async () => demoLaneRead(now(), await scenario.snapshot());
  h.deps.estateChange = (window) => Promise.resolve(demoEstateChange(window, board));
  h.deps.assurance = () => Promise.resolve(DEMO_POSTURE_FACTS);
  wireDemoDefend(h, scenario, singleHead);
  h.deps.deploymentEvidence = () => Promise.resolve("settled");
  h.deps.defendDeployment = async () => {
    const fold = await h.deps.authority?.fold();
    if (fold === undefined) return null;
    const at = now() - 1_000;
    return {
      at_ms: at,
      record:
        fold.defend.on?.by ?? (fold.defend.on === null ? fold.defend.off_by : (fold.install?.genesis_hash ?? null)),
      stacks: defend ? "confirmed" : "absent",
      since_ms: defend ? at - 60_000 : null,
      ...(defend ? { release: DEMO_RELEASE.version } : {}),
    };
  };
}

function wireDemoDefend(h: Harness, scenario: DemoScenario, singleHead: DemoSingle | null): void {
  const root = `${statePrefix(h.state.scope)}/`;
  const headKey = `${root}${HEAD_KEY}`;
  const beatKey = `${root}${HEARTBEAT_REL}`;
  const plansDir = (ms: number) => `${root}${SLOTS_PREFIX}plans_per_day/${new Date(ms).toISOString().slice(0, 10)}/`;
  const now = () => h.clock.now.getTime();
  const state = h.state;
  const getBytes = state.getBytes.bind(state);
  const getBytesWithEtag = state.getBytesWithEtag.bind(state);
  state.getBytesWithEtag = async (key, ...args) =>
    key === beatKey
      ? { bytes: heartbeatBytes(DEMO_RELEASE.version), etag: "", lastModified: now() - 38_000 }
      : getBytesWithEtag(key, ...args);
  const headLastModified = state.headLastModified.bind(state);
  const listKeys = state.listKeys.bind(state);
  const ledgerDir = `${root}${LEDGER_PREFIX}`;
  let cached: { snapshot: LiveSnapshot; ms: number; record: ReturnType<typeof demoDefendRecord> } | undefined;
  const record = async () => {
    const snapshot = await scenario.snapshot();
    const ms = now();
    if (cached?.snapshot !== snapshot || cached.ms !== ms)
      cached = { snapshot, ms, record: demoDefendRecord(snapshot, ms, singleHead) };
    return cached.record;
  };
  state.getBytes = async (key, max) => {
    if (key === headKey) return Buffer.from(canon((await record()).head), "utf8");
    if (key === beatKey) return heartbeatBytes(DEMO_RELEASE.version);
    if (key.startsWith(ledgerDir)) {
      const seq = Number(key.slice(ledgerDir.length).replace(/\.json$/, ""));
      const { head, entries: own } = await record();
      const at = seq - (head.seq - own.length + 1);
      const mine = Number.isSafeInteger(at) && at >= 0 ? own[at] : undefined;
      if (mine !== undefined) return Buffer.from(canon(mine(seq) as never), "utf8");
      if (Number.isSafeInteger(seq) && seq >= 0 && seq <= head.seq)
        return Buffer.from(demoLedgerEntry(seq, now()), "utf8");
    }
    return getBytes(key, max);
  };
  state.headLastModified = async (key) => (key === beatKey ? now() - 38_000 : headLastModified(key));
  state.listKeys = async (dir, opts) => {
    if (dir !== plansDir(now())) return listKeys(dir, opts);
    const n = demoPlanSlots(await scenario.snapshot(), now());
    return { keys: Array.from({ length: n }, (_, i) => `${dir}${String(i).padStart(2, "0")}.json`), complete: true };
  };
}

/**
 * One entry of the demo's Defend ledger, which the head counts: the routine entries written before the recording starts,
 * a day before the console's clock, so a walk from the head down for a plan's history reaches its start and reads in
 * full. Stored canonical, as the verifier writes it.
 */
function demoLedgerEntry(seq: number, nowMs: number): string {
  const h = (s: string) => createHash("sha256").update(`wardensec demo ledger ${s}`).digest("hex");
  const at = new Date(Math.floor((nowMs - 86_400_000) / 60_000) * 60_000 - (1000 - seq) * 60_000);
  return canon({
    v: 1,
    seq,
    prev_hash: h(`entry ${seq - 1}`),
    at: at.toISOString().replace(/\.\d{3}Z$/, "Z"),
    verifier_build: h("verifier build"),
    drill: false,
    kind: "resumed",
    authority_anchor: { head: h("signed-record head"), hash: h("signed-record hash"), count: 12, seq: 11 },
    hash: h(`entry ${seq}`),
  });
}

// The demo install's code and policy commits: shaped like a real commit id, never a word spelled in hex.
const DEMO_GIT_SHA = createHash("sha1").update("wardensec demo release").digest("hex");
const DEMO_POLICY_SHA = createHash("sha1").update("wardensec demo policy").digest("hex");

interface RuleCount {
  readonly open: number;
  readonly fresh: number;
}

/**
 * What the vulnerability rules found, counted as the Vulnerabilities page counts it: the exploited-with-a-path rule
 * holds what is to fix now, the known-vulnerability rule everything below it; new is what reached the feed today.
 */
export function vulnRuleCounts(page: VulnPageModel): Readonly<Record<string, RuleCount>> {
  const fixNow = page.units.filter((u) => u.band === "fix_now");
  const lower = page.units.filter((u) => u.band === "this_week" || u.band === "plan").length + page.long_tail.length;
  const urgent = new Set(fixNow.flatMap((u) => u.matches.map((m) => m.advisory)));
  const freshNow = page.new_today.filter((r) => urgent.has(r.group)).length;
  return {
    "V-047": { open: fixNow.length, fresh: freshNow },
    "V-046": { open: lower, fresh: page.new_today.length - freshNow },
  };
}

async function seedRuleSummaries(
  h: Harness,
  board: DashboardInput,
  nowMs: number,
  counted: Readonly<Record<string, RuleCount>> = {},
): Promise<void> {
  const OPEN = new Set(["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN"]);
  const rules = loadCatalog().rules.filter(
    (r) => r.pack === "core" && /^(?:V-[0-9]{3}[a-z]?|LR-[0-9]{2}[a-z]?)$/.test(r.id),
  );
  const day0 = lastFireAt(new Date(nowMs)).getTime();
  // Every run on the board's history wrote its manifest; the last seven also carry their rules' summaries.
  for (let i = 0; i < Math.max(7, board.history.runs.length); i++) {
    const started = day0 - i * DAY_MS;
    const runId = demoRunId(day0, i) as never;
    const base = manifest();
    try {
      await h.state.putManifest({
        ...base,
        run_id: runId,
        // Each scan compares against the one the day before, under the demo's one policy commit, as the Runs page lists.
        baseline_run_id: demoRunId(day0, i + 1) as never,
        git_sha: DEMO_GIT_SHA,
        policy_git_sha: DEMO_POLICY_SHA,
        chain_hash: chainHash(base.prev_chain_hash, base.report_hash, runId),
        started: new Date(started).toISOString().replace(".000Z", "Z"),
        finished: new Date(started + 252_000).toISOString().replace(".000Z", "Z"),
        state: "COMPLETE",
      });
      if (i >= 7) continue;
      await h.state.putRuleSummary(runId, {
        schema_version: 1,
        run_id: runId,
        rules: rules.map((r) => {
          const mine = board.findings.filter((f) => f.rule_id === r.id);
          const kept = counted[r.id];
          const open = kept?.open ?? mine.filter((f) => OPEN.has(f.state)).length;
          const today = kept?.fresh ?? mine.filter((f) => f.state === "NEW").length;
          const fresh = i === 0 ? today : i % 3 === 0 && open > 0 ? 1 : 0;
          return {
            rule: r.id,
            version: "1.0",
            source: "warden" as const,
            ms: 40 + (r.id.charCodeAt(4) % 9) * 35,
            checks: [
              { id: r.id, outcome: "ran" as const, unobserved_scopes: 0, findings_new: fresh, findings_open: open },
            ],
          };
        }),
      });
    } catch {
      // Already written: a run object is write-once, and the same scan is the same bytes.
    }
  }
}

async function main(): Promise<void> {
  const port = Number(process.env.WARDEN_CONSOLE_LOCAL_PORT ?? DEFAULT_PORT);
  // A person's browser counts "how long ago" from its own clock, so the console a person looks at runs on today's: the
  // board, its runs, the rules and the inventory are moved onto today's 06:00 scan as they are seeded.
  const local = await localConsole(process.env, { wall: Date.now });
  const server = createServer(async (req, res) => {
    const body = await readBody(req);
    const out = await local.serve({ method: req.method ?? "GET", url: req.url ?? "/", headers: req.headers, body });
    res.writeHead(out.status, out.headers as Record<string, string | string[]>);
    res.end(out.body);
  });
  server.listen(port, LOOPBACK, () => {
    process.stdout.write(local.banner(port));
  });
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) void main();

let treeParams: ParamsManifest | null | undefined;
/**
 * The params.json a release built from this tree's templates carries, as the kernel reads it: the demo's adopted
 * release's parameter list, so Install › Parameters draws its rows and every Change link lands on one.
 */
export function treeParamsManifest(): ParamsManifest | null {
  if (treeParams !== undefined) return treeParams;
  const dir = fileURLToPath(new URL("../infra/cloudformation/", import.meta.url));
  const templates = readdirSync(dir)
    .filter((f) => f.endsWith(".yaml"))
    .sort()
    .map((name) => ({ name, bytes: new Uint8Array(readFileSync(`${dir}${name}`)) }));
  treeParams = readParamsManifest(manifestJson(new Uint8Array(paramsJson(templates))));
  return treeParams;
}
