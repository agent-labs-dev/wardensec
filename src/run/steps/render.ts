import { installedInvestigationLanes } from "../../authority/scanner-ai.js";
import type { AccountRead } from "../../model/account-reads.js";
import { consoleOrigin } from "../../model/config.js";
import { DetectorId } from "../../model/evidence.js";
import { ExitCode, type Token, WardenError } from "../../model/index.js";
import type { RunLedgerRecord } from "../../model/ledger.js";
import { chainHash } from "../../model/manifest.js";
import { READ_MANAGEMENT_MAX_SCOPES } from "../../model/read-management.js";
import { digestShape } from "../../notify/digest-shape.js";
import { errorInfo } from "../../obs/errors.js";
import { closedMember } from "../../obs/fields.js";
import { untrusted } from "../../obs/untrusted.js";
import { ruleStatusRows } from "../../policy/shadow.js";
import { renderDashboard } from "../../render/dashboard.js";
import type { DashboardHistory, DashboardInput } from "../../render/dashboard-types.js";
import { renderDigest } from "../../render/index.js";
import type { NeverPostViolation } from "../../render/neverPost.js";
import type { DigestInput } from "../../render/types.js";
import { type RunFailure, RunStep } from "../../render/types.js";
import { RULEPACK_VERSION } from "../../rules/index.js";
import { handedOffTo } from "../../rules/profile.js";
import { setupOpenSince } from "../../selfcheck/console-edge.js";
import { projectAccountReads } from "../account-reads.js";
import { canaryStrings } from "../analyse.js";
import { plannedEventFamilies } from "../collect.js";
import { type Composition, compositionOf, type DashboardArtifacts, degrade } from "../composition.js";
import { buildDashboardInput, buildDigestInput, dashboardLinks, failureInput } from "../digest.js";
import { worstState } from "../exit.js";
import { fenced } from "../freeze.js";
import { runHeldHandles } from "../held-handles.js";
import type { RunArtifacts, Stage, StepContext } from "../lifecycle.js";
import { scanReadPass } from "../scan-read.js";
import { pausesSince } from "../schedule.js";
import { readsOf } from "../trail-source.js";
import { chainFor, coverageOf, familiesOf, PLACEHOLDER_SHA } from "./common.js";

// A never-post refusal as it is logged: the closed code, and the detail as its hash.
function violationFields(violations: readonly NeverPostViolation[]) {
  return violations.map((v) => ({ code: v.code, detail: untrusted(v.detail) }));
}

// One bounded ledger walk for all accounts when the accepted head has no usable projection.
const ACCOUNT_READ_HISTORY_MS = 7 * 86_400_000;
const ACCOUNT_READ_HISTORY_RUNS = 8;

async function previousAccountReads(
  c: Composition,
  head: RunLedgerRecord | null,
  generation: number,
  run: DashboardInput["run"],
) {
  const intervals = new Map<string, NonNullable<AccountRead["last_full"]>>();
  const { store, ledger } = c;
  if (store === null || head === null) return intervals;
  const started = Date.parse(run.started);
  const sameChain = (record: RunLedgerRecord) =>
    record.run_id !== run.run_id &&
    record.instance_id === run.instance_id &&
    record.profile === "full" &&
    record.chain_hash === chainHash(record.prev_chain_hash, record.report_hash, record.run_id);
  if (!sameChain(head)) return intervals;

  async function collect(record: RunLedgerRecord): Promise<boolean> {
    if (
      store === null ||
      (record.authority?.generation ?? 1) !== generation ||
      record.state === "FAILED" ||
      Date.parse(record.finished) > started
    )
      return false;
    try {
      const board = await scanReadPass("cases_and_render_state", () => store.getDashboardRunInput(record.run_id));
      if (
        board?.run.run_id !== record.run_id ||
        board.run.instance_id !== record.instance_id ||
        board.run.started !== record.started ||
        board.run.state === "FAILED" ||
        Date.parse(board.run.finished) < Date.parse(board.run.started) ||
        Date.parse(board.run.finished) > Date.parse(record.finished)
      )
        return false;
      const reads = await scanReadPass("cases_and_render_state", () =>
        store.getDashboardAccountReads(board, generation),
      );
      if (reads === null) return false;
      for (const { account, last_full } of reads.rows) {
        const known = intervals.get(account);
        if (last_full !== null && (known === undefined || Date.parse(last_full.finished) > Date.parse(known.finished)))
          intervals.set(account, last_full);
      }
      return true;
    } catch {
      return false;
    }
  }

  if ((await collect(head)) || ledger === null) return intervals;
  const since = Date.parse(head.started) - ACCOUNT_READ_HISTORY_MS;
  const window = await scanReadPass("cases_and_render_state", () => ledger.chainedSince(head, since)).catch(() => null);
  // The projection may have landed after the ledger became visible.
  await collect(head);
  // The returned prefix is linked to the accepted head even if the walk could not reach its time bound.
  for (const { record } of window?.records.slice(1, ACCOUNT_READ_HISTORY_RUNS) ?? []) {
    if (!sameChain(record)) break;
    await collect(record);
  }
  return intervals;
}

// What the sweep counts: the evidence detectors, and the authorization header, which evidence does not record.
const SWEEP_CLASSES = [...DetectorId.options, "authorization"] as const;
export const sweepClass = (name: string) => closedMember(SWEEP_CLASSES, name);

// The board, built beside the digest from the same input.
async function buildDashboard(
  ctx: StepContext,
  c: Composition,
  a: RunArtifacts,
  digest: DigestInput,
  links: DashboardInput["links"],
  finished: string,
): Promise<DashboardArtifacts | null> {
  const plan = a.plan;
  if (plan === undefined) return null;
  try {
    let history: DashboardHistory | null = null;
    try {
      const store = c.store;
      history = store === null ? null : await scanReadPass("cases_and_render_state", () => store.getDashboardHistory());
    } catch (e) {
      // The persist step re-reads and appends; the page's trend restarts from today when the read fails.
      ctx.log.warn("dashboard.history.unreadable", { error: errorInfo(e) });
    }
    const input: DashboardInput = {
      ...buildDashboardInput({
        digest,
        findings: a.findings,
        evidence: new Map([...(c.held?.evidence ?? []), ...a.evidence].map((record) => [record.eid, record])),
        events: a.events,
        coverage: digest.coverage,
        handles: c.handles,
        made: c.made,
        held: runHeldHandles(c, a),
        verdicts: c.model?.verdicts ?? null,
        suppressions: ctx.run.config.suppressions,
        accounts: plan.accounts.map((p) => ({ id: p.account, ...(p.alias === undefined ? {} : { alias: p.alias }) })),
        finished,
        links,
        history,
        set_aside: c.setAside,
        standing_rules: ctx.run.config.policy.agent.standing_rules,
        ...(ctx.run.config.hosting === undefined ? {} : { hosting: ctx.run.config.hosting }),
      }),
      // The bootstrap secret's CreatedDate while setup is open, null otherwise; the console's banner reads it.
      setup_open_since: setupOpenSince(c.edge),
      ...(c.edgeChecks?.receipts.some((r) => r.code === "EDGE_DELEGATION_DRIFT" && r.status === "unobserved")
        ? { console_dns_unchecked: true as const }
        : {}),
    };
    const pages = renderDashboard(input);
    // The detector and the count, never the value: the page elided it and the log must not carry it back.
    for (const [detector, count] of Object.entries(pages.elided)) {
      ctx.log.warn("dashboard.sweep.elided", { detector: sweepClass(detector), count });
    }
    const summary = input.history.runs.at(-1);
    if (summary === undefined) throw new Error("today's summary missing from the board history");
    ctx.log.info("dashboard.rendered", { findings: input.findings.length, history: input.history.runs.length });
    const board: DashboardArtifacts = { input, pages, summary };
    if (ctx.run.config.config.scan.profile !== "full") return board;
    const management = c.laneChecks?.readManagement;
    if (management !== undefined) {
      const accounts = new Set(input.accounts.map((a) => a.id));
      board.readManagement = {
        v: 1,
        generation: ctx.run.config.config.authority.generation,
        total: management.length,
        rows: management.filter((row) => accounts.has(row.account)).slice(0, READ_MANAGEMENT_MAX_SCOPES),
      };
    }
    // Projection failures leave the released board available.
    try {
      const heads = c.heads;
      const head = heads?.status === "OK" || heads?.status === "PARTIAL_WRITE" ? heads.head : null;
      const generation = ctx.run.config.config.authority.generation;
      const prior = await previousAccountReads(c, head, generation, input.run);
      return {
        ...board,
        accountReads: {
          ...projectAccountReads(plan, digest.coverage.receipts, input.run, generation, prior),
          ...(digest.management_hub === true ? { management_hub: true } : {}),
        },
      };
    } catch (e) {
      ctx.log.warn("dashboard.account_reads.unbuilt", { error: errorInfo(e) });
      return board;
    }
  } catch (e) {
    ctx.log.warn("dashboard.unbuilt", { error: errorInfo(e) });
    return null;
  }
}

// The failure a FAILED run's digest names when no stage named one: the first wall note of a step the runner recorded
// (STEP_<NAME>_BREACHED or _OVERRAN), read back into a step name; the render step by default.
function breachFailure(notes: readonly Token[]): RunFailure {
  for (const note of notes) {
    const m = /^STEP_([A-Z_]+)_(?:BREACHED|OVERRAN)$/.exec(note);
    if (m === null) continue;
    const step = RunStep.safeParse((m[1] as string).toLowerCase());
    if (step.success) return { step: step.data, code: note };
  }
  return { step: "render", code: "RUN_FAILED" };
}

// Step 9: the digest, and the failure layout when the never-post gate refuses it (8a).
export function stage(): Stage {
  return fenced(async (ctx, a) => {
    const c = compositionOf(a);
    const plan = a.plan;
    const baseline = c.baseline;
    if (plan === undefined || baseline === null) throw new Error("baseline missing before render");
    const config = ctx.run.config;
    const now = new Date(ctx.run.clock.now()).toISOString();
    const chain = chainFor(c, a, ctx.run.run_id);
    const families = familiesOf(plan, c.eventScopes, plannedEventFamilies(config, a.receipts));
    const coverage = coverageOf(
      plan,
      a.receipts,
      a.controls,
      now,
      families,
      baseline.manifest?.coverage.unwatched ?? null,
    );
    coverage.event_reads = readsOf(c);
    const repostFingerprints = new Set(
      (c.baselineBoard?.findings ?? [])
        .filter((f) => f.state === "NEW" || f.state === "REOPENED")
        .map((f) => f.fingerprint),
    );
    const consoleAt = consoleOrigin(config.config.console);
    // the digest's shape is the fold's signed digest.* (the log profile's wiring over it), never config.yaml.
    const shape = digestShape(config, c.authority?.state ?? null, ctx.run.clock.now());
    // The Console always needs this run's board. Only the digest links are optional.
    const links = dashboardLinks({
      region: ctx.run.home_region,
      state_bucket: config.config.state.bucket,
      instance_id: config.config.instance_id,
      profile: config.config.scan.profile,
      run_id: ctx.run.run_id,
      analyst_role_name: config.config.digest.analyst_role_name,
      ...(consoleAt === undefined ? {} : { console_url: consoleAt }),
    });
    // A run a fail-class wall marked FAILED (the scope step past twenty seconds, say) still renders: the digest input
    // names the failing step from the runner's note, or the render refuses a FAILED run with no failure and the day
    // ends with no digest at all.
    const state = worstState(c.state, ctx.state);
    const failure = c.failure ?? (state === "FAILED" ? breachFailure(a.degraded_by) : undefined);
    const built = buildDigestInput({
      now,
      made: c.made,
      held: runHeldHandles(c, a),
      run: {
        run_id: ctx.run.run_id,
        started: ctx.run.started,
        state,
        // What degraded the run, by note: the stages' own (NORMALISE_REJECTED, LLM_*) and the runner's STEP_*_BREACHED,
        // so the layout chooser reads neither a rejected day nor a rules step that ran out of time as quiet.
        degraded_by: [...new Set([...c.notes, ...a.degraded_by])],
        instance_id: config.config.instance_id,
        ...(failure === undefined ? {} : { failure }),
      },
      baseline: {
        run_id: baseline.run_id,
        repost: baseline.repost,
        unconfirmed: baseline.unconfirmed_post,
        bootstrap: baseline.mode === "BOOTSTRAP",
        repostFingerprints,
      },
      coverage,
      chain: { prev: chain.prev_chain_hash, cur: chain.chain_hash },
      findings: a.findings,
      handedOff: handedOffTo(config.config.digest.companion_profiles),
      // the run during a pause, and the first run after one, say who paused and until when.
      paused: pausesSince(
        c.authority?.state ?? null,
        c.heads?.head == null ? null : Date.parse(c.heads.head.started),
        ctx.run.clock.now(),
      ),
      lifecycle: c.lifecycle?.counts ?? null,
      vulnCells: c.vulns?.cells,
      resolvedScopes: c.lifecycle?.resolved_scopes ?? {},
      suppressions: config.suppressions,
      ...(c.ruleStatus === null ? {} : { ruleStatus: ruleStatusRows(c.ruleStatus, config.policy.rules.shadow_days) }),
      policyDelta: c.policyDelta,
      model: c.model,
      installedScanner: config.installedScanner,
      signedInvestigations: installedInvestigationLanes(c.authority?.state),
      evidence: a.evidence,
      events: a.events,
      warmDays: c.roll?.aggregates.warm_days ?? 0,
      handles: c.handles,
      accounts: plan.accounts.map((p) => ({ id: p.account, ...(p.alias === undefined ? {} : { alias: p.alias }) })),
      failedAccounts: [...new Set(coverage.receipts.filter((r) => r.status === "FAILED").map((r) => r.account))],
      settings: {
        max_items: shape.max_items,
        // The authority ledger's value (config/policy.ts withLedgerPolicy), or the release's default.
        min_severity: config.policy.digest.min_severity,
        critical_reminder_days: shape.critical_reminder_days,
        high_reminder_days: shape.high_reminder_days,
        board_weekday: shape.board_weekday,
        ...(shape.timezone === "Etc/UTC" ? {} : { timezone: shape.timezone }),
        ...(shape.board_also === null ? {} : { board_also: shape.board_also }),
      },
      footer: {
        image_digest: c.imageDigest,
        rulepack_version: RULEPACK_VERSION,
        // no policy is read from git, so there is no commit to name; the policy hash stands alone.
        policy_git_sha: PLACEHOLDER_SHA,
        policy_hash: config.hashes.config_hash,
        // No Slack bot to pin since: the footer says "no push destination" rather than a workspace.
        region: ctx.run.home_region,
        state_bucket: config.config.state.bucket,
        // Where the digest sends a reader. Absent on a console-less install, and the footer then carries the
        // state-bucket links it carried before the console existed.
        ...(consoleAt === undefined ? {} : { console_url: consoleAt }),
      },
      canaries: canaryStrings(c),
      detector_packs: config.policy.detectors.packs,
      packs: config.policy.rules.packs,
    });
    const { org, hub_account } = plan;
    const base: DigestInput = org.management_account === hub_account ? { ...built, management_hub: true } : built;
    // The board first, and the footer carries its links only once the page exists in this run: a link to a board that
    // was not built would open a stale page, or nothing, and say neither.
    c.dashboard = await buildDashboard(ctx, c, a, base, links, now);
    const input: DigestInput =
      shape.dashboard && c.dashboard !== null
        ? {
            ...base,
            footer: {
              ...base.footer,
              board_url: links.board_url,
              ...(links.switch_role_url === undefined ? {} : { switch_role_url: links.switch_role_url }),
            },
          }
        : base;
    c.digest = input;
    const first = renderDigest(input);
    if (first.ok) {
      c.render = first;
      ctx.log.info("render.digest.built", {
        layout: first.layout,
        replies: first.thread.replies.length,
        demoted: first.demoted.length,
      });
      return {};
    }
    // Code and detail: the detail is a position (`parent`, `reply 3 (f/xxxx)`), a detector name and a count, or a
    // four-character prefix — never the text that tripped the gate.
    ctx.log.error("render.digest.refused", { violations: violationFields(first.violations) });
    c.failure = { step: "render", code: "REDACTION_FAILURE" };
    c.onlyReportRefused = state === "COMPLETE" || state === "PARTIAL";
    degrade(c, "DEGRADED", "REDACTION_FAILURE");
    const refusedInput: DigestInput = failureInput(input, "REDACTION_FAILURE");
    // The board is not posted, so the gate's refusal does not empty it: the findings the channel could not carry are on
    // the page, under the analyst role, with the DEGRADED state the ledger records.
    const refused: DigestInput = { ...base, run: refusedInput.run };
    c.dashboard = await buildDashboard(ctx, c, a, refused, links, now);
    const { board_url: _b, switch_role_url: _s, ...footerNoBoard } = refusedInput.footer;
    const fallback: DigestInput =
      c.dashboard === null || !shape.dashboard
        ? { ...refusedInput, footer: footerNoBoard }
        : {
            ...refusedInput,
            footer: {
              ...footerNoBoard,
              board_url: links.board_url,
              ...(links.switch_role_url === undefined ? {} : { switch_role_url: links.switch_role_url }),
            },
          };
    const second = renderDigest(fallback);
    if (!second.ok) {
      // Log the fallback refusal with its reasons too so a refused fallback layout states why it failed
      // layout was refused as well" with nothing to say why, and the board read "Nothing was measured".
      ctx.log.error("render.failure.refused", { violations: violationFields(second.violations) });
      throw new WardenError("REDACTION_FAILURE", ExitCode.DEGRADED, "the failure layout was refused as well");
    }
    c.digest = fallback;
    c.render = second;
    return { state: "DEGRADED", note: "REDACTION_FAILURE" };
  });
}
