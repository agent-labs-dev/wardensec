import { z } from "zod";
import type { AccountId, RunId } from "../../model/index.js";
import { stateKeys } from "../../model/manifest.js";
import { observe } from "../../obs/capture.js";
import { errorInfo } from "../../obs/errors.js";
import { logId } from "../../obs/fields.js";
import { readTrusted, type TrustedAnchor } from "../../state/trusted.js";
import { inRegionalRegistry, parseImageRef } from "../../vulns/images.js";
import { platformKey } from "../../vulns/inventory.js";
import type { VulnMatch } from "../../vulns/match/index.js";
import { advanceOpen, matchesDigest, OpenState } from "../../vulns/open.js";
import { buildReceipts } from "../../vulns/receipts.js";
import { blindRowOfKnowledge, cellViews } from "../../vulns/view-build.js";
import { STEP_WALL_MS } from "../budgets.js";
import { notePlatforms, noteSoftware } from "../collect.js";
import {
  assertRecording,
  type Composition,
  closeCollectors,
  compositionOf,
  degrade,
  hasComposition,
  recordingSignal,
} from "../composition.js";
import type { Stage, StageOutcome } from "../lifecycle.js";
import { floorOf, type ListFloor, readListFloor } from "../list-floor.js";
import { scanReadPass } from "../scan-read.js";
import type { ScopePlan } from "../scope.js";
import { hitKey, readTickVulnHits, type TickVulnHitsRead } from "../tick-vuln-hits.js";
import { inventoryOf, KnowledgeState, runVulnChain } from "../vuln-chain.js";
import { dataReceipts, podDigests, sweepVulnSources, type VulnSweep } from "../vuln-sources.js";
import type { InspectorSeen } from "../vulns-reach.js";
import { readSelfList, runSelf } from "../vulns-self.js";
import { iamScopeOf, packageKeyOf, partStatus, receiptCellStatus, vulnViewOf } from "../vulns-view.js";
import type { StageDeps } from "./common.js";

// The scanner sweep's vulnerability step: after collection and before the rules, the full run matches the running
// software its collectors reported against the newest verified advisory knowledge, and records the knowledge watermark
// its manifest and ledger carry (src/run/vuln-chain.ts).

// The step's last minute is the shards' read and the match. The sources read for what is left before it, however long
// the prior state took (budgets.ts STEP_WALL_MS.vulns).
const MATCH_WALL_MS = 60_000;
const SOURCES_WALL_MS = STEP_WALL_MS.vulns - MATCH_WALL_MS;

/**
 * vulns/knowledge.json as the trusted read finds it: at the version the newest chained run bound, never at whatever the
 * key holds now.
 */
async function readPrior(
  ctx: Parameters<Stage>[0],
  c: Composition,
  store: Composition["store"],
  key: string,
  hub: AccountId,
): Promise<KnowledgeState | null> {
  if (store === null) return null;
  const anchor: TrustedAnchor = c.trustedAnchor ?? { kind: "none" };
  try {
    if (anchor.kind === "bound" && anchor.state.vuln_knowledge === undefined) {
      return await scanReadPass("vulns_state", () => store.getJson(KnowledgeState, key));
    }
    const read = await readTrusted(store, anchor, "vuln_knowledge", key, KnowledgeState);
    if (read.rewrite !== null && !c.collectionClosed) {
      c.signals.push({
        code: "STATE_OBJECT_REWRITTEN",
        account: hub,
        subject: read.rewrite.name,
        facts: { current: read.rewrite.current, recorded: read.rewrite.recorded, writer: "unknown" },
      });
    }
    return read.value;
  } catch (e) {
    // A state object that does not read is a first run's: the floor the runs recorded still holds.
    ctx.log.warn("vulns.state.unread", { error: errorInfo(e) });
    return null;
  }
}

/** The lists the runs before this one and the checks between them accepted; null when one of them does not read. */
async function readFloor(
  ctx: Parameters<Stage>[0],
  c: Composition,
  store: Composition["store"],
): Promise<ListFloor | null> {
  if (store === null) return { sealed: null, checked: [] };
  const anchor = c.trustedAnchor ?? { kind: "none" };
  const floor = await readListFloor(
    store,
    anchor.kind === "none" ? (c.baseline?.run_id ?? null) : (anchor.run_id as RunId),
  );
  if (floor === null) ctx.log.warn("vulns.state.unread", { error: errorInfo(new Error("an earlier list is unread")) });
  return floor;
}

/** The ticks' new-match objects since the run before this one finished; none before a first run. */
async function readTicks(
  ctx: Parameters<Stage>[0],
  c: Composition,
  store: Composition["store"],
): Promise<TickVulnHitsRead> {
  const since = c.baseline?.manifest?.finished;
  if (store === null || since === undefined) return { objects: 0, first_seen: new Map(), unread: false };
  return await readTickVulnHits(store.withProfile("full"), Date.parse(since), ctx.run.clock.now());
}

function adoptedRelease(c: Composition): string | null {
  const trust = (c.authority?.held as { trust?: { adopted?: { release_sha256?: unknown } | null } } | undefined)?.trust;
  const sha = trust?.adopted?.release_sha256;
  return typeof sha === "string" && /^[0-9a-f]{64}$/.test(sha) ? sha : null;
}

function notePackages(
  ctx: Parameters<Stage>[0],
  c: Composition,
  plan: ScopePlan,
  scopes: VulnSweep["packages"],
  matches: readonly VulnMatch[],
): void {
  const wanted = new Set<string>();
  for (const m of matches) {
    if (m.status !== "affected" || m.source === "platform") continue;
    const k = packageKeyOf(m, c.packages);
    if (k !== undefined) wanted.add(k);
  }
  if (wanted.size === 0) return;
  for (const s of scopes) {
    const rows = s.rows.filter((p) => wanted.has(p.key) && !c.packageEids.has(p.key));
    noteSoftware(ctx, c, plan, s.account, s.region, s.api, "sw.package", rows, (row, eid) =>
      c.packageEids.set(row.key, eid),
    );
  }
}

const OWN_ECR: ReadonlySet<string> = new Set(["ecr_private", "ecr_pull_through"]);
const RESOURCE_OF: Readonly<Record<string, "instance" | "image" | "lambda">> = {
  AWS_EC2_INSTANCE: "instance",
  AWS_ECR_CONTAINER_IMAGE: "image",
  AWS_LAMBDA_FUNCTION: "lambda",
};
const SCAN_STATUS = /^[A-Z0-9_]{1,64}$/;

/**
 * the images and Inspector's own items become records (V-046, V-048 and V-050's checks that need them are judged on
 * what was read instead of standing ABSENT), and what those reads show the scanner cannot see into becomes a blind row
 * on the record it stands on (V-050): a running image no registry scans (registry_unscanned), a Lambda function where
 * Inspector answered that it does not scan Lambda (inspector_off), a resource Inspector covers but does not scan
 * (inspector_not_scanning, with its reason), and a finding an Inspector filter suppresses.
 */
function noteBlind(ctx: Parameters<Stage>[0], c: Composition, plan: ScopePlan, sweep: VulnSweep): void {
  for (const s of sweep.taskEnis)
    noteSoftware(
      ctx,
      c,
      plan,
      s.account,
      s.region,
      "ec2:DescribeNetworkInterfaces",
      "ec2.eni",
      s.rows,
      () => undefined,
    );
  for (const instance of sweep.instances) {
    if (instance.inspectorOff)
      c.vulnBlindSeen.push({ row: "none", eid: instance.eid, resource: "instance", reason: "inspector_off" });
    if (instance.ssm?.reason !== "ssm_unmanaged") continue;
    const row = blindRowOfKnowledge(instance.ssm, instance.eid, false);
    if (row?.row === "none") c.vulnBlindSeen.push(row);
  }
  for (const s of sweep.images) {
    noteSoftware(ctx, c, plan, s.account, s.region, s.api, "sw.image", s.rows, (row, eid) => {
      if (row.running_in.length === 0) return;
      const scanning = s.scanning[s.rows.indexOf(row)];
      const own = OWN_ECR.has(row.registry_class);
      if (!own || scanning === false)
        c.vulnBlindSeen.push({ row: "none", eid, resource: "image", reason: "registry_unscanned" });
      if (s.inspectorOff && inRegionalRegistry(parseImageRef(row.ref), s.account, s.region))
        c.vulnBlindSeen.push({ row: "none", eid, resource: "image", reason: "inspector_off" });
    });
  }
  for (const s of sweep.inspector) {
    noteSoftware(ctx, c, plan, s.account, s.region, s.api, s.kind, s.rows, (row, eid) => {
      const r = row as { scan_status?: string; reason?: string; resource_type?: string; status?: string };
      if (s.kind === "insp.coverage" && r.scan_status === "INACTIVE") {
        const resource = RESOURCE_OF[r.resource_type ?? ""];
        if (resource === undefined) return;
        c.vulnBlindSeen.push({
          row: "none",
          eid,
          resource,
          reason: "inspector_not_scanning",
          ...(r.reason !== undefined && SCAN_STATUS.test(r.reason) ? { scan_status: r.reason } : {}),
        });
      } else if (s.kind === "insp.finding" && r.status === "SUPPRESSED")
        c.vulnBlindSeen.push({ row: "suppressed", eid });
    });
  }
  // The functions of a scope Inspector does not scan for Lambda: one row each, on its runtime's record.
  for (const u of sweep.lambdaUnscanned) {
    for (const p of sweep.platforms) {
      if (p.account !== u.account || p.region !== u.region) continue;
      for (const row of p.rows) {
        if (row.name !== "lambda/runtime") continue;
        const eid = c.platformEids.get(platformKey(row));
        if (eid !== undefined) c.vulnBlindSeen.push({ row: "none", eid, resource: "lambda", reason: "inspector_off" });
      }
    }
  }
}

const Finding = z.looseObject({
  type: z.string(),
  status: z.string(),
  resource: z.string().min(1),
  vuln_id: z.string().optional(),
  exploit_available: z.enum(["YES", "NO", "UNKNOWN"]).catch("UNKNOWN"),
});

/**
 * Inspector's active findings, for the two facts only it knows: a network-reachability finding says an instance can be
 * reached from the internet, and a flaw's exploit-available flag says a public exploit exists (src/vulns/facts.ts).
 * A closed or suppressed finding says neither.
 */
function inspectorSeen(sweep: VulnSweep): InspectorSeen[] {
  const out: InspectorSeen[] = [];
  for (const s of sweep.inspector) {
    if (s.kind !== "insp.finding") continue;
    for (const row of s.rows) {
      const f = Finding.safeParse(row);
      if (!f.success || f.data.status !== "ACTIVE") continue;
      if (f.data.type === "NETWORK_REACHABILITY") {
        out.push({ resource: f.data.resource, type: "network", exploit_available: f.data.exploit_available });
      } else if (f.data.type === "PACKAGE_VULNERABILITY" && f.data.vuln_id !== undefined) {
        out.push({
          resource: f.data.resource,
          type: "flaw",
          vuln_id: f.data.vuln_id,
          exploit_available: f.data.exploit_available,
        });
      }
    }
  }
  return out;
}

export function stage(deps: StageDeps): Stage {
  return async (step, a) => {
    if (!hasComposition(a) || deps.advisories === undefined) return {};
    const config = step.run.config;
    if (config.config.scan.profile !== "full") return {};
    const hub = a.hub?.account ?? a.plan?.hub_account;
    if (hub === undefined) return {};
    const c = compositionOf(a);
    // This step reads the platforms, evidence and receipts the collectors left: one still out there adds none.
    closeCollectors(c);
    // Every read and write of this step ends with its wall, and at the latest where recording closes.
    const ctx = { ...step, signal: recordingSignal(c, step.signal) };
    const store = c.store?.until(ctx.signal) ?? null;
    const now = new Date(ctx.run.clock.now());
    let packageScopes: VulnSweep["packages"] = [];
    let receiptEntries: VulnSweep["receipts"] | null = null;
    let outcome: StageOutcome = {};
    // Until the chain returns, a step deadline leaves this record, not a silent gap.
    c.knowledge = {
      record: {
        source: "none",
        watermark: null,
        none_reason: "unread",
        fallback: null,
        inventory: { resources: 0, identities: 0 },
        records: 0,
        matches: 0,
        held: 0,
      },
      matches: [],
    };
    const key = stateKeys.knowledgeState(config.config.instance_id);
    const prior = await readPrior(ctx, c, store, key, hub);
    try {
      assertRecording(c);
      const home = a.plan?.home_region ?? ctx.run.home_region;
      let leftOut = 0;
      // the scanner's own sources, every planned account and region, before the chain matches anything.
      const plan = a.plan;
      if (plan !== undefined) {
        const started = ctx.run.clock.now();
        const sweep = await sweepVulnSources(ctx, c, plan, {
          deadline_ms: started + Math.max(0, Math.min(SOURCES_WALL_MS, ctx.deadline.remaining() - MATCH_WALL_MS)),
          pods: podDigests(c.evidence, c.handles),
        });
        assertRecording(c);
        // A Region a limit cut is a read this run did not finish: its receipt joins the run's, so coverage counts it,
        // SCAN_BUDGET_TRUNCATED names it (collectors/budget.ts), and the run is not COMPLETE.
        if (sweep.cut.length > 0) {
          a.receipts.push(...sweep.cut);
          for (const r of sweep.cut) observe(ctx.capture, (cap) => cap.receipt(r, started));
          degrade(c, "PARTIAL", "COLLECT_PARTIAL");
          outcome = { state: "PARTIAL", note: "COLLECT_PARTIAL" };
        }
        for (const p of sweep.platforms) {
          c.platforms.push(...p.rows);
          notePlatforms(ctx, c, plan, { account: p.account }, p.region, p.api, p.rows);
        }
        // the images and Inspector's own items become records, so V-046/V-048/V-050's checks that need them are judged
        // on what was read instead of standing ABSENT.
        noteBlind(ctx, c, plan, sweep);
        c.taskArns = new Map(
          sweep.images.flatMap((scope) =>
            scope.rows.flatMap((row) => (row.ecs_tasks ?? []).map((t) => [c.keyed(t.task), t.task] as const)),
          ),
        );
        c.vulnInspector = inspectorSeen(sweep);
        c.packages = sweep.packages.flatMap((p) => p.rows);
        // the data services' own coverage entries, from the collectors that read them in collect_aws.
        receiptEntries = [...sweep.receipts, ...dataReceipts(a.receipts, c.vulnSources, partStatus, receiptCellStatus)];
        packageScopes = sweep.packages;
      }
      // the release the ledger adopted, never one a file in the pod names.
      c.vulnRelease = adoptedRelease(c);
      // Kept before the match: when the match is cut, the 5-minute checks still match this inventory in their own time.
      c.vulnInventory = inventoryOf(c.platforms, c.packages);
      ctx.signal.throwIfAborted();
      const sources = await deps.advisories(ctx, { account: hub, region: home }, c.vulnRelease);
      const selfList = await readSelfList(sources?.release);
      const inventory = c.vulnInventory;
      const sealed = c.baseline?.manifest?.knowledge?.watermark ?? null;
      const boundNow = async () => {
        const floor = await readFloor(ctx, c, store);
        return floor === null ? "unread" : await floorOf({ sealed, floor, prior, sources, now });
      };
      const matchAt = (bound: Awaited<ReturnType<typeof boundNow>>) =>
        runVulnChain({
          sources,
          platforms: [],
          inventory,
          now,
          hub,
          mode: config.policy.intel.advisories.fetch,
          prior,
          sealed: bound === "unread" ? null : bound,
          floor_unread: bound === "unread",
          ...(selfList === null ? {} : { also_wanted: selfList.identities }),
        });
      const bound = await boundNow();
      let r = await matchAt(bound);
      if (bound !== "unread" && r.record.source === "feed") {
        // A 5-minute check may have accepted a newer list while this one was read: this run is held to that one too.
        const live = await boundNow();
        const held = Math.max(bound?.feed_seq ?? 0, r.record.watermark?.feed_seq ?? 0);
        if (live === "unread" || (live?.feed_seq ?? 0) > held) r = await matchAt(live);
      }
      // A list an ended read cut short is no list: the record stays `unread`.
      ctx.signal.throwIfAborted();
      c.knowledge = { record: r.record, matches: r.matches };
      c.vulnAdvisories = r.advisories;
      if (receiptEntries !== null) {
        // 4.7: the sources' receipts with the knowledge watermark they were matched under.
        const w0 = r.record.watermark;
        c.vulnReceipts = buildReceipts({
          run_id: ctx.run.run_id,
          entries: receiptEntries,
          watermark: {
            feed_seq: w0?.feed_seq ?? null,
            head_sha256: w0?.head_sha256 ?? null,
            delegation_serial: w0?.delegation_serial ?? null,
            baseline_release: w0?.baseline_release ?? null,
          },
          keyed: c.keyed,
        });
        c.vulnCells = cellViews(c.vulnReceipts);
      }
      c.signals.push(...r.signals);
      // the release's own software against the same knowledge; SELF_VULNERABLE reaches V-025.
      const self = runSelf({
        list: selfList,
        records: r.records,
        hub,
        first_seen_running: prior?.first_run_at ?? now.toISOString(),
      });
      if (self !== null) {
        c.selfVulns = self.view;
        if (self.signal !== null) c.signals.push(self.signal);
      }
      // The package rows an affected match stands on become records, so the finding has one to cite. Only those: a
      // package nothing matched is inventory, not evidence.
      if (plan !== undefined) notePackages(ctx, c, plan, packageScopes, r.matches);
      if (r.record.source !== "none") {
        // the digest the ledger record carries, the open matches advanced against it, and the view the rules read.
        c.knowledge.record = { ...r.record, matches_sha256: matchesDigest(r.matches) };
        const instance = config.config.instance_id;
        const openKey = stateKeys.vulnsOpen(instance);
        const priorOpen = await store?.readVersionedJsonForMerge(OpenState, openKey).catch((error) => {
          ctx.log.warn("vulns.state.unread", { error: errorInfo(error) });
          return undefined;
        });
        // what the ticks since the last run saw first.
        const ticks = await readTicks(ctx, c, store);
        assertRecording(c);
        const affectedNow = r.matches.filter((m) => m.status === "affected");
        const dated = new Map<string, string>();
        for (const m of affectedNow) {
          const at = ticks.unread ? undefined : ticks.first_seen.get(hitKey(c.keyed, m.resource, m.advisory));
          if (at !== undefined) dated.set(`${m.resource}\u0000${m.advisory}`, at);
        }
        c.vulnsOpen = advanceOpen({
          prior: priorOpen?.value ?? null,
          matches: r.matches,
          platforms: c.platforms,
          now: now.toISOString() as never,
          run_id: ctx.run.run_id,
          first_seen: (resource, advisory) => dated.get(`${resource}\u0000${advisory}`) as never,
        });
        ctx.log.info("vulns.tick.filed", {
          objects: ticks.objects,
          hits: ticks.first_seen.size,
          filed: dated.size,
          unconfirmed: ticks.first_seen.size - dated.size,
          unread: ticks.unread,
        });
        if (ticks.unread) ctx.log.warn("vulns.tick.unread", {});
        if (store !== null && priorOpen !== undefined) {
          try {
            await store.putVersionedJsonForMerge(OpenState, openKey, c.vulnsOpen, priorOpen.etag);
          } catch (e) {
            // The next run then sees these matches as new; nothing closes on a lost object.
            ctx.log.warn("vulns.state.unwritten", { error: errorInfo(e) });
          }
        }
      }
      assertRecording(c);
      // Source visibility stands on the sweep even when advisory verification fails.
      if (receiptEntries !== null || r.record.source !== "none") {
        const priorPackages = new Map(
          (c.baselineSnapshot?.evidence ?? [])
            .filter((e) => e.kind === "sw.package" && e.collector_run_id === c.baseline?.run_id)
            .map(({ eid, ahash, observed_at }) => [eid, { ahash, observed_at }]),
        );
        const priorImages = new Map(
          (c.baselineSnapshot?.evidence ?? [])
            .filter((e) => e.kind === "sw.image" && e.collector_run_id === c.baseline?.run_id)
            .map((e) => [e.eid, e]),
        );
        c.vulnsBuild = { matches: r.matches, advisories: r.advisories, priorPackages, priorImages };
        const iam = iamScopeOf(ctx, a);
        const built = vulnViewOf(c, c.vulnsBuild, a.receipts, a.evidence, iam === undefined ? {} : { iam });
        c.vulns = built.view;
        leftOut = built.left_out;
      }
      if (r.next !== null && store !== null) {
        try {
          // bound in this run's manifest by the version S3 assigned, so the next run reads exactly this one.
          const put = await store.putJsonVersioned(KnowledgeState, key, r.next);
          if (put.version_id === null) {
            ctx.log.error("state.trusted.unversioned", {
              step: "vuln_knowledge",
              run_id: logId("run_id", ctx.run.run_id),
            });
          } else if (!c.collectionClosed)
            c.vulnKnowledgeBinding = { key: put.key, version_id: put.version_id, sha256: put.sha256 };
        } catch (e) {
          // The next run goes on from the state before this one; the floor stands on the runs' records (list-floor.ts).
          ctx.log.warn("vulns.state.unwritten", { error: errorInfo(e) });
        }
      }
      ctx.log.info("vulns.matched", {
        source: r.record.source,
        resources: r.record.inventory.resources,
        identities: r.record.inventory.identities,
        records: r.record.records,
        matches: r.record.matches,
        left_out: leftOut,
      });
    } catch (e) {
      ctx.log.warn("vulns.knowledge.unread", { error: errorInfo(e) });
    }
    return outcome;
  };
}
