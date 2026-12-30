import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { fileURLToPath, pathToFileURL } from "node:url";
import { canon } from "../src/authority/kernel/canon.js";
import { defendOn } from "../src/authority/kernel/defend-on.js";
import { STACK_TEMPLATES } from "../src/authority/kernel/kinds/install-params.js";
import {
  DEMO_HUB,
  DEMO_RELEASE,
  DEMO_RELEASE_TRUST,
  DEMO_SETUP_PARAMS,
  demoAdoption,
  demoCheck,
  demoDoors,
  demoInventory,
  demoLaneRead,
} from "../src/console/__fixtures__/demo-install.js";
import { demoUlid } from "../src/console/__fixtures__/demo-plans.js";
import { FIRST_SCAN_REGIONS, firstScanBoard } from "../src/console/__fixtures__/first-scan.js";
import {
  type LocalAuthorityOptions,
  localAuthority,
  localRecord,
} from "../src/console/__fixtures__/local-authority.js";
import {
  beforeSignatureAdvisorySignals,
  newMemberAccountFindings,
  orgTrailMemberFindings,
  ownCheckFindings,
  ownDefaultGroupFindings,
  parentZoneCheck,
  startupLaneReceipts,
  startupStallSignals,
} from "../src/console/__fixtures__/scenario-checks.js";
import { ALICE, consoleHarness, HOST, SIGN_HOST, stubToken, VIEWER } from "../src/console/__fixtures__/signing.js";
import { recordsChat } from "../src/console/code-chat.js";
import { askMeasure, wireAuthority } from "../src/console/command.js";
import { defendReport, stateReports } from "../src/console/defend-first-due.js";
import { liveSourceOf } from "../src/console/live-source.js";
import { RunbookBook } from "../src/console/pages/runbook.js";
import { defendChosenNotRun } from "../src/console/pages/settings/defend.js";
import { consoleReaders, signedChangesSince } from "../src/console/readers.js";
import { ruleWizardReads } from "../src/console/rule-reads.js";
import { handleConsoleRequest } from "../src/console/server.js";
import { ConsoleStore } from "../src/console/store.js";
import { selfVulnsReader, vulnDetailReader, vulnReaders } from "../src/console/vulns-readers.js";
import { SILENT_TICK_AGE_S } from "../src/defend/integrity.js";
import { newestInventory } from "../src/footprint/read.js";
import { inventoryKey } from "../src/footprint/record.js";
import { newestProgress } from "../src/footprint/uninstall-progress.js";
import {
  type JournalSource,
  readJournalAdoption,
  readJournalDoors,
  readJournalDrift,
  readJournalEntries,
  readJournalSignInCallbacks,
  readJournalSteps,
} from "../src/gate/journal.js";
import { JOURNAL_PREFIX, journalKey } from "../src/gate/lease.js";
import { NO_TRAIL_GROUP } from "../src/install/trail-group.js";
import { type ConsoleConfig, NO_OPERATORS, type OperatorsFile } from "../src/model/config.js";
import type { Finding } from "../src/model/finding.js";
import { ledgerStreamName } from "../src/model/ledger.js";
import { stateKeys, statePrefix } from "../src/model/manifest.js";
import { RunId, sha256Hex } from "../src/model/primitives.js";
import { daysLeft } from "../src/notify/license.js";
import { alarmNameOf } from "../src/obs/plane.js";
import { decodeTelemetry, encodeTelemetry, type RunTelemetry } from "../src/obs/telemetry.js";
import { baselineFacts } from "../src/posture/__fixtures__/posture.js";
import { encodePosture } from "../src/posture/store.js";
import { previewGuards } from "../src/preview/guards.js";
import { selfCodeSpec } from "../src/rules/selfcodes/index.js";
import type { SelfSignal } from "../src/rules/types.js";
import { HOME_REGION, HUB, healthyDeadmanReads, makeOfflineEstate } from "../src/run/__fixtures__/estate.js";
import { liveRun } from "../src/run/__fixtures__/live-runs.js";
import { scheduleOf } from "../src/run/schedule.js";
import type { DeadmanReads } from "../src/selfcheck/deadman.js";
import { boardFor } from "../src/state/__fixtures__/fakes.js";
import { canonicalJson } from "../src/state/chain.js";
import type { StateStore } from "../src/state/s3.js";
import { probeKey } from "../src/verifier/tick.js";
import { buildRunbooks } from "./build-runbooks.js";
import {
  AS_COOKIE,
  DEMO_DEFEND_CLASSES,
  demoLicence,
  demoSignerPage,
  describeHandoff,
  describeView,
  kubeStub,
  LOCAL_LINKS,
  LOOPBACK,
  type LocalConsole,
  type LocalRequest,
  type LocalResponse,
  PEOPLE,
  personOf,
  readBody,
  SIGNER_LINKS,
  treeParamsManifest,
  warrantHandoff,
  warrantPage,
  warrantWords,
} from "./console-local.js";

// `npm run console:fresh` — the console of an install a person has just set up: the first signature is done, one
// approver (alice) and one reader (viewer) are in, and nothing has run yet. No board, no run, no finding, no
// vulnerability, no plan, no live case. The readers are the deployed console's own (command.ts) over an empty state
// bucket, and every other dependency command.ts wires is wired here the same way over that bucket: the gate's journal
// (one reconcile that applied the genesis records, as a fresh install's first reconcile does), the checks function
// (answers as an install that has finished its guided steps), the advisory fetch and its status, the rule wizard's
// reads, the measure ask, and the readers' intervals, Witness flag and signed-change count from the console's fold.
// What is NOT the deployed wiring, and why: the sign-in and the passkey are fixtures (console-local.ts says what is
// fake); there is no AWS time (the node's clock stands in, as a console whose STS answer failed would); the
// runbooks are built from runbooks/ at the start, as a build writes dist/runbooks.json; the release's vendor rule packs
// are not in a source tree, so the console lists none. WARDEN_FRESH_DEFEND=1 turns Defend on in the
// first signature; otherwise the install is Watch only.

const DEFAULT_PORT = 8788;

export interface FreshOptions {
  readonly installedScanner?: true;
  readonly defend?: boolean;
  readonly wall?: () => number;
  /**
   * The first full scan's start, this long before the console's first moment: its Job active, only its start marker
   * written, the advisory fetch refused once.
   */
  readonly startedAgoMs?: number;
  /** The first full scan (the offline estate's) ended this long ago; `reported`: this hour's probe, no heartbeat. */
  readonly ended?: {
    readonly agoMs: number;
    readonly reported: boolean;
    readonly alarm?: boolean;
    readonly young?: boolean;
    // The scan's own ledger record does not read back before its wait ends, so the run holds its record of cases (as
    // a fresh install does): the console of a finished scan with no live record.
    readonly ledgerLate?: boolean;
  };
  /** No A17 readback: Defend chosen, not set up. */
  readonly noReadback?: true;
  /**
   * With `ended`: the scan's board, findings and account reads as the first live install's first full scan
   * wrote them (__fixtures__/first-scan.ts), and no live record, as that install had none; `liveRecord` keeps the one
   * the run wrote.
   */
  readonly firstScan?: {
    readonly liveRecord: boolean;
    readonly variant?: ScanVariant;
    /** The scenario's name and what it holds, for the banner. */
    readonly named?: { readonly name: string; readonly said: string };
  };
  /** The pager topic as the first scan reads it: nobody subscribed, or one subscription waiting for its click. */
  readonly pager?: "none" | "pending";
}

/**
 * The first scan of another install's shape: the inputs a live install read that made a page say something false on its
 * first day (src/console/__fixtures__/scenario-checks.ts), run through the product's own checks.
 */
export interface ScanVariant {
  /** Warden runs as ECS tasks on Fargate, in a network its own stack made. */
  readonly hosting?: "ecs";
  /** The console's address is an address record in the parent zone; nothing delegates its zone's name. */
  readonly edge?: "parent-zone";
  /** The live-event reader's first cycle drained a backlog of about fifteen minutes; every cycle since is fresh. */
  readonly lane?: "startup-backlog";
  /** The watched account is a member whose only trail is another account's organization trail. */
  readonly trail?: "org-member";
  /**
   * The scan ran before the first signature, so its vulnerability chain had no approved release to match against: only
   * the self check it raises is taken (the pages built on the run's own match are the offline estate's).
   */
  readonly advisories?: "before-first-signature";
}

// These scenarios use the facts reader's output shape and only specify facts fixed by their inputs.
const PARENT_ZONE_FACTS = { edge_dns: { parent_zone_A: true, ns_delegation: false } } as const;
const ORG_TRAIL_FACTS = { trails_foreign_org: true, trails_logging_clean: true } as const;

/**
 * The local scenarios built on the first scan (tools/console-local.ts WARDEN_LOCAL_SCENARIO), each the inputs one live
 * install read: `ecs` is the ECS install that showed all three of its self-check statements, on an organization member
 * account, as that install was; the other three are one input each, on the first scan's EKS install.
 */
export const SCAN_VARIANTS = Object.freeze({
  ecs: {
    variant: {
      hosting: "ecs",
      edge: "parent-zone",
      lane: "startup-backlog",
      trail: "org-member",
      advisories: "before-first-signature",
    },
    facts: { hosting: "ecs", ...PARENT_ZONE_FACTS, ...ORG_TRAIL_FACTS },
    said: "Warden on ECS on Fargate in its own network; one member account under another account's organization trail; the console's address an address record in the parent zone; the live-event reader's first cycle drained a 929 s backlog; the scan's advisory check ran before the first signature",
  },
  "org-trail-member": {
    variant: { trail: "org-member" },
    facts: { hosting: "eks", ...ORG_TRAIL_FACTS },
    said: "the account is a member whose only trail is another account's organization trail: no log group here, one idle Region",
  },
  "edge-in-parent-zone": {
    variant: { edge: "parent-zone" },
    facts: { hosting: "eks", ...PARENT_ZONE_FACTS },
    said: "the console's address is an address record in the parent zone; no NS record delegates its name",
  },
  "lane-startup-backlog": {
    variant: { lane: "startup-backlog" },
    facts: { hosting: "eks" },
    said: "the live-event reader's first cycle after start drained a 929 s backlog; every cycle since waited seconds",
  },
} as const satisfies Record<
  string,
  { readonly variant: ScanVariant; readonly said: string; readonly facts: Readonly<Record<string, unknown>> }
>);
export type ScanVariantName = keyof typeof SCAN_VARIANTS;

// The stacks a Watch install with Defend chosen and not yet set up has made: Defend's two stacks and the organization's
// come later or never. On ECS the runtime's stack takes the cluster stack's place, and genesis snapshots no parameter of
// it (STACK_TEMPLATES names no ECS stack).
const MADE_STACKS = ["base", "gate", "hub", "hubGlobal", "cluster", "address", "edge"] as const;
const ECS_MADE_STACKS = ["base", "gate", "hub", "hubGlobal", "address", "edge"] as const;
/** The live-event reader's first cycle after start ended this long before the first scan's end. */
const FIRST_CYCLE_BEFORE_SCAN_END_MS = 10 * 60_000;
/** What setup answered for the parameters no template defaults, as on the live install (names invented). */
const ANSWERED: Readonly<Record<string, string>> = {
  ClusterName: "reference-cluster",
  InstallId: "dem7hubq",
  OwnerEmail: "owner@example.com",
  ClusterAuditLogGroup: "/aws/eks/reference-cluster/cluster",
};

type LocalParam = NonNullable<LocalAuthorityOptions["params"]>[number];

/**
 * Every keeper parameter of the made stacks, as genesis snapshots them on a live install (src/install/params-snapshot.ts):
 * each template's own default, with the values setup answered (DEMO_SETUP_PARAMS) over the top.
 */
function installedParams(ecs = false): LocalParam[] {
  const manifest = treeParamsManifest();
  const dir = fileURLToPath(new URL("../infra/cloudformation/", import.meta.url));
  const out: LocalParam[] = [];
  for (const stack of ecs ? ECS_MADE_STACKS : MADE_STACKS) {
    const file = STACK_TEMPLATES[stack];
    const keepers = manifest?.templates.get(file);
    if (keepers === undefined) continue;
    const yaml = readFileSync(`${dir}${file}`, "utf8").split("\n");
    const start = yaml.indexOf("Parameters:");
    const defaults = new Map<string, string>();
    let name: string | null = null;
    for (const line of yaml.slice(start + 1)) {
      if (/^\S/.test(line)) break;
      const head = /^ {2}([A-Za-z][A-Za-z0-9]*):\s*$/.exec(line);
      if (head !== null) name = head[1] ?? null;
      const value = /^ {4}Default:\s*(.*)$/.exec(line);
      if (value !== null && name !== null) defaults.set(name, (value[1] ?? "").replace(/^["']|["']$/g, ""));
    }
    for (const [param, entry] of keepers) {
      // The genesis commitment is the first signature's own seal, never a value setup answers.
      if (entry.class !== "keeper" || param === "GenesisCommitment") continue;
      // An ECS install answers no cluster's name or audit log, borrows no node role and names no organization trail's
      // log group in this account: every other parameter keeps its template's default.
      const given = ecs
        ? ECS_SKIPPED.has(param)
          ? undefined
          : ANSWERED[param]
        : (DEMO_SETUP_PARAMS.find((p) => p.stack === stack && p.name === param)?.shown ?? ANSWERED[param]);
      const shown = given ?? defaults.get(param) ?? "";
      if (!/^[ -~]*$/.test(shown)) continue;
      out.push({ stack, name: param, value_sha256: createHash("sha256").update(shown).digest("hex"), shown });
    }
  }
  return out;
}

function withoutLocalTrail(params: readonly LocalParam[]): LocalParam[] {
  const trailParams = new Map([
    ["TrailLogGroupName", NO_TRAIL_GROUP],
    ["TrailLogGroupInAccount", "false"],
  ]);
  return [
    ...params.filter((p) => p.stack !== "hub" || !trailParams.has(p.name)),
    ...[...trailParams].map(([name, shown]) => ({
      stack: "hub",
      name,
      shown,
      value_sha256: createHash("sha256").update(shown).digest("hex"),
    })),
  ];
}

const ECS_SKIPPED: ReadonlySet<string> = new Set(["ClusterName", "ClusterAuditLogGroup"]);

/** The first live install's first scan over the run's own records (__fixtures__/first-scan.ts). */
async function seedTelemetry(
  state: StateStore,
  estate: ReturnType<typeof makeOfflineEstate>,
  telemetry: RunTelemetry,
): Promise<void> {
  const run = RunId.parse(telemetry.run_id);
  const encoded = encodeTelemetry(telemetry);
  if (!encoded.ok) throw new Error("fixture telemetry did not encode");
  estate.bucket.objects.set(stateKeys.telemetry(state.scope, run), encoded.body);

  // The demo replaces the scan's output; seed its ledger mirror and stream with the digest of that output.
  const head = await state.getLedgerHead();
  if (head?.run_id !== run || head.obs === undefined) return;
  const sealed = { ...head, obs: { ...head.obs, telemetry_sha256: sha256Hex(encoded.body) } };
  await state.putLedgerHead(sealed);
  estate.group.streams.set(ledgerStreamName(head.instance_id, run, head.profile), [canonicalJson(sealed)]);
}

/** What the product's own checks file from a variant's inputs, at the scan's end (scenario-checks.ts). */
async function variantRows(
  variant: ScanVariant,
  console: ConsoleConfig,
  account: string,
  region: string,
  scanEndMs: number,
): Promise<{ readonly filed: Finding[]; readonly own: SelfSignal[]; readonly dnsUnchecked: boolean }> {
  const edge =
    variant.edge === "parent-zone"
      ? await parentZoneCheck({
          console,
          account,
          region,
          nowMs: scanEndMs,
          authorityReachable: false,
        })
      : null;
  const delegation = edge?.receipts.find((r) => r.code === "EDGE_DELEGATION_DRIFT");
  const own: SelfSignal[] = [
    ...(edge?.signals.filter((s) => s.code === "EDGE_DELEGATION_DRIFT") ?? []),
    ...(variant.lane === "startup-backlog"
      ? await startupStallSignals({
          account,
          region,
          firstEndedMs: scanEndMs - FIRST_CYCLE_BEFORE_SCAN_END_MS,
          scanMs: variant.hosting === "ecs" ? scanEndMs - FIRST_CYCLE_BEFORE_SCAN_END_MS - 1 : scanEndMs,
        })
      : []),
    ...(variant.advisories === "before-first-signature"
      ? await beforeSignatureAdvisorySignals({ account, scanMs: scanEndMs })
      : []),
  ];
  return {
    own,
    dnsUnchecked: delegation?.status === "unobserved",
    filed: [
      ...ownCheckFindings(own),
      ...(variant.trail === "org-member" ? orgTrailMemberFindings() : []),
      ...(variant.hosting === "ecs"
        ? [...ownDefaultGroupFindings(), ...newMemberAccountFindings(FIRST_SCAN_REGIONS)]
        : []),
    ],
  };
}

/** The resource each variant row names: the organization trail by its name, the ECS network's default group by id. */
const VARIANT_NAMES: Readonly<Record<string, string>> = {
  "V-002": "org-trail",
  "V-009": "OutsideRole",
  "V-051": "sg-0c4e8a2b19d7f3065",
};

async function overlayFirstScan(
  state: StateStore,
  estate: ReturnType<typeof makeOfflineEstate>,
  runId: string,
  liveRecord: boolean,
  variant: ScanVariant = {},
  console: ConsoleConfig | null = null,
): Promise<number> {
  const { bucket } = estate;
  const id = RunId.parse(runId);
  const current = await state.getDashboardCurrent();
  if (current === null) throw new Error("the scan wrote no board");
  const readsKey = stateKeys.dashboardAccountReads(state.scope, id);
  const stored = bucket.objects.get(readsKey);
  const scopeHash =
    stored === undefined
      ? "0".repeat(64)
      : (JSON.parse(Buffer.from(stored).toString("utf8")) as { reads: { scope_hash: string } }).reads.scope_hash;
  const scanEnd = Date.parse(current.input.run.finished);
  const rows =
    console === null
      ? { filed: [], own: [], dnsUnchecked: false }
      : await variantRows(variant, console, HUB, HOME_REGION, scanEnd);
  const first = firstScanBoard(current.input, scopeHash, {
    ...(variant.hosting === undefined ? {} : { hosting: variant.hosting }),
    ...(variant.trail === "org-member" ? { orgTrail: true } : {}),
    filed: rows.filed,
    names: VARIANT_NAMES,
  });
  bucket.objects.delete(stateKeys.findings(state.scope, id));
  bucket.objects.delete(readsKey);
  await state.putFindings(boardFor(id, first.bundle));
  const published = {
    ...first.input,
    ...(rows.dnsUnchecked ? { console_dns_unchecked: true as const } : {}),
  };
  await state.putDashboardInput(id, published);
  await state.putDashboardHistory(published.history);
  await state.putDashboardAccountReads(published, first.accountReads);
  // The inventory the scan's footprint step writes: every piece of Warden a Watch install with Defend not yet set up
  // runs, priced (the offline run writes none; the live install's first scan did).
  bucket.objects.set(
    `${statePrefix(state.scope)}/${inventoryKey(runId)}`,
    Buffer.from(
      JSON.stringify(
        demoInventory(Date.parse(first.input.run.finished), false, {
          account: HUB,
          ...(variant.hosting === "ecs" ? { ecs: true as const } : {}),
        }),
      ),
      "utf8",
    ),
  );
  // How this install is set up, as the scan's posture step writes it: one approver, the cluster's audit log on, and
  // who can change Defend's code not read, since Defend is not set up.
  bucket.objects.set(
    stateKeys.posture(state.scope),
    encodePosture({
      run_id: runId,
      at_ms: Date.parse(first.input.run.finished),
      facts: baselineFacts({
        keepers: [{ name: "Alice", key_class: "synced", keys: 1 }],
        // On ECS there is no cluster audit log and no node group of Warden's (ecs-hosting.test.ts ECS_FACTS).
        ...(variant.hosting === "ecs"
          ? {
              hosting: "ecs" as const,
              audit_log: null,
              node: { signed_dedicated: null, live_dedicated: null },
              guard: { signed: "none" as const, live: null, member_account: true },
            }
          : { audit_log: { signed: "on" as const, live: "on" as const } }),
        defend_code: null,
      }),
    }),
  );
  for (const r of first.evidence)
    bucket.objects.set(stateKeys.evidence(state.scope, id, r.eid as never), Buffer.from(JSON.stringify(r), "utf8"));
  // The run's own record counts the same rows (run/telemetry-record.ts): Warden's own left out, every row first raised.
  const telemetryKey = stateKeys.telemetry(state.scope, id);
  const record = bucket.objects.get(telemetryKey);
  const decoded = record === undefined ? null : decodeTelemetry(record);
  if (decoded?.ok === true) {
    const by = (pick: (r: (typeof first.input.findings)[number]) => boolean) =>
      Object.fromEntries(
        (["critical", "high", "medium", "low", "info"] as const).map((s) => [
          s,
          first.input.findings.filter((r) => r.rule_id !== "V-025" && r.severity === s && pick(r)).length,
        ]),
      ) as typeof decoded.record.estate.open;
    // The scan's own record holds the self codes its checks raised, as the run files them beside the rows.
    const raised = rows.own.map((sig) => ({
      code: sig.code,
      band: (first.input.findings.find((r) => r.rule_id === "V-025" && r.title === selfCodeSpec(sig.code).title)
        ?.severity ?? "high") as "high",
      since: decoded.record.started,
      first_this_run: true,
    }));
    await seedTelemetry(state, estate, {
      ...decoded.record,
      estate: { ...decoded.record.estate, open: by(() => true), opened: by(() => true), resolved: by(() => false) },
      self_codes: [...decoded.record.self_codes.filter((c) => !rows.own.some((s) => s.code === c.code)), ...raised],
    });
  }
  if (liveRecord) return scanEnd;
  // No live record and no case, as on that install.
  bucket.objects.delete(stateKeys.liveSnapshot(state.scope));
  const cases = `${statePrefix(state.scope)}/cases/`;
  for (const key of [...bucket.objects.keys()]) if (key.startsWith(cases)) bucket.objects.delete(key);
  return scanEnd;
}

/** The dead-man reads of a pager with no subscriber, or with one waiting for its confirmation. */
function pagerReads(pager: "none" | "pending"): DeadmanReads {
  return {
    ...healthyDeadmanReads(),
    listSubscriptionsByTopic: () =>
      Promise.resolve({
        Subscriptions:
          pager === "none"
            ? []
            : [{ SubscriptionArn: "PendingConfirmation", Protocol: "email", Endpoint: "x@example.com" }],
      }),
  };
}

/** The scan's record as a live one that read a young Defend: no healthy sweep yet, DEFEND_DEPLOYING open. */
async function readYoungDefend(
  state: StateStore,
  estate: ReturnType<typeof makeOfflineEstate>,
  runId: string,
): Promise<void> {
  const key = stateKeys.telemetry(state.scope, RunId.parse(runId));
  const bytes = await state.getBytes(key);
  const decoded = bytes === null ? null : decodeTelemetry(bytes);
  if (decoded?.ok !== true) throw new Error("the scan wrote no telemetry");
  const t = decoded.record;
  const record = {
    ...t,
    integrity: {
      ...t.integrity,
      defend: {
        seq: 0,
        live: 0,
        applied_24h: 0,
        reverted_24h: 0,
        refused_24h: 0,
        paused: false,
        tick_age_s: SILENT_TICK_AGE_S,
      },
    },
    self_codes: [
      ...t.self_codes,
      { code: "DEFEND_DEPLOYING" as const, band: "high" as const, since: t.started, first_this_run: true },
    ],
  };
  await seedTelemetry(state, estate, record);
}

/** The estate run's start and end (the same run every time), and the clock shift to `agoMs` after. */
async function estateRun(
  fixtureMs: number,
  agoMs: number,
  wall: (() => number) | undefined,
): Promise<{ readonly from: number; readonly started: number; readonly ended: number; readonly shift: number }> {
  const boot = wall === undefined ? fixtureMs : Math.max(fixtureMs, wall());
  const from = boot - agoMs - 120_000;
  const dry = makeOfflineEstate();
  dry.clock.advance(from - dry.clock.now());
  const out = await liveRun(dry, 1);
  const started = Date.parse(out.summary.started);
  const ended = Date.parse(out.summary.finished);
  return { from, started, ended, shift: ended + agoMs - boot };
}

function defendDeadmanIn(since: number): DeadmanReads {
  const healthy = healthyDeadmanReads();
  return {
    ...healthy,
    describeAlarms: async (input) => {
      const read = (await healthy.describeAlarms(input)) as { MetricAlarms?: object[] };
      const name = "wardensec-defend-deadman";
      const own = input.alarmNames.includes(name)
        ? [{ AlarmName: name, StateValue: "ALARM", StateUpdatedTimestamp: new Date(since) }]
        : [];
      return { MetricAlarms: [...(read.MetricAlarms ?? []), ...own] };
    },
  };
}

// The alarms the hub stack makes whatever its parameters (wardensec-hub.yaml, no Condition), which a first scan's account
// holds beside the two dead-man alarms the offline estate answers: the live installs the scenarios stand for held them.
// The trail pair waits on TrailLogGroupInAccount, which the scenarios' setup leaves false, and Defend's on its stack.
const HUB_ALARMS = [
  "authority_alarm",
  "self_critical_new",
  "obs_block_missing",
  "runs_incomplete",
  "coverage_low",
  "notice_new",
  "undelivered_new",
  "dns_nxdomain",
  "dns_long_qname",
] as const;

function withHubAlarms(reads: DeadmanReads, since: number): DeadmanReads {
  return {
    ...reads,
    describeAlarms: async (input) => {
      const read = (await reads.describeAlarms(input)) as { MetricAlarms?: { AlarmName?: string }[] };
      const held = new Set((read.MetricAlarms ?? []).map((a) => a.AlarmName));
      const hub = HUB_ALARMS.map((t) => alarmNameOf(t))
        .filter((name) => input.alarmNames.includes(name) && !held.has(name))
        .map((name) => ({ AlarmName: name, StateValue: "OK", StateUpdatedTimestamp: new Date(since) }));
      return { MetricAlarms: [...(read.MetricAlarms ?? []), ...hub] };
    },
  };
}

// The starting install's advisory fetch: refused on the vendor's signing authority, as the live feed refuses it.
const STARTING_REFUSAL = { kind: "delegation", check: "delegation_signatures" } as const;

export async function freshConsole(opts: FreshOptions = {}): Promise<LocalConsole> {
  const defend = opts.defend === true;
  const variant: ScanVariant = opts.firstScan?.variant ?? {};
  const ended = opts.ended;
  const estate = ended === undefined ? null : makeOfflineEstate();
  // An ended scan is read through the deployed caches.
  const ttlMs = ended === undefined ? 0 : undefined;
  const h = await consoleHarness([], {
    empty: true,
    ...(estate === null ? {} : { bucket: estate.bucket, edge: true }),
  });
  if (opts.installedScanner) h.deps.config.installedScanner = true;
  const wall = opts.wall;
  const ran = ended === undefined ? null : await estateRun(h.clock.now.getTime(), ended.agoMs, wall);
  if (wall !== undefined) {
    const at = h.clock.now.getTime();
    const shift = ran?.shift ?? 0;
    Object.defineProperty(h.clock, "now", { get: () => new Date(Math.max(at, wall()) + shift), configurable: true });
  } else if (ran !== null) {
    h.clock.now = new Date(h.clock.now.getTime() + ran.shift);
  }
  const now = () => h.clock.now.getTime();
  const bootMs = now();
  const starting = ran === null ? opts.startedAgoMs : bootMs - ran.started;
  const startedMs = starting === undefined ? null : Math.floor((bootMs - starting) / 1000) * 1000;
  h.deps.kube = kubeStub(() => h.clock.now);
  if (variant.hosting === "ecs") {
    // On ECS the console is built with no Kubernetes reader (console/command.ts), and the loaded config says so.
    delete (h.deps as { kube?: unknown }).kube;
    h.deps.config = { ...h.deps.config, hosting: "ecs" };
  }
  if (startedMs !== null && ended === undefined) {
    // The scan CronJob's Job is the run: it started with it, and the cluster reports it active.
    const kube = h.deps.kube;
    h.deps.kube = {
      ...kube,
      activeJobs: () => Promise.resolve([{ name: "wardensec-scan", startTime: new Date(startedMs).toISOString() }]),
    };
  }
  // One approver and one reader: the roster file lists nobody else. A starting install has the approver alone.
  const only: OperatorsFile = {
    ...(h.deps.operators ?? NO_OPERATORS),
    viewers: startedMs === null ? [VIEWER] : [],
    operators: h.deps.operators.operators.filter((o) => o.email === ALICE),
  };
  h.deps.operators = only;
  h.deps.config = { ...h.deps.config, operators: only };
  h.deps.store =
    ttlMs === undefined
      ? new ConsoleStore(h.state, h.deps.config, () => h.clock.now)
      : new ConsoleStore(h.state, h.deps.config, () => h.clock.now, ttlMs);
  // A starting install runs on the 30-day licence setup installs.
  const licence = demoLicence(defend, startedMs === null ? 365 : 30);
  // A live install's genesis snapshots every parameter; the first-scan scenario holds to it.
  const params = opts.firstScan === undefined ? DEMO_SETUP_PARAMS : installedParams(variant.hosting === "ecs");
  const local = localAuthority(now, {
    release: DEMO_RELEASE,
    params: variant.hosting === "ecs" ? withoutLocalTrail(params) : params,
    // A starting install's genesis, as the live one reads: no hub facts, so the home region is not read yet.
    ...(startedMs === null ? { hub: DEMO_HUB } : {}),
    license: licence.mint,
    founderOnly: true,
    ...(startedMs === null ? {} : { foundedAgoMs: bootMs - startedMs + 60_000, noReader: true as const }),
    ...(defend ? { defend: DEMO_DEFEND_CLASSES } : {}),
    ...(opts.noReadback === true ? { noReadback: true as const } : {}),
    ...(opts.pager === undefined ? {} : { ownerEmail: true as const }),
    // The first scan's estate is the install's own account, as on the live install.
    ...(opts.firstScan === undefined ? {} : { account: HUB }),
  });
  const wired = wireAuthority(local.source, now, h.deps.log, 0);
  h.deps.authority = {
    ...wired.authority,
    quietBasis: licence.quietBasis(h),
    release: { ...DEMO_RELEASE },
    releaseTrust: () => Promise.resolve(DEMO_RELEASE_TRUST),
    paramsManifest: () => Promise.resolve(treeParamsManifest()),
  };
  h.deps.license = licence.read(wired.authority, now);
  h.deps.people = wired.people;
  const state = h.state;
  const readers = consoleReaders({
    state,
    defendOn: async () => defendOn(await wired.authority.fold()),
    // as command.ts reads them.
    defendChosen: async () => defendChosenNotRun(await wired.authority.fold()),
    defendReport: async () =>
      defendReport(
        await wired.authority.fold(),
        stateReports(state, async (sha) => (await wired.authority.body?.(sha)) ?? null),
        now(),
      ),
    ownFold: async () => {
      const st = await wired.authority.fold();
      if (st.status !== "folded" || st.degraded !== null) return null;
      const lic = await licence.read(wired.authority, now)();
      return {
        genesis: st.install !== null,
        license: { state: lic.status.state, days_left: daysLeft(lic.status, lic.now) },
      };
    },
    dashboard: () => h.deps.store.dashboard(),
    nowMs: now,
    ...(ttlMs === undefined ? {} : { ttlMs }),
    // the cadence the console's own fold signs, whether it binds a Witness and its signed changes (command.ts).
    intervals: async () => {
      const st = await wired.authority.fold();
      return {
        full: scheduleOf(st, now()).interval_seconds,
        log: scheduleOf(st, now(), { profile: "log" }).interval_seconds,
      };
    },
    witnessBound: async () => {
      const st = await wired.authority.fold();
      return st.status !== "folded" || st.degraded !== null || st.witness !== null;
    },
    signedChanges: async (fromMs) => signedChangesSince(await wired.authority.fold(), fromMs),
    // The first-scan scenario reads AWS's time, as the live install did; the others stand in for a console whose STS
    // answer failed.
    awsTime: () =>
      Promise.resolve(
        opts.firstScan === undefined
          ? null
          : {
              local_ms: now(),
              aws_ms: now(),
              skew_ms: 0,
              now: { early: now(), late: now() },
              skewed: false,
              slow_readings: 0,
            },
      ),
  });
  Object.assign(h.deps, {
    health: readers.health,
    estateChange: readers.estateChange,
    healthDetail: readers.healthDetail,
    defend: readers.defend,
    containTimelines: readers.containTimelines,
    laneHealth: readers.laneHealth,
    assurance: readers.assurance,
    // as command.ts wires it: Settings › Alerts counts the case alerts.
    caseNotices: readers.caseNotices,
  });
  if (startedMs !== null) {
    // The event lane runs from the first signature: a cycle every five minutes since, each with nothing to raise.
    h.deps.laneHealth = () => {
      const read = demoLaneRead(now(), { at: new Date(now()).toISOString(), cases: [], plans: [] } as never);
      const cycles = Math.max(1, Math.floor((now() - startedMs) / 300_000) + 1);
      return Promise.resolve({ ...read, receipts: read.receipts.slice(0, cycles) });
    };
  }
  // The live-event reader's receipts from its first cycle, which drained the backlog it found, to the console's clock.
  let laneFirstEnded: number | null = null;
  if (variant.lane === "startup-backlog") {
    h.deps.laneHealth = () =>
      Promise.resolve(
        laneFirstEnded === null
          ? null
          : {
              now_ms: now(),
              receipts: startupLaneReceipts({
                account: HUB,
                region: HOME_REGION,
                firstEndedMs: laneFirstEnded,
                nowMs: now(),
              }),
              latency: [],
            },
      );
  }
  h.deps.footprint = newestInventory(state);
  h.deps.uninstall = { progress: newestProgress(state), defendLive: () => Promise.resolve(0) };
  h.deps.live = liveSourceOf(state);
  h.deps.recordsChat = recordsChat(h.deps);
  delete h.deps.chat;
  const vulnRead = vulnReaders(state, () => h.deps.config.policy.intel.advisories.fetch, now);
  h.deps.vulns = vulnRead.vulns;
  h.deps.vulnsState = vulnRead.vulnsState;
  h.deps.vulnDetail = vulnDetailReader(state, now);
  const runbooks = RunbookBook.parse(buildRunbooks(fileURLToPath(new URL("../runbooks", import.meta.url))));
  h.deps.runbooks = () => runbooks;
  h.deps.selfVulns = selfVulnsReader(state);
  // the checks function, as an install that has finished its guided steps; the advisory fetch before its first fetch.
  h.deps.checks = (check) => Promise.resolve(demoCheck(check, now(), variant.hosting === "ecs"));
  h.deps.checkAdvisories = () => Promise.resolve(true);
  h.deps.advisoryStatus = () =>
    Promise.resolve(
      startedMs === null
        ? { last_fetch_ms: null, source: null, delegation_until_ms: null }
        : {
            last_fetch_ms: null,
            source: null,
            delegation_until_ms: null,
            failing_since_ms: startedMs + 45_000,
            last_error: "rejected" as const,
            last_attempt_ms: startedMs + 45_000,
            mode: "live" as const,
            rejected: { ...STARTING_REFUSAL, since_ms: startedMs + 45_000 },
          },
    );
  if (startedMs !== null && ended === undefined) {
    await state.putRunStart({
      v: 1,
      run_id: demoUlid(startedMs, "first full scan") as RunId,
      instance_id: h.deps.config.config.instance_id,
      started: new Date(startedMs).toISOString(),
      trigger: "scheduled",
      pod_name: "wardensec-scan-0",
    });
  }
  h.deps.rules = ruleWizardReads({
    store: state,
    instanceId: h.deps.config.config.instance_id,
    clock: () => h.clock.now,
    guards: previewGuards(state, now),
  });
  h.deps.rulePacks = () => Promise.resolve([]);
  h.deps.authority.measureLater = askMeasure(state, h.deps.config.config.instance_id, now);
  // the gate's reconcile journal: the install's first reconcile, which applied every record the fold holds (genesis).
  const installedAt = startedMs === null ? now() - 2 * 3_600_000 : startedMs - 30 * 60_000;
  const reconciledAt = () => (startedMs === null ? now() - 3_600_000 : startedMs);
  const journal: JournalSource = {
    list: (prefix) => Promise.resolve(prefix === JOURNAL_PREFIX ? [journalKey(1)] : []),
    async get(key) {
      if (key !== journalKey(1)) return null;
      const st = await wired.authority.fold();
      const entry = {
        v: 1,
        seq: 1,
        at_ms: reconciledAt(),
        outcome: "ran",
        records: st.decisions.map((d) => ({ record_sha256: d.body_sha256, outcome: "applied" })),
        plans: [],
        written: {},
        drift: [],
        refusals: [],
        doors: demoDoors(
          reconciledAt(),
          st.roster.keepers.map((k) => k.keeper_id),
        ).rows,
        sign_in_callbacks: [
          `https://${HOST}/oauth2/idpresponse`,
          `https://${SIGN_HOST}/oauth2/idpresponse`,
          `https://${HOST}/sign-in/passkey/return`,
        ],
        adoption: demoAdoption(installedAt).adoption,
      };
      return new TextEncoder().encode(JSON.stringify(entry));
    },
  };
  h.deps.gateJournal = () => readJournalEntries(journal);
  h.deps.gateDrift = () => readJournalDrift(journal);
  h.deps.gateSteps = () => readJournalSteps(journal);
  h.deps.gateAdoption = () => readJournalAdoption(journal);
  h.deps.gateDoors = () => readJournalDoors(journal);
  h.deps.signInCallbacks = () => readJournalSignInCallbacks(journal);

  if (estate !== null && ended !== undefined && ran !== null) {
    // A page served while the scan ran, then the scan's end with every record the production stages write.
    const nowAt = Object.getOwnPropertyDescriptor(h.clock, "now");
    Object.defineProperty(h.clock, "now", { value: new Date(ran.ended - 5_000), configurable: true, writable: true });
    await h.get(ALICE, "/");
    if (nowAt !== undefined) Object.defineProperty(h.clock, "now", nowAt);
    estate.clock.advance(ran.from - estate.clock.now());
    if (ended.alarm === true) estate.deadman = defendDeadmanIn(ran.from + 30_000);
    if (opts.pager !== undefined) estate.deadman = pagerReads(opts.pager);
    if (opts.firstScan !== undefined) estate.deadman = withHubAlarms(estate.deadman, ran.from);
    if (ended.ledgerLate === true) estate.group.lateGets = 1000;
    const out = await liveRun(estate, 1, ended.ledgerLate === true ? { deps: { readbackBudgetMs: 2000 } } : {});
    estate.group.lateGets = 0;
    if (opts.firstScan !== undefined) {
      const scanEnd = await overlayFirstScan(
        state,
        estate,
        out.run_id,
        opts.firstScan.liveRecord,
        variant,
        h.deps.config.config.console,
      );
      laneFirstEnded = scanEnd - FIRST_CYCLE_BEFORE_SCAN_END_MS;
    }
    if (ended.young === true) {
      await readYoungDefend(state, estate, out.run_id);
      // This legacy installation proved that setup recorded no Defend access baseline.
      estate.bucket.objects.set(
        stateKeys.posture(state.scope),
        encodePosture({
          run_id: out.run_id,
          at_ms: now(),
          facts: baselineFacts({ defend_code: null, defend_baseline_absent: true }),
        }),
      );
    }
    if (ended.reported || ended.young === true) {
      const at = ended.young === true ? ran.from + 60_000 : now();
      const key = `${statePrefix(state.scope)}/${probeKey(at)}`;
      await state.putBytesConditional(
        key,
        Buffer.from(canon({ v: 1, kind: "probe", key: probeKey(at) }), "utf8"),
        "application/json",
        {
          ifNoneMatch: true,
        },
      );
      estate.bucket.lastModified.set(key, at);
    }
  }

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

  const serve = async (req: LocalRequest): Promise<LocalResponse> => {
    const url = new URL(req.url, `http://${LOOPBACK}`);
    const method = req.method.toUpperCase();
    const cookie = typeof req.headers.cookie === "string" ? req.headers.cookie : undefined;
    if (url.pathname === "/__local/sign" && method === "GET")
      return text(200, demoSignerPage(), "text/html; charset=utf-8");
    if (url.pathname === "/__local/warrant" && method === "GET")
      return text(200, warrantPage(personOf(cookie)), "text/html; charset=utf-8");
    if (url.pathname === "/__local/warrant/describe" && method === "POST") {
      const d = warrantWords(req.body ?? "");
      return d === null
        ? text(400, "That hand-off is not one this console wrote.")
        : text(200, JSON.stringify(d), "application/json");
    }
    if (url.pathname === "/__local/warrant" && method === "POST") {
      const who = personOf(cookie);
      const key = who === "alice" ? local.keys.alice : null;
      const link = warrantHandoff(new URLSearchParams(req.body ?? "").get("handoff") ?? "");
      if (link === null) return text(400, "That hand-off is not one this console wrote.");
      if (key === null) return text(403, "The viewer holds no passkey. Switch to alice at /__local/as?who=alice.");
      const out = await handleConsoleRequest(
        {
          method: "POST",
          url: link.return,
          headers: {
            host: HOST,
            origin: `https://${SIGN_HOST}`,
            "sec-fetch-site": "same-site",
            "content-type": "application/x-www-form-urlencoded",
            [h.deps.identity.header]: stubToken(ALICE),
          },
          body: new URLSearchParams({ intent: link.intent, record: localRecord(key, link.body) }).toString(),
        },
        h.deps,
      );
      return { status: out.status, headers: out.headers, body: out.body };
    }
    if (url.pathname.startsWith("/__local/sign") && method === "POST") {
      const who = personOf(cookie);
      const device = who === "alice" ? h.alice : null;
      const raw = req.body ?? "";
      const describing = url.pathname === "/__local/sign/describe";
      const fragment = describing ? raw.trim() : (new URLSearchParams(raw).get("handoff") ?? "");
      const d = describeHandoff(fragment, describing ? null : device);
      if (d === null) return text(400, "That hand-off is not one this console wrote.");
      if (describing) return text(200, JSON.stringify(describeView(d, who, device !== null)), "application/json");
      if (device === null) return text(403, "The viewer holds no passkey. Switch to alice at /__local/as?who=alice.");
      const out = await handleConsoleRequest(
        {
          method: "POST",
          url: d.return,
          headers: {
            host: HOST,
            origin: `https://${SIGN_HOST}`,
            "sec-fetch-site": "same-site",
            "content-type": "application/x-www-form-urlencoded",
            [h.deps.identity.header]: stubToken(ALICE),
          },
          body: new URLSearchParams(d.fields).toString(),
        },
        h.deps,
      );
      return { status: out.status, headers: out.headers, body: out.body };
    }
    if (url.pathname === "/__local/as") {
      const who = url.searchParams.get("who") ?? "";
      const person = who === "alice" || who === "viewer" ? who : "alice";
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
      if (url.pathname === "/defend/test-run") {
        out.body = out.body.replace(
          /<a class="button primary" href="[^"]+">Sign test run<\/a>/,
          "Open your installed console to test your passkey.",
        );
      }
      SIGNER_LINKS.forEach((l, i) => {
        out.body = out.body.split(l).join(LOCAL_LINKS[i] ?? l);
      });
      if (out.headers["content-length"] !== undefined)
        out.headers["content-length"] = String(Buffer.byteLength(out.body));
    }
    return {
      status: out.status,
      headers: out.headers,
      body: out.bytes === undefined ? out.body : Buffer.from(out.bytes),
    };
  };

  return {
    harness: h,
    vulnPaths: [],
    serve,
    banner: (port) =>
      opts.firstScan?.named !== undefined
        ? `first full scan done (scenario ${opts.firstScan.named.name}): http://${LOOPBACK}:${port}/  as alice, the only approver\n` +
          `${opts.firstScan.named.said}.\n`
        : opts.firstScan !== undefined
          ? `first full scan done (scenario first-scan): http://${LOOPBACK}:${port}/  as alice, the only approver\n` +
            "one account, 17 regions, one cluster; 400 of 400 reads; 117 findings about the estate (4 critical, 10 high) and\n" +
            "8 of Warden's checks on itself; GuardDuty off in 17 regions; Defend chosen, not set up; no case; alerts not confirmed;\n" +
            `${opts.firstScan.liveRecord ? "the live record the run wrote is kept" : "no live record, as the first live install had (WARDEN_LOCAL_LIVE_RECORD=1 keeps the run's)"}.\n`
          : ended !== undefined
            ? `first scan ended (Defend ${opts.noReadback === true ? "chosen, not set up" : "on"}${ended.young === true ? ", read before its first healthy sweep" : ""}${ended.reported ? ", its first probe written" : ""}${ended.alarm === true ? ", its dead-man alarm read in alarm" : ""}): http://${LOOPBACK}:${port}/  as alice, the only approver\n` +
              `the first full scan ended ${Math.round(ended.agoMs / 1000)} s before this console started; a page was served while the scan ran.\n`
            : startedMs !== null
              ? `starting install (Defend ${defend ? (opts.noReadback === true ? "chosen, not set up" : "on") : "off"}): http://${LOOPBACK}:${port}/  as alice, the only approver\n` +
                `the first signature is done and the first full scan started at ${new Date(startedMs).toISOString()}; nothing has finished.\n`
              : `fresh install (${defend ? "Defend on" : "Watch only"}): http://${LOOPBACK}:${port}/  as alice (approver) or viewer: /__local/as?who=viewer\n` +
                "the first signature is done; no run, finding, vulnerability or plan yet.\n",
  };
}

async function main(): Promise<void> {
  const port = Number(process.env.WARDEN_CONSOLE_LOCAL_PORT ?? DEFAULT_PORT);
  const local = await freshConsole({ defend: process.env.WARDEN_FRESH_DEFEND === "1", wall: Date.now });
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
