import { gunzipSync } from "node:zlib";
import { KMSClient, ListAliasesCommand, ListKeysCommand } from "@aws-sdk/client-kms";
import { mockClient } from "aws-sdk-client-mock";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { SIGNING_KEY_ID } from "../collectors/aws/__fixtures__/kms.js";
import { PLANTED, wardenPod } from "../collectors/k8s/__fixtures__/cluster.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { admitValue } from "../fieldpolicy/finding-value.js";
import { keyedHash } from "../fieldpolicy/hmac.js";
import { projectEvidence } from "../llm/project.js";
import { createObsLogger } from "../log.js";
import { modelsLock } from "../model/__fixtures__/samples.js";
import { decodeHmacKey } from "../model/config.js";
import { type LoadedConfig, stateKeys } from "../model/index.js";
import { NOT_PUSHED, type RunLedgerRecord } from "../model/ledger.js";
import type { SnapshotManifest } from "../model/manifest.js";
import type { SlackMessage } from "../render/blocks.js";
import { messageText } from "../render/blocks.js";
import { PHASE1_RULE_IDS } from "../rules/catalog.js";
import { ADMIN_KEY_MFA } from "../rules/iam/key-posture-terms.js";
import { type ChainLink, verifyChain } from "../state/chain.js";
import {
  cluster,
  DAY_MS,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  HOME_REGION,
  HUB,
  IMAGE_DIGEST,
  installAwsMocks,
  makeOfflineEstate,
  PLANT,
  POD_NAME,
  renderedDigest,
  UNROUTED_ESTATE_CONFIG_YAML,
} from "./__fixtures__/estate.js";
import {
  accountPabCalls,
  INJECTION_MARKER,
  SHARE_ACCOUNT,
  WEAK_INSTANCE_ID,
} from "./__fixtures__/estate-collectors.js";
import { compositionOf, degrade } from "./composition.js";
import type { StepRecord } from "./exit.js";
import { type RunResult, runLifecycle, type Stage } from "./lifecycle.js";
import { buildStages, ZERO_DIGEST } from "./stages.js";
import { casesOf } from "./steps/cases.js";
import { investigationOf } from "./steps/investigate.js";

// The pipeline end to end, offline: twelve consecutive daily runs on one estate through the composed
// stages, every AWS client mocked, the resident cluster a fixture transport, state in memory, the sink a
// recording fetch. Run 1 bootstraps, run 2 is the quiet-day heartbeat, run 3 finds a planted inline key,
// run 4 loses the iam collector and reports PARTIAL coverage, run 5 sees the key gone (RESOLVED), run 6 sees
// it back (REOPENED), run 7 is the Monday board, run 8 cannot reach Slack (FAILED_POST), run 9 re-posts, run 10
// runs as an estate whose config names no proxied home host (no S3 Control client, the account-PAB read declared
// unmade), run 11 is the week-3 plant day (one planted case per week-3 rule, every one NEW, CRITICAL before HIGH,
// the not-all-true account PAB read through the S3 Control client the config binds), run 12 the day after
// (state plants PERSISTING, the management events aged out of the window, the NEW set re-posted once).
// Wall time is not a conformance property: the per-test timeouts are generous on purpose.

const INSTANCE = "wardensec";
const TIMEOUT_MS = 60_000;

let estate: Estate;
let config: LoadedConfig;
let paths: ReturnType<typeof makeEstate>;
// The same estate with no network.proxied_home_hosts: an account whose S3 Control host the install does not list.
let configUnrouted: LoadedConfig;
let pathsUnrouted: ReturnType<typeof makeEstate>;
const random = deterministicRandom();
const log = createObsLogger({ level: "silent" });
const links: ChainLink[] = [];

interface Run {
  result: RunResult;
  text: string;
  manifest: SnapshotManifest;
  ledger: RunLedgerRecord;
}

// The last completed run, for a day that asks what the day before saw.
let lastRun: Run | undefined;

async function run(index: number, env: Readonly<Record<string, string>> = ENV): Promise<Run> {
  installAwsMocks(estate.clock, estate.scenario);
  const unrouted = estate.scenario.s3ControlUnrouted;
  // The steps registry's one hook: every day hands each step record to onStep once, in run order.
  const seen: StepRecord[] = [];
  const result = await runLifecycle({
    config: unrouted ? configUnrouted : config,
    log,
    env,
    paths: unrouted ? pathsUnrouted : paths,
    clock: estate.clock,
    random,
    onStep: (r) => seen.push({ ...r }),
    ...buildStages(estate.deps(index)),
  });
  expect(seen).toEqual(result.steps);
  // What the run rendered: its thread's parent, then its replies, in order. Nothing posts it; the run's words are read
  // from the run itself.
  const own = renderedDigest(result);
  const text = [...own.parent, ...own.replies].map(messageText).join("\n---\n");
  if (text.includes("could not be re-checked")) expect(text).not.toContain("nothing was left unread");
  const manifest = estate.bucket.getJson(stateKeys.manifest(INSTANCE, result.run_id)) as SnapshotManifest;
  const stream = estate.group.streams.get(`${INSTANCE}/${result.run_id}`) ?? [];
  const ledger = JSON.parse(stream[0] ?? "null") as RunLedgerRecord;
  links.push({
    run_id: ledger.run_id,
    prev_chain_hash: ledger.prev_chain_hash,
    report_hash: ledger.report_hash,
    chain_hash: ledger.chain_hash,
  });
  lastRun = { result, text, manifest, ledger };
  return lastRun;
}

// A run pod of another Job in the instance namespace, so a day can have its own pod while the baseline's is gone.
function runPod(name: string): Record<string, unknown> {
  const base = wardenPod();
  return { ...base, metadata: { ...(base.metadata as Record<string, unknown>), name } };
}

// The replies of the last run's thread: one message per finding the parent names.
function lastReplies(): SlackMessage[] {
  return lastRun === undefined ? [] : renderedDigest(lastRun.result).replies;
}

function replies(): string {
  return lastReplies().map(messageText).join("\n---\n");
}

// Everything the record holds, minus the board: the board carries the estate's names in full by design ("The board"),
// so the injection marker belongs on it; `dashboardText` checks it for what must never be anywhere.
function persistedText(): string {
  const parts: string[] = [];
  for (const [key, bytes] of estate.bucket.objects) {
    if (key.includes("/dashboard/")) continue;
    const raw = key.endsWith(".gz") ? gunzipSync(bytes) : Buffer.from(bytes);
    parts.push(raw.toString("utf8"));
  }
  for (const events of estate.group.streams.values()) parts.push(...events);
  return parts.join("\n");
}

function dashboardText(): string {
  const parts: string[] = [];
  for (const [key, bytes] of estate.bucket.objects) {
    if (key.includes("/dashboard/")) parts.push(Buffer.from(bytes).toString("utf8"));
  }
  return parts.join("\n");
}

function dashboardHistory(): { runs: { run_id: string }[] } {
  return estate.bucket.getJson(stateKeys.dashboardHistory(INSTANCE)) as { runs: { run_id: string }[] };
}

function controls(manifest: SnapshotManifest, id: "C1b" | "C4" | "C8") {
  return manifest.coverage.receipts.flatMap((r) => r.controls).filter((c) => c.control_id === id);
}

beforeAll(() => {
  // The story judges its own day one: the owner signed before anything the estate did, as on an installed product.
  estate = makeOfflineEstate({ signed: true });
  paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  pathsUnrouted = makeEstate({ modelsLock: null, config: UNROUTED_ESTATE_CONFIG_YAML });
  configUnrouted = loadConfig({ paths: pathsUnrouted, env: {}, needs: NEEDS_RUN });
});

// The baseline has no GuardDuty destination owner read and no policy document for the active key user’s attachment.
const DECLARED_UNOBSERVED = ["V-002", "V-010"];
// V-041 has no plant: every identity of the hardened estate is in use, and its planted shapes live in its fixtures.
// V-019a has none either: its rows are about GuardDuty's findings beside Warden's own sensors, and the estate's
// GuardDuty fixture has said the same thing since run 1 (a PERSISTING miss, never a NEW plant).
const WEEK3_RULES = PHASE1_RULE_IDS.filter(
  (id) => id !== "V-001" && id !== "V-025" && id !== "V-041" && id !== "V-019a",
);

// Fakes setTimeout for collect_aws alone: installed from the record of the step before it (scope) and released by its
// own record, both synchronous in the runner's loop, so only collect_aws's wall and grace timers are virtual. Faking
// the whole run let the advance fire the wall timers of steps that were still on real file I/O (persist_post's, on a
// slow fsync), which turned a grace return into FAILED_POST on some machines and not others.
async function withCollectWallFaked<T>(
  start: (onStep: (record: Readonly<StepRecord>) => void) => Promise<T>,
): Promise<T> {
  let armed = (): void => undefined;
  const isArmed = new Promise<void>((resolve) => {
    armed = resolve;
  });
  let released = false;
  const pending = start((record) => {
    if (record.name === "scope") {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      armed();
    } else if (record.name === "collect_aws") {
      vi.useRealTimers();
      released = true;
    }
  });
  try {
    await Promise.race([isArmed, pending]);
    // Bounded at an hour of virtual time; the collect wall is ten minutes.
    for (let s = 0; !released && s < 3_600; s++) await vi.advanceTimersByTimeAsync(1_000);
    expect(released).toBe(true);
    return await pending;
  } finally {
    vi.useRealTimers();
  }
}

function unobservedRules(findings: readonly { rule_id: string; state: string }[]): string[] {
  return findings
    .filter((f) => f.state === "UNOBSERVED")
    .map((f) => f.rule_id)
    .sort();
}

describe("warden run, twelve days on one environment", () => {
  it(
    "run 1: BOOTSTRAP renders the BASELINE digest with the coverage line first, exit 0, manifest and ledger chained from the first signature",
    async () => {
      const r = await run(1);
      expect(r.result.state).toBe("COMPLETE");
      expect(r.result.summary.exit_code).toBe(0);
      expect(r.result.steps.find((s) => s.name === "scope")?.note).toBe("BOOTSTRAP");
      expect(r.result.steps.map((s) => s.outcome)).not.toContain("failed");

      const lines = r.text.split("\n");
      expect(lines[0]).toBe("First run: the picture the environment starts from");
      // The hardened estate: no phase-1 rule fires on the estate itself; the board holds the declared gaps and
      // V-019a's parity rows — the fixture's GuardDuty findings include a severe credential exfiltration the trail does
      // not show, which is exactly the MEDIUM miss the parity rule exists to say (and its INFO summary). V-019 triages
      // both severe GuardDuty findings, one HIGH row each. V-051 names svc-api's access key, active and past 90 days.
      expect(lines[1]).toMatch(
        /^\*5 standing findings\* · 0 critical, 3 high, 2 medium · read from [0-9,]+ evidence records$/,
      );
      const unrotated = r.result.artifacts.findings.filter((f) => f.rule_id === "V-051");
      expect(unrotated.map((f) => [f.facts.check, f.severity.assigned])).toEqual([["key_unrotated", "medium"]]);
      // Every planned collector is in this build and reported OK in every planned scope.
      expect(r.text).toContain(
        "Warden read 1 account, 17 regions and 1 cluster (1 of 1 watched from AWS · Warden runs inside 1 of 1), every self-check passed, and every planned scope reported. There is 1 finding awaiting a re-check.",
      );
      // Rules-only: a model that was never asked is not a fact about today, so the provenance line omits it
      // rather than printing a zero, and the parent claims no narrative.
      expect(r.text).not.toContain("llm");
      expect(r.text).not.toContain("new since the last run");
      expect(r.text).not.toContain("Coverage gap");
      expect(r.text).not.toContain(INJECTION_MARKER);
      expect(r.text).toMatchSnapshot();
      expect(unobservedRules(r.result.artifacts.findings)).toEqual(DECLARED_UNOBSERVED);
      const graded = r.result.artifacts.findings.filter((f) => f.state !== "UNOBSERVED" && f.rule_id !== "V-025");
      // V-019 triages each of the two severe GuardDuty findings at HIGH.
      expect(graded.map((f) => [f.rule_id, f.facts.code ?? f.facts.check, f.severity.assigned])).toEqual([
        ["V-019", "GD_SEVERE", "high"],
        ["V-019", "GD_SEVERE", "high"],
        ["V-019a", "PARITY_MISS", "medium"],
        ["V-019a", "PARITY_SUMMARY", "info"],
        ["V-051", "key_unrotated", "medium"],
        ["V-100", "WEAK_PASSWORD_POLICY", "low"],
      ]);

      // The week-2 collectors' objects land as the kinds normalise/kinds.ts specifies, with handles, never text.
      const evidence = r.result.artifacts.evidence;
      const kinds = new Set(evidence.map((e) => e.kind));
      for (const kind of [
        "orgs.organization",
        "orgs.account",
        "orgs.policy",
        "kms.key",
        "kms.alias",
        "kms.grant",
        "s3.bucket",
        "s3.account_pab",
        "ec2.instance",
        "ec2.snapshot",
        "ec2.image",
        "ec2.imds_defaults",
        "ec2.snapshot_block_public_access",
        "ec2.instance_profile_assoc",
        "ec2.address",
        "ec2.nat_gateway",
        "ec2.vpc_endpoint",
        "ec2.eni",
        "rds.instance",
        "rds.cluster",
        "rds.snapshot",
        "eks.cluster",
        "eks.nodegroup",
        "eks.access_entry",
        "eks.addon",
        "guardduty.detector",
        "guardduty.finding",
      ]) {
        expect(kinds, kind).toContain(kind);
      }
      const signing = evidence.filter((e) => e.kind === "kms.key" && e.material.KeyUsage === "SIGN_VERIFY");
      expect(signing).toHaveLength(1);
      expect(signing[0]?.asset_class).toBe("signing_key");
      expect(signing[0]?.resource.handle).toMatch(/^res-[0-9]+$/);
      const eksCluster = evidence.filter((e) => e.kind === "eks.cluster");
      expect(eksCluster).toHaveLength(1);
      // A CIDR other than 0.0.0.0/0 is a keyed hash (publicAccessCidrs_h); only the any-address literal survives.
      expect(eksCluster[0]?.material).toMatchObject({
        resourcesVpcConfig: { endpointPublicAccess: true },
        accessConfig: { bootstrapClusterCreatorAdminPermissions: false },
      });
      expect(eksCluster[0]?.material.resourcesVpcConfig).not.toHaveProperty("publicAccessCidrs");
      const manualSnapshot = evidence.filter((e) => e.kind === "rds.snapshot");
      expect(manualSnapshot).toHaveLength(1);
      expect(manualSnapshot[0]?.material).toMatchObject({ SnapshotType: "manual" });
      expect(manualSnapshot[0]?.material).not.toHaveProperty("Restore");
      // A member-account hub under a separate management account: the delegated-administrator shape (#9).
      expect(evidence.find((e) => e.kind === "orgs.organization")?.material).toMatchObject({
        MasterAccountId: "111111111111",
      });
      expect(r.manifest.coverage.org_mode).toBe("delegated");
      const gdFindings = evidence.filter((e) => e.kind === "guardduty.finding");
      expect(gdFindings).toHaveLength(2);
      for (const f of gdFindings) {
        expect(f.untrusted["material.Title"]).toMatch(/^STR#[0-9]+$/);
        expect(f.untrusted["material.Description"]).toMatch(/^STR#[0-9]+$/);
        expect(JSON.stringify(f)).not.toContain(INJECTION_MARKER);
      }
      const trailBucket = evidence.find((e) => e.kind === "s3.bucket" && e.material.PolicyStatus !== undefined);
      expect(trailBucket?.material).toMatchObject({
        PolicyStatus: { IsPublic: false },
        Ownership: "BucketOwnerEnforced",
        Versioning: { Status: "Enabled", MFADelete: "Disabled" },
        PublicAccessBlockConfiguration: { BlockPublicAcls: true, RestrictPublicBuckets: true },
      });
      expect(evidence.find((e) => e.kind === "s3.account_pab")?.material).toEqual({
        PublicAccessBlockConfiguration: {
          BlockPublicAcls: true,
          IgnorePublicAcls: true,
          BlockPublicPolicy: true,
          RestrictPublicBuckets: true,
        },
      });
      // The s3 receipt is OK because the config names the S3 Control host and the factory bound the client: the
      // account PAB came through it, not a seam (run 10 is the estate without the key).
      expect(r.manifest.coverage.receipts.find((x) => x.collector === "s3")).toMatchObject({
        status: "OK",
        region: "us-east-1",
        errors: [],
      });
      expect(accountPabCalls()).toEqual([{ AccountId: HUB }]);
      const guardduty = r.manifest.coverage.receipts.filter((x) => x.collector === "guardduty");
      expect(guardduty).toHaveLength(17);
      expect(guardduty.every((x) => x.controls.some((c) => c.control_id === "C6" && c.status === "PASS"))).toBe(true);

      expect(r.manifest).toMatchObject({
        state: "COMPLETE",
        baseline_run_id: null,
        baseline_status: "NONE",
        instance_id: INSTANCE,
        pod_name: POD_NAME,
      });
      // 21 since planned identity-center, ssm-parameters and secretsmanager, config and the five other resource-policy
      // services, and cicd-identity and ai-surface; 26 with (cognito, cloudhsm, account-contacts); 27 with
      // (dataservices); 29 with (elb, apigateway); 30 with (accessanalyzer).
      expect(r.manifest.coverage.planned_collectors).toHaveLength(30);
      // every family the run asked the event source for, with its outcome over the planned scopes.
      expect(r.manifest.coverage.families?.map((f) => f.family)).toEqual([
        "tamper",
        // V-024 owns alert_cut (read right after tamper) and Warden's own alarm path.
        "alert_cut",
        // The cases step closes a trail's stops with the starts read by name.
        "trail_start",
        "identity",
        "key",
        "trust",
        "deploy",
        "snapshot",
        "eks",
        // V-043 reads the identity listings for its enumeration burst.
        "iam_recon",
        // V-008 EXPOSED_THEN_REVERTED owns the exposure family.
        "exposure",
        // V-045 reads the ember probe family (secret and parameter reads, AssumeRole) by name only.
        "ember_probe",
        "alarm_path",
        // V-016 follows the sessions a revoked key minted.
        "session_mint",
        // V-032 watches shells reached through the cloud's API.
        "host_exec",
        // V-026 watches compute, model and mail hijack.
        "compute",
        // V-027 watches buckets readied for destruction or copied away.
        "bucket_impact",
        // V-018 watches the listing and harvesting reads that precede a credential sweep.
        "secret_recon",
        // V-006 watches the key control plane beyond tamper and exposure.
        "key_control",
        "write_sample",
      ]);
      for (const f of r.manifest.coverage.families ?? []) expect(f.names_not_drained).toBeGreaterThanOrEqual(0);
      expect(r.manifest.coverage.receipts.filter((x) => x.status !== "OK")).toEqual([]);
      expect(r.manifest.evidence_index[Object.keys(r.manifest.evidence_index)[0] ?? ""]).toBeDefined();
      expect(Object.keys(r.manifest.evidence_index).length).toBeGreaterThan(20);
      expect(r.ledger).toMatchObject({
        run_id: r.result.run_id,
        state: "COMPLETE",
        push_status: NOT_PUSHED,
        baseline_status: "NONE",
        render: { demoted: 0, dropped_overflow: 0, dropped_critical: 0 },
        // The notification round: config.yaml names no push destination, and the console, which sends nothing and is
        // durable already, is a skip.
        push: { configured: [], delivered: 0, refused: 0, failed: 0, skipped: 1 },
        // the observability block, over the telemetry record the run now writes: every planned read came back, the
        // record and the counters were written, and the verdict stays the reader's (unknown).
        obs: {
          v: 1,
          health_integrity: "unknown",
          coverage_pct: 100,
          died_runs: 0,
          log_override: false,
          gap: false,
          prev_after_sha256: null,
        },
      });
      expect(r.ledger.obs?.receipts_ok).toBe(r.ledger.obs?.receipts_wanted);
      expect(r.ledger.obs?.receipts_wanted).toBeGreaterThan(0);
      expect(r.ledger.obs?.telemetry_sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(r.ledger.obs?.self_critical_new).toBeGreaterThanOrEqual(0);
      expect(estate.bucket.getJson(stateKeys.ledgerHead(INSTANCE))).toEqual(r.ledger);
      expect(estate.bucket.getJson(stateKeys.post(INSTANCE, r.result.run_id))).toMatchObject({
        push_status: NOT_PUSHED,
      });
      expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 1 });
      expect(estate.sink.preflights).toBe(1);
      expect(estate.sink.completes).toBe(0);
      expect(persistedText()).not.toContain(PLANTED.AWS_ACCESS_KEY_ID);
      expect(persistedText()).not.toContain(INJECTION_MARKER);

      // The board: the three objects beside the bundle, the pages stored as HTML with the CSP and no script, the links
      // computed from config, and the footer carrying the board and the switch-role link for the render side to print.
      const indexKey = stateKeys.dashboardIndex(INSTANCE);
      const runKey = stateKeys.dashboardRun(INSTANCE, r.result.run_id);
      expect(r.result.steps.find((s) => s.name === "persist_post")?.note).toBe("posted");
      expect(estate.bucket.objects.has(indexKey)).toBe(true);
      expect(estate.bucket.objects.has(runKey)).toBe(true);
      expect(estate.bucket.contentTypes.get(indexKey)).toBe("text/html; charset=utf-8");
      expect(estate.bucket.contentTypes.get(runKey)).toBe("text/html; charset=utf-8");
      expect(dashboardHistory().runs.map((x) => x.run_id)).toEqual([r.result.run_id]);
      const index = Buffer.from(estate.bucket.objects.get(indexKey) ?? []).toString("utf8");
      expect(index).toContain(`<title>Warden AI board — ${INSTANCE}</title>`);
      expect(index).toContain(`<meta http-equiv="Content-Security-Policy" content="default-src 'none'`);
      expect(index).not.toMatch(/<script/i);
      const switchRole = `https://signin.aws.amazon.com/switchrole?account=${HUB}&amp;roleName=wardensec-analyst&amp;displayName=wardensec-analyst`;
      expect(index).toContain(switchRole);
      expect(index).toContain(`/dashboard/runs/${r.result.run_id}.html`);
      const pages = dashboardText();
      expect(pages).toContain("AWS::IAM::AccessKey ‹Value withheld by the secret check.›");
      expect(pages).not.toContain(PLANTED.AWS_ACCESS_KEY_ID);
      expect(pages).not.toContain(PLANTED.AWS_SECRET_ACCESS_KEY);
      const footer = compositionOf(r.result.artifacts).digest?.footer;
      expect(footer?.board_url).toBe(
        `https://${HOME_REGION}.console.aws.amazon.com/s3/object/wardensec-state-${HUB}-abcdefgh?prefix=wardensec/${INSTANCE}/dashboard/index.html`,
      );
      expect(footer?.switch_role_url).toBe(switchRole.replace(/&amp;/g, "&"));
      const board = compositionOf(r.result.artifacts).dashboard;
      expect(board?.input.trust_line).toBe(
        "Warden read 1 account, 17 regions and 1 cluster (1 of 1 watched from AWS · Warden runs inside 1 of 1), every self-check passed, and every planned scope reported. There is 1 finding awaiting a re-check.",
      );
      // Every finding on the record is on the board: the standing BASELINE set (V-025 among them), the declared gap, and
      // the GuardDuty rows NEW: their last activity is after the owner's first signature, so the first run watched it.
      expect(board?.input.findings).toHaveLength(r.result.artifacts.findings.length);
      expect(new Set(board?.input.findings.map((f) => f.state))).toEqual(new Set(["BASELINE", "NEW", "UNOBSERVED"]));
      expect(
        board?.input.findings
          .filter((f) => f.state === "NEW")
          .map((f) => f.rule_id)
          .sort(),
      ).toEqual(["V-019", "V-019", "V-019a", "V-019a"]);
      expect(board?.input.findings.filter((f) => f.state === "UNOBSERVED").map((f) => f.cause)).toEqual([
        "build",
        "failure",
      ]);
    },
    TIMEOUT_MS,
  );

  it(
    "run 2: the same environment is a quiet day: PERSISTING findings, C4 and C8 PASS, chain extended",
    async () => {
      estate.clock.advance(DAY_MS);
      const r = await run(2);
      expect(r.result.state).toBe("COMPLETE");
      expect(r.result.summary.exit_code).toBe(0);
      expect(r.result.steps.find((s) => s.name === "scope")?.note).toBe("BASELINE");
      // C1b has no baseline until the aggregates hold a week: NA, not a FAIL on a quiet account, and the
      // cloudtrail-events receipt stays OK.
      const c1b = controls(r.manifest, "C1b");
      expect(c1b).toHaveLength(1);
      expect(c1b[0]).toMatchObject({ status: "NA", observed: { reason: "warming", warm_days: 1 } });
      const events = r.manifest.coverage.receipts.filter((x) => x.collector === "cloudtrail-events");
      expect(events.every((x) => x.status === "OK")).toBe(true);

      const lines = r.text.split("\n");
      expect(lines[0]).toBe("Nothing new today");
      // The unresolved IAM attachment is the quiet day’s only failed re-check.
      expect(r.text).not.toMatch(/^[0-9]+\. \*/m);
      // Yesterday's native activity aged out of the comparison. The open provider findings remain, and the expired
      // comparison must never generate a "fixed" reply or enter the resolution history.
      const parity = r.result.artifacts.findings.filter((f) => f.rule_id === "V-019a");
      expect(parity.map((f) => f.facts.code)).toEqual(["PARITY_SUMMARY"]);
      expect(parity[0]?.facts).toMatchObject({ unmatched: 0, backlog: 2 });
      expect(r.result.artifacts.findings.filter((f) => f.rule_id === "V-019").map((f) => f.state)).toEqual([
        "PERSISTING",
        "PERSISTING",
      ]);
      expect(lastReplies()).toEqual([]);
      expect(r.text).toContain(
        "Warden read 1 account, 17 regions and 1 cluster (1 of 1 watched from AWS · Warden runs inside 1 of 1), every self-check passed, and every planned scope reported. There is 1 finding awaiting a re-check.",
      );
      expect(r.text).toContain("1 finding could not be re-checked");
      expect(r.text).not.toContain("unobserved");
      expect(r.text).toMatch(
        /^run [0-9A-HJKMNP-TV-Z]{26} · COMPLETE · 2026-09-09 06:0[0-9]Z · chain [0-9a-f]{6}→[0-9a-f]{6} · <https:\/\/\S+|run bundle> · <https:\/\/\S+|board> · <https:\/\/\S+|switch role> · <https:\/\/\S+|runbooks>$/m,
      );
      expect(r.text).toMatchSnapshot();

      expect(r.ledger.counts.new).toBe(0);
      expect(r.ledger.counts.changed).toBe(0);
      expect(r.ledger.counts.resolved).toBe(0);
      expect(r.ledger.counts.unobserved).toBe(DECLARED_UNOBSERVED.length);
      expect(r.ledger.counts.persisting).toBeGreaterThan(0);
      // The digest cross-check found run 1's own pod still running run 1's image.
      expect(r.manifest.baseline_status).toBe("OK");
      const c4 = controls(r.manifest, "C4");
      const c8 = controls(r.manifest, "C8");
      expect(c4.length).toBeGreaterThan(0);
      expect(c8.length).toBeGreaterThan(0);
      expect(c4.every((c) => c.status === "PASS")).toBe(true);
      // is an inventory control: the window collectors (cloudtrail-events, eks-audit) carry it NA by design.
      expect(
        c8.every(
          (c) =>
            c.status === "PASS" ||
            (c.status === "NA" && (c.observed as { reason?: string } | null)?.reason === "window_collector"),
        ),
      ).toBe(true);
      expect(c8.some((c) => c.status === "PASS")).toBe(true);
      expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 2 });
      // The trend grows by one and the index is today's.
      expect(dashboardHistory().runs.map((x) => x.run_id)).toEqual(links.map((l) => l.run_id));
      expect(
        Buffer.from(estate.bucket.objects.get(stateKeys.dashboardIndex(INSTANCE)) ?? []).toString("utf8"),
      ).toContain(`/dashboard/runs/${r.result.run_id}.html`);
    },
    TIMEOUT_MS,
  );

  it(
    "run 3: an inline AKIA in a pod env that matches an Active IAM key is a V-001 CRITICAL NEW item; the never-post gate passes",
    async () => {
      estate.clock.advance(DAY_MS);
      estate.transport = cluster(true);
      const r = await run(3);
      expect(r.result.state).toBe("COMPLETE");
      expect(r.result.summary.exit_code).toBe(0);
      expect(r.result.steps.find((s) => s.name === "render")?.outcome).toBe("ok");

      // The parent names it in plain English and says where to read it. This estate serves no console, so the
      // record it points at is the run bundle.
      expect(r.text).toMatch(
        /^🔴 \*CRITICAL\* — an active IAM access key sits inline in workload configuration — acct-[A-Z]+, cluster ‹reference-cluster›/mu,
      );
      expect(r.text).toContain("*Where to read it:* the run bundle below carries it, with its evidence and its fix.");
      // One parent and one reply, and no prompt pasted into the channel: the finding's own page carries that.
      expect(lastReplies()).toHaveLength(1);
      expect(replies()).toMatch(/^\*The run/);
      expect(replies()).not.toContain("*Fix it with an agent.*");
      expect(r.text).not.toContain(PLANTED.AWS_ACCESS_KEY_ID);
      expect(r.text).toMatchSnapshot();

      expect(r.ledger.counts.new).toBe(1);
      expect(r.ledger.counts.open_critical).toBe(1);
      expect(r.manifest.repost_next).toBe(true);
      const finding = r.result.artifacts.findings.find((f) => f.rule_id === "V-001");
      expect(finding).toMatchObject({
        state: "NEW",
        severity: { assigned: "critical" },
        facts: { matches_active_iam_key: true },
      });
      expect(persistedText()).not.toContain(PLANTED.AWS_ACCESS_KEY_ID);
      expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 3 });
    },
    TIMEOUT_MS,
  );

  it(
    "run 4: the iam collector denied is PARTIAL coverage, exit 2, the V-001 finding UNOBSERVED rather than RESOLVED",
    async () => {
      estate.clock.advance(DAY_MS);
      estate.scenario.iamDenied = true;
      const r = await run(4);
      expect(r.result.state).toBe("PARTIAL");
      expect(r.result.summary.exit_code).toBe(2);

      const lines = r.text.split("\n");
      // A denied read is one fact, not two HIGH findings: the header says the estate was not read in full, and
      // the trust line below says which read and why. The findings themselves are on the board.
      expect(lines[0]).toBe("Nothing new, but part of the environment was unread");
      // The trust line names what did not report, and counts the one thing the operator can fix today.
      expect(r.text).toContain(
        "Warden set out to read 1 account, 17 regions and 1 cluster (1 of 1 watched from AWS · Warden runs inside 1 of 1). 1 collector did not report; it is named in this thread with its cause. 1 read needs a config change (in the thread).",
      );
      // And the findings behind it are counted where they live, so the collapse is a quieter statement and
      // never a silent one.
      expect(r.text).toMatch(/Warden files one coverage finding per read that did not happen: \d+ this run/);
      // The gaps are named by cause in the run reply, one line per collector, not as a matrix on the parent.
      expect(r.text).toContain("*What failed, and what to do*");
      // The call and the code the receipt recorded, not a page count: the one token that would have short-circuited
      // four multi-hour diagnoses on the estate — and the fix, because the collector said the allow set grants it.
      expect(r.text).toMatch(
        /^iam — read access denied \(GetAccountAuthorizationDetails AccessDeniedException\): acct-[A-Z]+ — Warden's role is denied iam:GetAccountAuthorizationDetails: redeploy the hub stack in acct-[A-Z]+ \(R-14\)$/m,
      );
      // What the unchecked count costs is said once, under the scoreboard, and not again on the standfirst. V-001 (its
      // cluster scope includes the denied iam read), V-100 (the account password policy is an iam read) and V-051's
      // unrotated key (an iam read) are unchecked. The two declared gaps name readers
      // (s3, cloudtrail-posture) that read cleanly, so the denied read next door is not why they were
      // withheld, and they stay on the weekly board rather than in this count.
      expect(r.text).not.toContain("Silence from an unread scope");
      expect(r.text).toContain(
        "4 findings could not be re-checked, so none of them were marked fixed: a scope Warden cannot read is not the same as a clean one.",
      );
      // A parent and one reply, and no prompt in the channel: a denied read is a line with a fix, not a work order.
      expect(r.text).not.toContain("The work order");
      expect(lastReplies()).toHaveLength(1);
      expect(r.text).toMatch(/^run [0-9A-HJKMNP-TV-Z]{26} · PARTIAL · /m);
      expect(r.text).not.toMatch(/no change|all clear/i);
      expect(r.text).toMatchSnapshot();

      expect(r.manifest.state).toBe("PARTIAL");
      expect(r.manifest.coverage.receipts.find((x) => x.collector === "iam")).toMatchObject({
        status: "FAILED",
        reason: "AccessDenied",
      });
      expect(r.ledger.counts.unobserved).toBe(DECLARED_UNOBSERVED.length + 3);
      expect(r.ledger.counts.resolved).toBe(0);
      expect(r.result.artifacts.findings.find((f) => f.rule_id === "V-001")?.state).toBe("UNOBSERVED");
      // The denied read zeroes nothing: the CRITICAL is still counted, still named as unobserved, and the two coverage
      // findings behind the gap are reported as coverage. The two V-019 GuardDuty rows are the open estate highs.
      // The unread IAM attachment still leaves its active key’s grants unknown.
      expect(r.ledger.counts.open_high).toBe(4);
      expect(r.text).toMatch(/^\*0 new today\* · open: 0 critical, 2 high · 4 unchecked$/m);
      expect(r.text).toMatch(
        /Still open and critical: .*an active IAM access key sits inline in workload configuration \(acct-[A-Z]+, [0-9]+ days?, unobserved\)/,
      );
      expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 4 });
    },
    TIMEOUT_MS,
  );

  it(
    "run 5: iam restored and the key gone: V-001 RESOLVED under an OK scope with C4 PASS, exit 0",
    async () => {
      estate.clock.advance(DAY_MS);
      estate.scenario.iamDenied = false;
      estate.transport = cluster(false);
      const r = await run(5);
      expect(r.result.state).toBe("COMPLETE");
      expect(r.result.summary.exit_code).toBe(0);
      expect(r.result.artifacts.findings.find((f) => f.rule_id === "V-001")?.state).toBe("RESOLVED");
      expect(r.ledger.counts.resolved).toBeGreaterThanOrEqual(1);
      // The day after an iam outage every principal is NEW to the diff; V-003 reads creations the window cannot
      // witness as UNOBSERVED aggregates (one per kind), never as rogue principals.
      const witness = r.result.artifacts.findings.filter((f) => f.rule_id === "V-003");
      expect(witness.map((f) => f.state)).toEqual(["UNOBSERVED", "UNOBSERVED"]);
      expect(witness.every((f) => f.coverage_note === "creation outside the 25 h lookup window")).toBe(true);
      expect(r.ledger.counts.unobserved).toBe(DECLARED_UNOBSERVED.length + 2);
      expect(r.ledger.counts.open_critical).toBe(0);
      expect(controls(r.manifest, "C4").every((c) => c.status === "PASS")).toBe(true);
      // The labels, in the words the findings were reported in, under a lead-in that puts them in the past.
      expect(r.text).toMatch(
        /^Fixed since the last run — no longer true: an active IAM access key sits inline in workload configuration \(acct-[A-Z]+\)/m,
      );
      expect(lastReplies().every((m) => messageText(m).startsWith("*The run"))).toBe(true);
      expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 5 });
    },
    TIMEOUT_MS,
  );

  it(
    "run 6: the key planted again within the window is REOPENED above NEW, with the days since RESOLVED",
    async () => {
      estate.clock.advance(DAY_MS);
      estate.transport = cluster(true);
      const r = await run(6);
      expect(r.result.state).toBe("COMPLETE");
      const v001 = r.result.artifacts.findings.find((f) => f.rule_id === "V-001");
      expect(v001).toMatchObject({ state: "REOPENED", facts: { resolved_days_ago: 1 } });
      expect(r.ledger.counts.reopened).toBe(1);
      expect(r.ledger.counts.open_critical).toBe(1);
      expect(r.text).toMatch(
        /^🔴 \*CRITICAL\* — an active IAM access key sits inline in workload configuration — acct-[A-Z]+, cluster ‹reference-cluster›/mu,
      );
      // A finding that was fixed and came back is counted as such on the standfirst; its history is on its page.
      expect(r.text).toContain("1 back");
      expect(r.text).not.toContain(PLANTED.AWS_ACCESS_KEY_ID);
      expect(r.text).toMatchSnapshot();
      expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 6 });
    },
    TIMEOUT_MS,
  );

  it(
    "run 7: Monday appends the weekly board to the quiet day: every open CRIT/HIGH, counts by rule",
    async () => {
      estate.clock.advance(DAY_MS);
      const r = await run(7);
      expect(new Date(estate.clock.now()).getUTCDay()).toBe(1);
      expect(r.result.state).toBe("COMPLETE");
      expect(r.result.artifacts.findings.find((f) => f.rule_id === "V-001")?.state).toBe("PERSISTING");
      // The Monday parent says it is the weekly review and states its own scope; the open counts come from
      // the backlog sentence alone, so two sources cannot disagree on one screen.
      // The board is its own reply now, so reply 1's shape is the same on every day of the week.
      expect(lastReplies().length).toBeGreaterThanOrEqual(1);
      // the critical and the two V-019 GuardDuty triage rows.
      expect(r.text).toContain("Weekly review — everything still open, oldest first (all 3 shown).");
      expect(r.text).toMatch(
        /^- \*CRITICAL\* — an active IAM access key sits inline in workload configuration \(acct-[A-Z]+, cluster ‹reference-cluster›, open 1 day, owner ‹team=payments›\) — f\/[1-9A-HJ-NP-Za-km-z]{10}$/m,
      );
      expect(r.text).not.toContain("more on the board");
      expect(r.text).toContain("By rule: V-019 2 · V-001 1");
      expect(r.text).toMatch(
        /^Still open and critical: an active IAM access key sits inline in workload configuration \(acct-[A-Z]+, 1 day\)$/m,
      );
      // The read this build does not make is stated here, once a week, by kind — and nowhere on the parent. The
      // snapshot block-public-access state and the audit log bucket's retention are not among them: both are
      // read, and this estate blocks the one and keeps the other.
      expect(r.text).toMatch(/^\*Not measured by this build\*$/m);
      expect(r.text).toMatch(/^the threat-findings export bucket's owner is unknown — 1 finding \(acct-[A-Z]+\)$/m);
      expect(r.text).not.toContain("the audit log bucket's retention");
      expect(r.text).not.toContain("public snapshot sharing");
      expect(r.text).not.toContain("unchecked");
      // A quiet Monday threads the run and the board, and nothing else: there is no finding to reply to.
      expect(r.text).not.toContain(PLANTED.AWS_ACCESS_KEY_ID);
      expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 7 });
    },
    TIMEOUT_MS,
  );

  // The subject changed: the sink has no digest route to refuse, so the failure run 9 follows is a post record that
  // could not be written. The successor cannot confirm the post either way, and re-posts.
  it(
    "run 8: the post record cannot be written: the step says so, the manifest is written, and nothing is confirmed",
    async () => {
      estate.clock.advance(DAY_MS);
      estate.bucket.failPut = (key) => (key.endsWith(".post.json") ? new Error("SlowDown") : null);
      try {
        const r = await run(8);
        expect(r.manifest.state).toBe("COMPLETE");
        expect(estate.bucket.objects.has(stateKeys.post(INSTANCE, r.result.run_id))).toBe(false);
        expect(r.ledger.push_status).toBe(NOT_PUSHED);
        expect(r.ledger.push).toEqual({ configured: [], delivered: 0, refused: 0, failed: 0, skipped: 1 });
        expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 8 });
      } finally {
        estate.bucket.failPut = () => null;
      }
    },
    TIMEOUT_MS,
  );

  it(
    "run 9: the successor labels its digest re-posted (unconfirmed delivery) and the chain continues from run 8",
    async () => {
      estate.clock.advance(DAY_MS);
      const r = await run(9);
      expect(r.result.state).toBe("COMPLETE");
      expect(r.manifest.baseline_run_id).toBe(links[7]?.run_id);
      expect(r.text).toMatch(
        /^run [0-9A-HJKMNP-TV-Z]{26} · COMPLETE · .+ · chain [0-9a-f]{6}→[0-9a-f]{6} · re-posted \(unconfirmed delivery\) · <https:/m,
      );
      expect(r.text).toMatchSnapshot();
      expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 9 });
    },
    TIMEOUT_MS,
  );

  it(
    "run 10: an environment whose config names no proxied home host binds no S3 Control client: the account PAB is a declared gap on an OK s3 receipt, no record, no call, coverage 11/11",
    async () => {
      estate.clock.advance(DAY_MS);
      estate.scenario.s3ControlUnrouted = true;
      const r = await run(10);
      estate.scenario.s3ControlUnrouted = false;
      expect(r.result.state).toBe("COMPLETE");
      expect(r.result.summary.exit_code).toBe(0);
      expect(r.manifest.coverage.receipts.find((x) => x.collector === "s3")).toMatchObject({
        status: "OK",
        next_token_exhausted: true,
        errors: [{ api: "s3control:GetPublicAccessBlock", code: "S3ControlUnrouted", count: 1 }],
        expected_actions_denied: [],
      });
      expect(accountPabCalls()).toEqual([]);
      expect(r.result.artifacts.evidence.some((e) => e.kind === "s3.account_pab")).toBe(false);
      expect(r.result.artifacts.evidence.some((e) => e.kind === "s3.bucket")).toBe(true);
      expect(r.text).toContain(
        "Warden read 1 account, 17 regions and 1 cluster (1 of 1 watched from AWS · Warden runs inside 1 of 1), every self-check passed, and every planned scope reported. There is 1 finding awaiting a re-check.",
      );
      // The unmade read has a config cause — the account's S3 Control host is not listed — so the parent counts
      // it as a config change, reply 1 names the fix, and V-015a's account clause (facts.collector = s3, the rule's
      // own shape) waits on it rather than on the build.
      expect(r.text).toContain("1 finding awaiting a re-check. 1 read needs a config change (in the thread).");
      expect(r.text).toMatch(
        /^\*What needs a config change\*\ns3 — the account-wide S3 setting was not read: config network\.proxied_home_hosts does not list this account's S3 Control host, so the egress proxy refuses it; name the account in the console at \/settings#s-scope-accounts and the next release the install adopts lists its host \(acct-[A-Z]+\/[a-z0-9-]+\)\n1 finding waits on those changes\.$/m,
      );
      // The config without the key is a config change against run 9's: the ledger records it and the parent
      // says so in one line; nothing else moves.
      expect(r.ledger.policy_delta_summary.config_changed).toBe(true);
      expect(r.text).toContain("Policy changed: the configuration changed · suppressions unchanged");
      expect(r.text).not.toContain("Coverage gap");
      expect(r.text).not.toContain("PARTIAL");
      // The unmade read is on the OK receipt with its denominator and, by kind, on the weekly board; on a Thursday
      // it costs no finding and no line, and a read this install will never make is not a gap in today's read.
      expect(r.text).not.toContain("Reads Warden does not make");
      expect(r.text).not.toContain("Not measured by this build");
      // V-015a names the collector and the unmade read rather than passing (I9); the gap counts beside open HIGH.
      const pab = r.result.artifacts.findings.find((f) => f.rule_id === "V-015a");
      expect(pab).toMatchObject({
        state: "UNOBSERVED",
        title: "Account public access block not observed",
        facts: { check: "account_pab", collector: "s3" },
      });
      // V-015 needs no account block here: the daily scan read each bucket's own, and each holds all four settings.
      const buckets = r.result.artifacts.evidence.filter((e) => e.kind === "s3.bucket");
      expect(buckets).toHaveLength(2);
      for (const b of buckets) expect(b.material).toMatchObject({ Reads: { public_access_block: true } });
      expect(r.result.artifacts.findings.filter((f) => f.rule_id === "V-015")).toEqual([]);
      expect(unobservedRules(r.result.artifacts.findings)).toEqual([...DECLARED_UNOBSERVED, "V-015a"].sort());
      // The one number a quiet day owes a reader: what is still open, and how long the worst of it has been.
      expect(r.text).toContain(
        "Nothing new since the last run. Still open: 1 critical, 2 high — the oldest critical has been sitting 4 days.",
      );
      expect(r.text).toContain("1 finding could not be re-checked");
      expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 10 });
    },
    TIMEOUT_MS,
  );

  it(
    "run 11: the week-3 plant day: one planted case per week-3 rule, every one a NEW item, CRITICAL before HIGH, the never-post gate passes, coverage 13/13",
    async () => {
      estate.clock.advance(DAY_MS);
      estate.scenario.plants = true;
      estate.transport = cluster(true, true);
      const r = await run(11);
      expect(r.result.state).toBe("COMPLETE");
      expect(r.result.summary.exit_code).toBe(0);
      expect(r.result.steps.find((s) => s.name === "render")?.outcome).toBe("ok");
      expect(estate.scenario.planted_at).toBeDefined();
      // V-015a's account clause reaches the host through the client the config binds, not a seam.
      expect(accountPabCalls()).toEqual([{ AccountId: HUB }]);
      expect(r.result.artifacts.evidence.filter((e) => e.kind === "s3.account_pab")).toHaveLength(1);

      const lines = r.text.split("\n");
      expect(lines[0]).toBe("21 findings need a look: 8 critical, 13 high");
      // One line of counts, in the order a reader asks for them: what is new, what is open, what was not read. the two
      // V-019 GuardDuty triage rows stay open beside today's.
      expect(lines[1]).toBe("*24 new today* · open: 9 critical, 15 high");
      expect(lines[2]).toBe("*What needs a look*");
      expect(r.text).toContain(
        "Warden read 1 account, 17 regions and 1 cluster (1 of 1 watched from AWS · Warden runs inside 1 of 1), every self-check passed, and nothing was left unread.",
      );
      expect(r.text).not.toContain(INJECTION_MARKER);
      expect(r.text).not.toContain(PLANTED.AWS_ACCESS_KEY_ID);
      expect(r.text).not.toContain(PLANT.ACCESS_KEY_ID);
      expect(r.text).not.toContain(PLANT.EXTERNAL_ACCOUNT);
      expect(r.text).toMatchSnapshot();
      // Warm now, and the fixture estate writes a handful of times a day: too quiet a baseline to call any day
      // "far quieter than usual", so C1b says so rather than failing.
      const c1b = controls(r.manifest, "C1b");
      expect(c1b).toHaveLength(1);
      expect(c1b[0]).toMatchObject({ status: "NA", observed: { reason: "baseline_idle" } });
      // The fixture answers the same handful of writes every day; a median of 0 here would be the roll and the
      // read disagreeing on the scope key, and C1b could then never fail.
      const median = (c1b[0]?.observed as { median_daily?: unknown } | undefined)?.median_daily;
      expect(typeof median).toBe("number");
      expect(median).toBeGreaterThan(0);

      // Every week-3 rule fired at least once, as NEW (V-013a's set and its growth are two items; V-051 files the
      // planted group and the weak instance's public address).
      const findings = r.result.artifacts.findings;
      const fresh = findings.filter((f) => f.state === "NEW");
      expect(fresh).toHaveLength(24);
      for (const id of WEEK3_RULES)
        expect(
          fresh.map((f) => f.rule_id),
          id,
        ).toContain(id);
      expect(r.ledger.counts.new).toBe(24);
      // The eight planted CRITICALs plus V-001's inline key, still in the pod env.
      expect(r.ledger.counts.open_critical).toBe(9);
      // V-035 counts both active administrator keys on the tagged svc-api user.
      expect(
        fresh
          .filter((f) => f.rule_id === "V-035" && f.facts.administrator_key === true)
          .map((f) => f.severity.assigned),
      ).toEqual(["high", "high"]);
      // The planted key is hours old: V-004 owns it, and two keys count as shared only once the newer is 14 days old.
      expect(findings.filter((f) => f.rule_id === "V-035" && f.facts.check === "key_shared")).toEqual([]);
      expect(r.ledger.counts.open_high).toBe(15);
      // V-015a's plant opens the account block, so the daily scan reads the estate's plain bucket: its own block holds
      // all four settings, and V-015 has nothing to report or to leave undecided.
      expect(unobservedRules(findings)).toEqual(["V-002"]);
      expect(findings.filter((f) => f.rule_id === "V-015")).toEqual([]);
      // The cached credential report lists one active slot. The current key listings show two.
      expect(findings.find((f) => f.facts.code === ADMIN_KEY_MFA)).toMatchObject({
        state: "NEW",
        facts: { grant_observed: true, key_posture: "unknown", posture_gap: "key_inventory", observed_active_keys: 2 },
      });
      expect(r.manifest.repost_next).toBe(true);

      // The planted cases, by rule.
      const titles = new Map(fresh.map((f) => [`${f.rule_id}:${f.title}`, f]));
      const has = (rule: string, title: string, sev: "critical" | "high" | "medium") => {
        const f = titles.get(`${rule}:${title}`);
        expect(f, `${rule}: ${title}`).toBeDefined();
        expect(f?.severity.assigned, `${rule}: ${title}`).toBe(sev);
      };
      has("V-002", "CloudTrail logging stopped or trail deleted", "critical");
      has("V-003", "IAM role created", "critical");
      has("V-004", "Access key minted on another user", "critical");
      has("V-004", "Old access key used after a new key was minted", "critical");
      // An old key used after its successor was minted is an act: it is in a case.
      const usedOld = titles.get("V-004:Old access key used after a new key was minted");
      const caseFindings = (casesOf(compositionOf(r.result.artifacts))?.cases ?? []).flatMap((c) => c.case.findings);
      expect(caseFindings).toContain(usedOld?.finding_id);
      has("V-008", "RDS snapshot shared with an out-of-org account", "critical");
      has("V-009", "Third-party role trust without sts:ExternalId", "critical");
      has("V-010", "Standing admin: Allow on any action and any resource without a restricting condition", "high");
      has("V-011a", "No root-attached resource control policy requires aws:PrincipalOrgID", "high");
      has("V-012", "Access entry created or widened", "critical");
      has("V-012", "Binding grants cluster-admin or a wildcard-equivalent role", "high");
      has("V-012", "Legacy ServiceAccount tokens authenticated to the API server", "high");
      has("V-013a", "EC2 instance accepts IMDSv1 with a hop limit above 1", "high");
      has("V-013a", "Weak-IMDS instance set", "high");
      has("V-013a", "Weak-IMDS instance set grew", "high");
      has("V-014a", "EKS API endpoint public to any address", "high");
      has("V-014b", "Admin port open to the internet on a public instance", "high");
      has("V-015a", "Account public access block not fully enabled", "medium");
      has("V-017a", "Denied calls from a principal outside the organization", "high");
      has("V-051", "Security group opens a remote admin port to the internet", "medium");
      has("V-022", "Root credentials used in the last 24 h", "critical");
      expect(findings.find((f) => f.rule_id === "V-008" && f.state === "NEW")?.evidence[0]?.ref).toBeDefined();
      expect(r.result.artifacts.evidence.find((e) => e.kind === "rds.snapshot")?.material).toMatchObject({
        Restore: [SHARE_ACCOUNT],
      });
      // The IMDSv1 finding cites the planted instance's page; the id itself is a handle, never a value.
      const weak = fresh.find((f) => f.rule_id === "V-013a" && f.title.startsWith("EC2 instance accepts IMDSv1"));
      const weakRecord = r.result.artifacts.evidence.find((e) => e.eid === weak?.evidence[0]?.ref);
      expect(weakRecord?.material).toMatchObject({
        MetadataOptions: { HttpTokens: "optional", HttpPutResponseHopLimit: 2 },
      });
      expect(JSON.stringify(weakRecord?.material)).not.toContain(WEAK_INSTANCE_ID);
      // The open port is current. The probe last seen on day one remains in evidence under the same hashed
      // instance, but its historical count cannot make today's exposure a currently probed port.
      const probed = fresh.find((f) => f.rule_id === "V-014b" && f.title.startsWith("Admin port open"));
      expect(probed?.facts).toMatchObject({
        port_class: "admin",
        probe_backlog: 1,
        public_by_design: false,
      });
      for (const key of ["probe_findings", "probes", "probed_in_class", "probed_days"]) {
        expect(probed?.facts).not.toHaveProperty(key);
      }
      const probeRecord = r.result.artifacts.evidence.find(
        (e) => e.kind === "guardduty.finding" && e.material.Type === "Recon:EC2/PortProbeUnprotectedPort",
      );
      expect(probeRecord?.material).toMatchObject({
        Type: "Recon:EC2/PortProbeUnprotectedPort",
        Resource: { InstanceDetails: { InstanceId_h: weakRecord?.resource.stable_id_h } },
      });
      expect(probeRecord?.volatile).toMatchObject({
        Service: { Count: 9347, EventLastSeen: "2026-09-08T05:48:00.000Z" },
      });
      expect(probed?.evidence.map((c) => c.ref)).not.toContain(probeRecord?.eid);
      expect(JSON.stringify(probeRecord)).not.toContain(WEAK_INSTANCE_ID);
      expect(JSON.stringify(probeRecord)).not.toContain("198.51.100");

      // ordering on the parent: past what a reader can hold it groups by kind — the glyph, every severity in the group
      // with its count, then the label — worst first, and seventeen findings are still one message.
      const rows = r.text.split("\n").filter((l) => /^[\u{1F534}\u{1F7E0}\u{1F7E1}\u{26AA}] /u.test(l));
      expect(rows.length).toBeLessThanOrEqual(4);
      expect(rows[0]).toMatch(/^\u{1F534} \*CRITICAL\* ×[0-9]+(?:, \u{1F7E0} \*HIGH\* ×[0-9]+)? — [a-z]/u);
      expect(rows.every((l) => /\*(CRITICAL|HIGH|MEDIUM|LOW|INFO|CRIT|MED)\*/.test(l))).toBe(true);
      // Seventeen findings, three messages at most, and no prompt pasted into the channel.
      expect(lastReplies().length).toBeLessThanOrEqual(2);
      expect(r.text).not.toContain("Rules of engagement:");
      expect(persistedText()).not.toContain(PLANT.ACCESS_KEY_ID);
      expect(persistedText()).not.toContain(INJECTION_MARKER);
      expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 11 });
    },
    TIMEOUT_MS,
  );

  it(
    "run 12: the day after: state plants PERSISTING, the five management events aged out of the window, the NEW set re-posted once (repost_next)",
    async () => {
      estate.clock.advance(DAY_MS);
      const r = await run(12);
      expect(r.result.state).toBe("COMPLETE");
      expect(r.result.summary.exit_code).toBe(0);
      expect(r.ledger.counts.new).toBe(0);
      expect(r.ledger.counts.changed).toBe(0);
      expect(r.ledger.counts.reopened).toBe(0);
      // Two per-run items resolve on the quiet day: the legacy-token use (a delta per run) and the set's growth (its
      // own diff item); the set itself stands.
      expect(r.ledger.counts.resolved).toBe(2);
      const findings = r.result.artifacts.findings;
      expect(
        findings
          .filter((f) => f.state === "RESOLVED")
          .map((f) => f.title)
          .sort(),
      ).toEqual(["Legacy ServiceAccount tokens authenticated to the API server", "Weak-IMDS instance set grew"]);

      const byRule = (id: string) =>
        findings.filter((f) => f.rule_id === id && f.state !== "UNOBSERVED" && f.state !== "RESOLVED");
      // Log findings never RESOLVE; they age out of the 25 h window and leave the board.
      for (const id of ["V-003", "V-017a", "V-022"]) expect(byRule(id), id).toEqual([]);
      expect(byRule("V-002")).toEqual([]);
      expect(byRule("V-004").map((f) => f.title)).toEqual(["Old access key used after a new key was minted"]);
      expect(byRule("V-012").map((f) => f.state)).toEqual(["PERSISTING"]);
      for (const id of ["V-008", "V-009", "V-010", "V-011a", "V-013a", "V-014a", "V-014b", "V-015a"]) {
        expect(byRule(id).length, id).toBeGreaterThanOrEqual(1);
        expect(
          byRule(id).every((f) => f.state === "PERSISTING"),
          id,
        ).toBe(true);
      }
      // Three planted CRITICALs stand (V-004 multi-active, V-008, V-009) beside V-001's inline key.
      expect(r.ledger.counts.open_critical).toBe(4);
      // Both V-035 administrator-key findings persist, and a day-old second key is still no shared identity.
      expect(byRule("V-035").map((f) => [f.facts.check, f.state])).toEqual([
        ["key_unmapped", "PERSISTING"],
        ["key_unmapped", "PERSISTING"],
      ]);
      expect(r.ledger.counts.open_high).toBe(12);
      // acceptance: a run with a NEW CRITICAL has its NEW set posted once more by its successor.
      expect(r.text).toContain("an outside account can assume a role with no shared secret");
      expect(r.manifest.repost_next).toBe(false);
      expect(r.text).not.toContain(PLANT.ACCESS_KEY_ID);
      expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 12 });
    },
    TIMEOUT_MS,
  );

  it(
    "run 13: the previous run's Job pod is gone from the namespace: the ledger record attests the baseline, and the digest carries no BASELINE_UNVERIFIED",
    async () => {
      estate.clock.advance(DAY_MS);
      // The CronJob's history limit took the previous Job's pod; this run's own is the only one left. (An empty
      // list is not this shape: in-cluster the listing always holds the pod asking, so it would be no read.)
      const own = "wardensec-29281235-q7r8s";
      estate.transport = cluster(true, true).set("/api/v1/namespaces/wardensec/pods", [runPod(own)]);
      const r = await run(13, { ...ENV, HOSTNAME: own });
      expect(r.result.state).toBe("COMPLETE");
      expect(r.result.steps.find((s) => s.name === "scope")?.note).toBe("BASELINE");
      expect(r.manifest.baseline_status).toBe("OK");
      expect(r.ledger.baseline_status).toBe("OK");
      expect(r.result.artifacts.findings.filter((f) => f.facts.code === "BASELINE_UNVERIFIED")).toEqual([]);
      expect(r.result.artifacts.findings.filter((f) => f.facts.code === "BASELINE_SUSPECT")).toEqual([]);
      expect(r.text).not.toMatch(/previous run's (?:image|pod)|its own pods|never recorded which image/);
      expect(r.manifest.pod_name).toBe(own);
      expect(r.manifest.image_digest).toBe(r.ledger.image_digest);
      expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 13 });
    },
    TIMEOUT_MS,
  );

  it(
    "run 14: the namespace is unreadable and the ledger record does not vouch: one MEDIUM that names the read to fix, never HIGH",
    async () => {
      estate.clock.advance(DAY_MS);
      estate.transport = cluster(true, true).fault("/api/v1/namespaces/wardensec/pods", { status: 403 });
      // The record of run 13 never learned its digest: the chain still verifies (the digest is not in the chain
      // hash), so the heads agree, and the manifest is left with nothing to attest it — and nothing to contradict
      // it, which a record carrying a different digest or report hash would (BASELINE_SUSPECT).
      const previous = links.at(-1)?.run_id;
      if (!previous) throw Error("Missing previous run in the test ledger");
      const stream = estate.group.streams.get(`${INSTANCE}/${previous}`);
      expect(stream).toHaveLength(1);
      const record = JSON.parse(stream?.[0] ?? "null") as RunLedgerRecord;
      stream?.splice(0, 1, JSON.stringify({ ...record, image_digest: ZERO_DIGEST }));
      const r = await run(14);
      expect(r.result.state).toBe("COMPLETE");
      expect(r.result.steps.find((s) => s.name === "scope")?.note).toBe("BASELINE");
      expect(r.manifest.baseline_status).toBe("UNVERIFIED");
      const unverified = r.result.artifacts.findings.filter((f) => f.facts.code === "BASELINE_UNVERIFIED");
      expect(unverified).toHaveLength(1);
      expect(unverified[0]).toMatchObject({
        rule_id: "V-025",
        state: "NEW",
        severity: { assigned: "medium" },
        title: "Baseline image unverified: own pods unreadable",
        facts: {
          reason: "UNREADABLE",
          subject: admitValue(previous, "subject", (v) =>
            keyedHash(decodeHmacKey(config.secrets?.fingerprint_hmac_key ?? ""), v),
          ),
        },
      });
      expect(r.result.artifacts.findings.filter((f) => f.facts.code === "BASELINE_SUSPECT")).toEqual([]);
      expect(r.result.artifacts.findings.some((f) => f.facts.code === "LEDGER_MISMATCH")).toBe(false);
      expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 14 });
    },
    TIMEOUT_MS,
  );

  it(
    "run 15: a key whose own policy refuses DescribeKey is a declared member on an OK kms receipt, keyed as the differ knows it, and holds nothing else",
    async () => {
      estate.clock.advance(DAY_MS);
      estate.transport = cluster(true, true);
      const yesterday = lastRun;
      const signing = yesterday?.result.artifacts.evidence.find(
        (e) => e.kind === "kms.key" && e.material.KeyUsage === "SIGN_VERIFY",
      );
      expect(signing).toBeDefined();
      estate.scenario.kmsRefusedKey = true;
      const r = await run(15);
      estate.scenario.kmsRefusedKey = false;
      expect(r.result.state).toBe("COMPLETE");
      const kms = r.manifest.coverage.receipts.filter((x) => x.collector === "kms" && x.region === HOME_REGION);
      expect(kms).toHaveLength(1);
      // OK, drained, no permission to widen: the key said no, and the receipt names it by the hash its own record
      // carried yesterday — the join the differ holds it by.
      expect(kms[0]).toMatchObject({
        status: "OK",
        next_token_exhausted: true,
        expected_actions_denied: [],
        errors: [{ api: "kms:DescribeKey", code: "AccessDeniedException", count: 1 }],
        declared: [{ code: "KeyPolicyRefusedRead", subject: "keys", counted: 1, total: 3 }],
      });
      expect(kms[0]?.declared?.[0]?.members).toEqual([signing?.resource.stable_id_h]);
      expect(r.result.artifacts.evidence.some((e) => e.resource.stable_id_h === signing?.resource.stable_id_h)).toBe(
        false,
      );
      // Only the refused key is held: the board's standing findings are exactly yesterday's, none of them frozen.
      expect(unobservedRules(r.result.artifacts.findings)).toEqual(["V-002"]);
      expect(r.result.artifacts.findings.find((f) => f.facts.code === ADMIN_KEY_MFA)).toMatchObject({
        state: "PERSISTING",
        facts: { grant_observed: true, key_posture: "unknown", posture_gap: "key_inventory", observed_active_keys: 2 },
      });
      expect(r.result.artifacts.findings.filter((f) => f.rule_id === "V-015")).toEqual([]);
      expect(r.result.artifacts.findings.filter((f) => f.facts.code === "COVERAGE_GAP")).toEqual([]);
      expect(r.text).not.toContain(SIGNING_KEY_ID);
      expect(r.text).toMatchSnapshot();
      expect(verifyChain(links, { expect_genesis: true })).toEqual({ ok: true, length: 15 });
    },
    TIMEOUT_MS,
  );
});

// the run has no model step. These days keep models.lock present and a sink that refuses every call, and hold the run
// to rules-only: no model step, no completion asked of anyone, no model line on the board.
// A real install's id is never the chart's namespace. The baseline lists its own pod in the
// namespace, so with no WARDEN_IMAGE_DIGEST in the CronJob's env the manifest's digest is the pod's, never zeros.
describe("an install whose id is not the chart's namespace", () => {
  it(
    "finds its own pod in the chart's namespace and stamps the manifest with that pod's digest",
    async () => {
      const own = makeOfflineEstate();
      const ownPaths = makeEstate({ modelsLock: null, config: `instance_id: 4c3icjrp\n${ESTATE_CONFIG_YAML}` });
      const ownConfig = loadConfig({ paths: ownPaths, env: {}, needs: NEEDS_RUN });
      expect(ownConfig.config.instance_id).toBe("4c3icjrp");
      expect(ownConfig.config.namespace).toBe("wardensec");
      const { WARDEN_IMAGE_DIGEST: _stamped, ...env } = ENV;
      installAwsMocks(own.clock, own.scenario);
      const result = await runLifecycle({
        config: ownConfig,
        log,
        env,
        paths: ownPaths,
        clock: own.clock,
        random,
        ...buildStages(own.deps(1)),
      });
      const manifest = own.bucket.getJson(stateKeys.manifest("4c3icjrp", result.run_id)) as SnapshotManifest;
      expect(manifest.pod_name).toBe(POD_NAME);
      expect(manifest.image_digest).not.toBe(ZERO_DIGEST);
      expect(manifest.image_digest).toBe(IMAGE_DIGEST);
    },
    TIMEOUT_MS,
  );
});

describe("models.lock present, no model step, a sink that refuses every call", () => {
  // An early end-to-end run of the model layer failed at the projector on a path shape the unit fixtures had never carried
  // (`RolePolicyList[0].PolicyName`), and the day had no digest. Three days on a fresh estate with models.lock
  // present: the projector shapes every record the plant day cites, the sink refuses, and the run degrades to a
  // rules-only digest with the reason in the ledger — never a day without one.
  it(
    "projects the plant day's records, and the run is COMPLETE and rules-only, with no model step and no model line",
    async () => {
      const own = makeOfflineEstate();
      const ownPaths = makeEstate({ modelsLock: JSON.stringify(modelsLock()), config: ESTATE_CONFIG_YAML });
      const ownConfig = loadConfig({ paths: ownPaths, env: {}, needs: NEEDS_RUN });
      const day = async (index: number) => {
        installAwsMocks(own.clock, own.scenario);
        const result = await runLifecycle({
          config: ownConfig,
          log,
          env: ENV,
          paths: ownPaths,
          clock: own.clock,
          random,
          ...buildStages(own.deps(index)),
        });
        // The notification round ran (a quiet run skips it and records no push).
        return { result, posted: result.artifacts.ledger?.push === undefined ? 0 : 1 };
      };
      const one = await day(1);
      expect(one.result.steps.map((s) => s.name)).not.toContain("model");
      own.clock.advance(DAY_MS);
      await day(2);
      own.clock.advance(DAY_MS);
      own.transport = cluster(true);
      const three = await day(3);
      // The crash itself, on the estate's own records: every cited record projects, and no attribute key carries
      // an index in bracket form.
      const projected = projectEvidence(three.result.artifacts.evidence);
      expect(projected.length).toBe(three.result.artifacts.evidence.length);
      expect(projected.some((e) => Object.keys(e.attrs).some((k) => k.includes("[")))).toBe(false);
      expect(three.result.steps.map((s) => s.name)).not.toContain("model");
      expect(three.result.state).toBe("COMPLETE");
      expect(three.result.summary.exit_code).toBe(0);
      expect(three.result.steps.find((s) => s.name === "late_meta")?.outcome).toBe("ok");
      // the investigate step ran phase A after the seal, over a store built from the sealed records, and reported its
      // row visits against phase_a_rows.
      const inv = investigationOf(compositionOf(three.result.artifacts));
      expect(inv?.result.store_sha256).toBe(inv?.store.store_sha256);
      expect(three.result.steps.find((s) => s.name === "investigate")).toMatchObject({
        outcome: "ok",
        ops: [{ budget: "phase_a_rows", used: inv?.result.row_visits, limit: 4_000_000 }],
      });
      // the cases step ran after it, in code, one record per investigated case, before render.
      expect(three.result.steps.find((s) => s.name === "cases")?.outcome).toBe("ok");
      expect(casesOf(compositionOf(three.result.artifacts))?.cases.length).toBe(inv?.result.cases_investigated);
      expect(three.result.artifacts.findings.some((f) => f.facts.code === "LLM_UNAVAILABLE")).toBe(false);
      expect(compositionOf(three.result.artifacts).notes).not.toContain("LLM_UNAVAILABLE");
      expect(three.posted).toBe(1);
      expect(own.sink.completes).toBe(0);
      expect(compositionOf(three.result.artifacts).model).toBeNull();
    },
    TIMEOUT_MS * 3,
  );

  // The owner's own example, plus a wall: the model layer is out and the diff step ran out of time on the same
  // run. The composition's note alone reads as a rules-only day; the runner's note has to stand beside it, or the
  // digest calls a day whose rules did not finish a quiet one.
  it(
    "a step breach beside a model note reaches the digest input as STEP_<NAME>_BREACHED in run.degraded_by",
    async () => {
      const own = makeOfflineEstate();
      const ownPaths = makeEstate({ modelsLock: JSON.stringify(modelsLock()), config: ESTATE_CONFIG_YAML });
      const ownConfig = loadConfig({ paths: ownPaths, env: {}, needs: NEEDS_RUN });
      const day = (index: number, mode: "ok" | "hang" | "overrun") => {
        installAwsMocks(own.clock, own.scenario);
        const composed = buildStages(own.deps(index));
        const diff = composed.stages.diff;
        // The diff wall is 5 s (budgets.ts) and the timer is real: the stage does its work, then never returns.
        const hang: Stage = (ctx, a) => diff(ctx, a).then(() => new Promise<never>(() => undefined));
        // The stage returns, but the clock says it took longer than its wall.
        const overran: Stage = (ctx, a) => {
          own.clock.advance(6_000);
          return diff(ctx, a);
        };
        const stages =
          mode === "hang"
            ? { ...composed.stages, diff: hang }
            : mode === "overrun"
              ? { ...composed.stages, diff: overran }
              : composed.stages;
        return runLifecycle({
          config: ownConfig,
          log,
          env: ENV,
          paths: ownPaths,
          clock: own.clock,
          random,
          stages,
          baseline: composed.baseline,
          graceMs: 200,
        });
      };
      await day(1, "ok");
      own.clock.advance(DAY_MS);
      await day(2, "ok");
      own.clock.advance(DAY_MS);
      own.transport = cluster(true);
      const three = await day(3, "hang");
      expect(three.state).toBe("DEGRADED");
      expect(three.steps.find((s) => s.name === "diff")).toMatchObject({
        outcome: "breached",
        state: "DEGRADED",
        error_code: "DeadlineExceeded",
      });
      expect(three.artifacts.degraded_by).toEqual(["STEP_DIFF_BREACHED"]);
      const c = compositionOf(three.artifacts);
      // the model's trouble is a board line, not a note; the runner's note stands on its own.
      expect(c.notes).not.toContain("LLM_UNAVAILABLE");
      expect(three.artifacts.findings.some((f) => f.facts.code === "LLM_UNAVAILABLE")).toBe(false);
      expect(c.digest?.run.state).toBe("DEGRADED");
      expect(c.digest?.run.degraded_by).toEqual(expect.arrayContaining(["STEP_DIFF_BREACHED"]));
      expect(c.digest?.run.degraded_by).not.toContain("LLM_UNAVAILABLE");
      expect(c.render?.layout).toBe("coverage");
      // The same wall, but the stage handed back a whole diff inside the grace: the note says so, whole and late,
      // and the digest input carries it beside the model layer's.
      own.clock.advance(DAY_MS);
      const four = await day(4, "overrun");
      expect(four.state).toBe("DEGRADED");
      expect(four.steps.find((s) => s.name === "diff")).toMatchObject({ outcome: "breached", state: "DEGRADED" });
      expect(four.artifacts.degraded_by).toEqual(["STEP_DIFF_OVERRAN"]);
      const d = compositionOf(four.artifacts);
      expect(d.digest?.run.degraded_by).toEqual(expect.arrayContaining(["STEP_DIFF_OVERRAN"]));
      // An overrun blinds nothing: the day is whatever the receipts make it, never the coverage layout for it.
      expect(d.render?.layout).not.toBe("coverage");
    },
    TIMEOUT_MS * 3,
  );

  // The one day round 2 left open: the model layer is out and a collect cell stalled at the 12-minute wall, so
  // the stage never returns and writes no COLLECT_PARTIAL; the DEGRADED then overwrote the PARTIAL and the
  // digest read the day as whole. The runner's note is what survives.
  it(
    "a collect_aws wall breach beside a model note reaches the digest input as STEP_COLLECT_AWS_BREACHED",
    async () => {
      const own = makeOfflineEstate();
      const ownPaths = makeEstate({ modelsLock: JSON.stringify(modelsLock()), config: ESTATE_CONFIG_YAML });
      const ownConfig = loadConfig({ paths: ownPaths, env: {}, needs: NEEDS_RUN });
      const day = (index: number, hangCollect: boolean, onStep?: (record: Readonly<StepRecord>) => void) => {
        installAwsMocks(own.clock, own.scenario);
        const composed = buildStages(own.deps(index));
        const collect = composed.stages.collect_aws;
        // Every cell lands, then the stage never returns: what a request stalled at the wall looks like from
        // the runner, with the receipts it had already recorded on the artifacts.
        const hang: Stage = (ctx, a) => collect(ctx, a).then(() => new Promise<never>(() => undefined));
        return runLifecycle({
          config: ownConfig,
          log,
          env: ENV,
          paths: ownPaths,
          clock: own.clock,
          random,
          stages: hangCollect ? { ...composed.stages, collect_aws: hang } : composed.stages,
          baseline: composed.baseline,
          graceMs: 200,
          ...(onStep === undefined ? {} : { onStep }),
        });
      };
      await day(1, false);
      own.clock.advance(DAY_MS);
      await day(2, false);
      own.clock.advance(DAY_MS);
      own.transport = cluster(true);
      // The collect wall timer is real time; only its timers are faked, so the run's own clock stays virtual.
      const three = await withCollectWallFaked((onStep) => day(3, true, onStep));
      // the model does not degrade the run, so the collect wall's PARTIAL is the run's state.
      expect(three.state).toBe("PARTIAL");
      expect(three.steps.find((s) => s.name === "collect_aws")).toMatchObject({
        outcome: "breached",
        state: "PARTIAL",
        error_code: "DeadlineExceeded",
      });
      expect(three.artifacts.degraded_by).toEqual(["STEP_COLLECT_AWS_BREACHED"]);
      const c = compositionOf(three.artifacts);
      expect(c.notes).not.toContain("LLM_UNAVAILABLE");
      expect(c.digest?.run.state).toBe("PARTIAL");
      expect(c.digest?.run.degraded_by).toEqual(expect.arrayContaining(["STEP_COLLECT_AWS_BREACHED"]));
      expect(c.render?.layout).toBe("coverage");
    },
    TIMEOUT_MS * 3,
  );

  // The same stall, answering inside the grace: the wall refuses the queued second wave (planned cells with no
  // receipt), the stage returns PARTIAL, and its wall note has to say the step's work is incomplete — never that
  // its output is whole under a parent that says a read was abandoned. The model layer is out of credits on the
  // same run, the owner's day.
  it(
    "a collect_aws grace return with cells abandoned beside a model note is STEP_COLLECT_AWS_BREACHED, never OVERRAN",
    async () => {
      const own = makeOfflineEstate();
      const ownPaths = makeEstate({ modelsLock: JSON.stringify(modelsLock()), config: ESTATE_CONFIG_YAML });
      const ownConfig = loadConfig({ paths: ownPaths, env: {}, needs: NEEDS_RUN });
      const day = (index: number, stall: boolean, onStep?: (record: Readonly<StepRecord>) => void) => {
        installAwsMocks(own.clock, own.scenario);
        const composed = buildStages(own.deps(index));
        const collect = composed.stages.collect_aws;
        // Re-stubbing the class replaces the estate's kms answers for this step: the home region lists nothing,
        // every other region's ListKeys answers only when the step's wall fires, and then as an abort.
        const stalled: Stage = (ctx, a) => {
          const kms = mockClient(KMSClient);
          kms.on(ListAliasesCommand).resolves({ Aliases: [], Truncated: false });
          kms.on(ListKeysCommand).callsFake(async (_input: unknown, getClient: () => KMSClient) =>
            (await getClient().config.region()) === HOME_REGION
              ? { Keys: [], Truncated: false }
              : new Promise((_, reject) => {
                  const abort = (): void => {
                    const e = new Error("aborted");
                    e.name = "AbortError";
                    reject(e);
                  };
                  if (ctx.signal.aborted) abort();
                  else ctx.signal.addEventListener("abort", abort, { once: true });
                }),
          );
          return collect(ctx, a);
        };
        // A later stage that degrades with its own note (the model step did this before removed it).
        const outOfCredits: Stage = async (ctx, a) => {
          await composed.stages.late_meta(ctx, a);
          degrade(compositionOf(a), "DEGRADED", "LLM_KEY_EXHAUSTED");
          return { state: "DEGRADED", note: "LLM_KEY_EXHAUSTED" };
        };
        return runLifecycle({
          config: ownConfig,
          log,
          env: ENV,
          paths: ownPaths,
          clock: own.clock,
          random,
          stages: stall ? { ...composed.stages, collect_aws: stalled, late_meta: outOfCredits } : composed.stages,
          baseline: composed.baseline,
          graceMs: 200,
          ...(onStep === undefined ? {} : { onStep }),
        });
      };
      await day(1, false);
      own.clock.advance(DAY_MS);
      await day(2, false);
      own.clock.advance(DAY_MS);
      own.transport = cluster(true);
      const three = await withCollectWallFaked((onStep) => day(3, true, onStep));
      expect(three.state).toBe("DEGRADED");
      expect(three.steps.find((s) => s.name === "collect_aws")).toMatchObject({
        outcome: "breached",
        state: "PARTIAL",
        note: "COLLECT_PARTIAL",
      });
      // The runner wrote nothing on the grace return; the stage's own note is the wall's only word.
      expect(three.artifacts.degraded_by).toEqual([]);
      const c = compositionOf(three.artifacts);
      expect(c.unvisited).toBeGreaterThan(0);
      expect(c.notes).toEqual(
        expect.arrayContaining(["COLLECT_PARTIAL", "STEP_COLLECT_AWS_BREACHED", "LLM_KEY_EXHAUSTED"]),
      );
      const degradedBy = c.digest?.run.degraded_by ?? [];
      expect(degradedBy).toEqual(expect.arrayContaining(["STEP_COLLECT_AWS_BREACHED", "LLM_KEY_EXHAUSTED"]));
      expect(degradedBy).not.toContain("STEP_COLLECT_AWS_OVERRAN");
      expect(new Set(degradedBy).size).toBe(degradedBy.length);
      expect(c.render?.layout).toBe("coverage");
    },
    TIMEOUT_MS * 3,
  );
});

// Quieter posting (the log profile's wiring, or a signed digest.quiet_posts on): a run with nothing to itemise writes
// everything and posts nothing, and that is a skipped post (204), never FAILED_POST — the first hourly run under it
// was. The key is read from the fold's policy, not config.yaml, so the test sets the policy as a fold would.
describe("digest.dashboard off", () => {
  it(
    "publishes a fresh Console board while omitting the digest links",
    async () => {
      const estate = makeOfflineEstate();
      const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
      const loaded = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
      const config = { ...loaded, policy: { ...loaded.policy, digest: { ...loaded.policy.digest, dashboard: false } } };
      installAwsMocks(estate.clock, estate.scenario);
      const result = await runLifecycle({
        config,
        log,
        env: ENV,
        paths,
        clock: estate.clock,
        random,
        ...buildStages(estate.deps(1)),
      });
      const c = compositionOf(result.artifacts);
      expect(c.dashboard?.input.run.run_id).toBe(result.run_id);
      expect(c.digest?.footer.board_url).toBeUndefined();
      expect(c.digest?.footer.switch_role_url).toBeUndefined();
      expect(estate.bucket.getJson(stateKeys.dashboardCurrent(INSTANCE))).toMatchObject({
        run: { run_id: result.run_id },
      });
    },
    TIMEOUT_MS,
  );
});

describe("digest.quiet_posts on", () => {
  it(
    "a quiet day posts nothing and the run is COMPLETE with push_status 204",
    async () => {
      const quiet = makeOfflineEstate();
      const quietPaths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
      const loadedQuiet = loadConfig({ paths: quietPaths, env: {}, needs: NEEDS_RUN });
      const quietConfig = {
        ...loadedQuiet,
        policy: { ...loadedQuiet.policy, digest: { ...loadedQuiet.policy.digest, quiet_posts: true } },
      };
      const go = async (index: number) => {
        installAwsMocks(quiet.clock, quiet.scenario);
        return await runLifecycle({
          config: quietConfig,
          log,
          env: ENV,
          paths: quietPaths,
          clock: quiet.clock,
          random,
          ...buildStages(quiet.deps(index)),
        });
      };
      await go(1);
      quiet.clock.advance(DAY_MS);
      const r = await go(2);
      expect(r.state).toBe("COMPLETE");
      // The quiet day skips the notification round: the post record carries no push tally.
      const post = quiet.bucket.getJson(stateKeys.post(INSTANCE, r.run_id)) as { push_status: unknown; push?: unknown };
      expect(post.push_status).toBe(204);
      expect(post.push).toBeUndefined();
    },
    TIMEOUT_MS * 2,
  );
});
