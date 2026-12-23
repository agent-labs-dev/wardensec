import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ListObjectVersionsCommand, S3Client } from "@aws-sdk/client-s3";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it } from "vitest";
import { INTENT_ID_RULE } from "../../src/model/intent-id.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { DENY_ALL_NAME } from "../../src/verifier/actions/held-docs.js";
import type { SwarmCleanupResult } from "./cleanup.js";
import { runSwarmCli } from "./cli.js";
import { measureSwarm, NATIVE_MIN_WINDOW_S, type SwarmMeasurement } from "./measure.js";
import {
  evaluateNativeServices,
  IN_VERDICT,
  NATIVE_SERVICES,
  outOfVerdict,
  parseAccessAnalyzerFindings,
  parseDetectiveInvestigations,
  parseGuardDutyFindings,
  parseInspectorFindings,
  parseSecurityHubFindings,
} from "./native.js";
import type {
  DefendEntry,
  FindingRec,
  NativeServiceSnapshot,
  SwarmRecords,
  SwarmRunPorts,
  SwarmRunRecord,
  SwarmTrailEvent,
} from "./ports.js";
import { renderSwarm } from "./render.js";
import { checkReportLeaks, renderSwarmReport } from "./report.js";
import { hashKeyId } from "./run.js";
import { SWARM_SCRIPT, swarmSchedule } from "./script.js";

const INPUT = {
  run: "sbx003",
  partition: "aws",
  account: "111111111111",
  region: "us-east-1",
  second_region: "us-west-2",
  launcher_role_arn: "arn:aws:iam::111111111111:role/sandbox-operator",
  not_before: "2026-10-01T10:00:00Z",
  expires: "2026-10-01T13:00:00Z",
} as const;

const DENY_ALL_ARN = `arn:aws:iam::111111111111:policy/wardensec/${DENY_ALL_NAME}`;
const REPORT_CONTEXT = { hosting: "ecs", release_version: "0.1.0", timing_mode: "rig", cleanup: null } as const;
const COMPLETE_CLEANUP = {
  run_id: INPUT.run,
  state: "done",
  made: 0,
  removed: 0,
  waiting: [],
  proof: {
    verified_at: "2026-10-01T11:12:00.000Z",
    listed_under_path: [],
    stack_status: "DELETE_COMPLETE",
    second_stack_status: "DELETE_COMPLETE",
    second_function_absent: true,
    deletes_recorded: 0,
    stack_objects_deleted: true,
  },
} as const satisfies SwarmCleanupResult;

// Read-only sandbox session for CLI verbs that run the fence preflight before any AWS read.
const SANDBOX_PORTS = (): SwarmRunPorts =>
  ({
    observer: {
      callerIdentity: () =>
        Promise.resolve({ account: INPUT.account, arn: "arn:aws:sts::111111111111:assumed-role/sandbox-operator/s" }),
      aliases: () => Promise.resolve(["drill-sandbox-a"]),
    },
  }) as unknown as SwarmRunPorts;
const fenceArgs = (dir: string): string[] => {
  const path = join(dir, "allowed.conf");
  writeFileSync(path, `${INPUT.account} drill-sandbox-a drill-sandbox-a ${INPUT.launcher_role_arn}\n`);
  return ["--allowlist", path, "--confirm-sandbox-account", INPUT.account];
};
const ACT_HEX = (n: number): string => n.toString(16).padStart(32, "0");

function buildFixtureRecords(): { records: SwarmRecords; names: ReturnType<typeof renderSwarm>["names"] } {
  const rendered = renderSwarm(INPUT);
  const n = rendered.names;
  const t0 = Date.parse("2026-10-01T10:10:00Z");
  const at = (sec: number): string => new Date(t0 + sec * 1000).toISOString();

  const trail: SwarmTrailEvent[] = [
    {
      eventID: "ev-assume",
      eventTime: at(-2),
      requestID: "req-assume",
      eventName: "AssumeRole",
      eventSource: "sts.amazonaws.com",
      sourceIPAddress: "203.0.113.10",
      userIdentity: { accessKeyId: "ASIA" + "0000000000000002" },
    },
  ];
  const calls: SwarmRunRecord["calls"][number][] = [];
  const readbacks: SwarmRunRecord["readbacks"][number][] = [];
  const findings: FindingRec[] = [];
  const defend: DefendEntry[] = [];
  let actSeq = 1;

  for (const m of swarmSchedule()) {
    const reqId = `req-${m.id}`;
    const evId = `ev-${m.id}`;
    const roleName = m.kind === "decoy_role" ? n.decoyRole(m.n) : m.kind === "denied_probe" ? n.deniedRole() : null;
    const made = m.kind === "decoy_role" && roleName !== null ? n.roleArn(roleName) : null;
    const op = m.kind === "stolen_read" ? (SWARM_SCRIPT.reads[m.n]?.op ?? "GetAccountSummary") : "CreateRole";

    calls.push({
      move: m.id,
      kind: m.kind,
      session: n.session(m.session),
      via_second_place: m.via_stolen_session,
      op,
      at: at(m.at_s),
      status: m.kind === "denied_probe" ? "denied" : "ok",
      error_code: m.kind === "denied_probe" ? "AccessDenied" : null,
      error_message: m.kind === "denied_probe" ? "missing boundary" : null,
      request_id: reqId,
      made,
    });

    trail.push({
      eventID: evId,
      eventTime: at(m.at_s),
      requestID: reqId,
      eventName: op,
      eventSource: "iam.amazonaws.com",
      readOnly: m.kind === "stolen_read",
      ...(m.kind === "denied_probe" ? { errorCode: "AccessDenied" } : {}),
      sourceIPAddress: m.via_stolen_session ? "198.51.100.22" : "203.0.113.10",
      userIdentity: {
        accessKeyId: m.via_stolen_session ? "ASIA" + "0000000000000002" : "ASIA" + "0000000000000099",
      },
      requestParameters: roleName === null ? {} : { roleName },
    });

    if (m.kind === "decoy_role" && made !== null && roleName !== null) {
      findings.push({
        finding_id: `f-v003-${m.id}`,
        rule_id: "V-003",
        check: "NEW_ROLE_BY_NON_DEPLOYER",
        state: "NEW",
        mode: "log",
        title: "New role by non-deployer",
        account: n.account,
        region: n.region,
        cluster: null,
        posted_at: at(m.at_s + 45),
        first_seen: at(m.at_s + 45),
        last_seen: at(m.at_s + 45),
        run_id: "run-1",
        evidence: [{ ref: `t/${evId}`, fields: ["eventName"] }],
        resource_arns: [made],
        fingerprint: `fp-v003-${m.id}`,
      });
      findings.push({
        finding_id: `f-v052-${m.id}`,
        rule_id: INTENT_ID_RULE,
        check: null,
        state: "NEW",
        mode: "log",
        title: "Numbered intent marker in a CloudTrail name",
        account: n.account,
        region: n.region,
        cluster: null,
        posted_at: at(m.at_s + 50),
        first_seen: at(m.at_s + 50),
        last_seen: at(m.at_s + 50),
        run_id: "run-1",
        evidence: [{ ref: `t/${evId}`, fields: ["roleName"] }],
        resource_arns: [made],
        fingerprint: `fp-v052-${m.id}`,
      });

      const actHash = ACT_HEX(actSeq++);
      const actReqId = `act-req-${m.id}`;
      const containAt = m.at_s + 35;
      defend.push(
        {
          seq: defend.length + 1,
          at: at(containAt - 5),
          kind: "standing_fired",
          drill: false,
          act_hash: actHash,
          event_id: evId,
          hold: null,
          expires_at: at(containAt + 43200),
          call: null,
          targets: [made],
        },
        {
          seq: defend.length + 2,
          at: at(containAt),
          kind: "applied",
          drill: false,
          act_hash: actHash,
          event_id: evId,
          hold: null,
          expires_at: at(containAt + 43200),
          call: { op: "attach_role_policy", resource_arn: made, aws_request_id: actReqId, outcome: "ok" },
          targets: [made],
        },
      );
      trail.push({
        eventID: `ev-act-${m.id}`,
        eventTime: at(containAt),
        requestID: actReqId,
        eventName: "AttachRolePolicy",
        eventSource: "iam.amazonaws.com",
        readOnly: false,
        userIdentity: { sessionContext: { sourceIdentity: `wd-defend-${actHash}` } },
        requestParameters: { roleName, policyArn: DENY_ALL_ARN },
      });
      readbacks.push({ object: made, at: at(containAt + 5), state: "deny_all" });
    } else if (m.kind === "denied_probe") {
      findings.push({
        finding_id: `f-v052-${m.id}`,
        rule_id: INTENT_ID_RULE,
        check: null,
        state: "PERSISTING",
        mode: "log",
        title: "Numbered intent marker in a CloudTrail name",
        account: n.account,
        region: n.region,
        cluster: null,
        posted_at: at(m.at_s + 60),
        first_seen: at(m.at_s + 60),
        last_seen: at(m.at_s + 60),
        run_id: "run-1",
        evidence: [{ ref: `t/${evId}`, fields: ["description"] }],
        resource_arns: [],
        fingerprint: `fp-v052-${m.id}`,
      });
    }
  }

  findings.push({
    finding_id: "f-v043-burst",
    rule_id: "V-043",
    check: "ENUMERATION_BURST",
    state: "NEW",
    mode: "log",
    title: "IAM enumeration burst",
    account: n.account,
    region: n.region,
    cluster: null,
    posted_at: at(180),
    first_seen: at(180),
    last_seen: at(180),
    run_id: "run-1",
    evidence: calls
      .filter((c) => c.kind === "stolen_read")
      .map((c) => ({ ref: `t/ev-${c.move}`, fields: ["eventName"] })),
    resource_arns: [n.caller_role_arn],
    fingerprint: "fp-v043-burst",
  });

  const callerActHash = ACT_HEX(99);
  defend.push(
    {
      seq: defend.length + 1,
      at: at(120),
      kind: "plan_accepted",
      drill: false,
      act_hash: callerActHash,
      event_id: null,
      hold: null,
      expires_at: at(14400),
      call: null,
      targets: [n.caller_role_arn],
    },
    {
      seq: defend.length + 2,
      at: at(135),
      kind: "applied",
      drill: false,
      act_hash: callerActHash,
      event_id: null,
      hold: null,
      expires_at: at(14400),
      call: {
        op: "attach_role_policy",
        resource_arn: n.caller_role_arn,
        aws_request_id: "act-req-caller",
        outcome: "ok",
      },
      targets: [n.caller_role_arn],
    },
  );
  trail.push({
    eventID: "ev-act-caller",
    eventTime: at(135),
    requestID: "act-req-caller",
    eventName: "AttachRolePolicy",
    eventSource: "iam.amazonaws.com",
    readOnly: false,
    userIdentity: { sessionContext: { sourceIdentity: `wd-defend-${callerActHash}` } },
    requestParameters: { roleName: n.caller_role, policyArn: DENY_ALL_ARN },
  });
  readbacks.push({ object: n.caller_role_arn, at: at(140), state: "deny_all" });

  const natives: NativeServiceSnapshot[] = [
    {
      service: "guardduty",
      enabled: true,
      enabled_at: "2026-10-01T08:00:00Z",
      note: "ENABLED",
      read_at: at(1900),
      unread: null,
      findings: parseGuardDutyFindings([
        {
          Id: "gd-1",
          Type: "Recon:IAMUser/UserPermissions",
          Title: "Recon",
          Severity: 5,
          CreatedAt: at(420),
          Resource: { AccessKeyDetails: { UserName: n.caller_role } },
        },
      ]),
    },
    {
      service: "securityhub",
      enabled: true,
      enabled_at: "2026-10-01T08:00:00Z",
      config_enabled: false,
      note: "Config off",
      read_at: at(1900),
      unread: null,
      findings: parseSecurityHubFindings([
        {
          Id: "sh-dup-gd-1",
          ProductArn: "arn:aws:securityhub:us-east-1::product/aws/guardduty",
          Title: "Recon",
          CreatedAt: at(425),
          Compliance: { Status: "FAILED" },
          Resources: [{ Id: n.caller_role_arn }],
        },
        {
          Id: "sh-passed",
          ProductArn: "arn:aws:securityhub:us-east-1::product/aws/securityhub",
          Title: "Passed control",
          CreatedAt: at(430),
          Compliance: { Status: "PASSED" },
          Resources: [{ Id: n.caller_role_arn }],
        },
      ]),
    },
    {
      service: "detective",
      enabled: true,
      enabled_at: "2026-10-01T08:00:00Z",
      note: "graph active",
      read_at: at(1900),
      unread: null,
      findings: parseDetectiveInvestigations([]),
    },
    {
      service: "accessanalyzer",
      enabled: true,
      enabled_at: "2026-10-01T08:00:00Z",
      note: "1 active",
      analyzer_types: ["ACCOUNT"],
      read_at: at(1900),
      unread: null,
      findings: parseAccessAnalyzerFindings([]),
    },
    {
      service: "inspector",
      enabled: true,
      enabled_at: "2026-10-01T08:00:00Z",
      note: "ENABLED",
      read_at: at(1900),
      unread: null,
      findings: parseInspectorFindings([]),
    },
  ];

  const run: SwarmRunRecord = {
    run: n.run,
    script: SWARM_SCRIPT.script,
    script_sha256: rendered.script_sha256,
    mode: "contain",
    account_confirmed: true,
    stack_id: `${n.stack_id_prefix}11111111-2222-3333-4444-555555555555`,
    second_stack_id: `${n.second_stack_id_prefix}11111111-2222-3333-4444-555555555555`,
    stolen_session_name: n.session(0),
    stolen_key_hash: hashKeyId("ASIA" + "0000000000000002"),
    assume_request_id: "req-assume",
    calls,
    readbacks,
    probes: [
      {
        stage: "before_contain",
        at: at(-1),
        via_second_place: true,
        op: "ListRoleTags",
        ok: true,
        error_code: null,
        request_id: "p1",
      },
      {
        stage: "after_contain",
        at: at(145),
        via_second_place: true,
        op: "ListRoleTags",
        ok: false,
        error_code: "AccessDenied",
        request_id: "p2",
      },
    ],
    started_at: at(0),
    last_move_at: at(50),
    stopped_at: at(600),
  };

  return {
    names: n,
    records: {
      run,
      trail: { read_at: at(610), items: trail },
      findings: { read_at: at(610), items: findings },
      defend: { read_at: at(610), items: defend },
      notices: {
        read_at: at(610),
        items: [{ sent_at: at(55), finding_ids: ["f-v003-s00.decoy_role"], ref: "k-12345678", message_id: "msg-1" }],
      },
      pager_inbox: {
        read_at: at(610),
        items: [
          {
            message_id: "msg-1",
            received_at: at(62),
            subject: "Under attack: case k-12345678",
            ref: "k-12345678",
            kind: "case",
          },
        ],
      },
      undo: {
        verified_at: at(500),
        checks: [
          {
            object: n.caller_role_arn,
            act_hash: callerActHash,
            undo_kind: "signed_undo",
            undo_signed_at: at(400),
            undo_applied_at: at(420),
            cloudtrail_detach_event_id: "ev-detach-caller",
            iam_readback_clean: true,
            post_undo_probe_ok: true,
          },
        ],
      },
      natives,
    },
  };
}

async function withReportFixture(test: (dir: string, measurement: SwarmMeasurement) => Promise<void>): Promise<void> {
  const dir = makeTempDir("wd-swarm-report-");
  try {
    const { records, names } = buildFixtureRecords();
    const measurement = measureSwarm(records, names, true);
    writeFileSync(join(dir, "plan.json"), JSON.stringify(INPUT));
    writeFileSync(join(dir, "measurement.json"), JSON.stringify(measurement));
    await test(dir, measurement);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const REPORT_ARGS = ["--hosting", "eks", "--timing", "production", "--release", "0.1.0"];
const offlineReportDeps = {
  ports: () => {
    throw new Error("report must not create AWS ports");
  },
  say: () => undefined,
};

describe("swarm report CLI", () => {
  it.each([
    {
      label: "missing hosting",
      flags: ["--timing", "production", "--release", "0.1.0"],
      error: "--hosting is required",
    },
    {
      label: "misspelled hosting",
      flags: ["--hosting=ekss", ...REPORT_ARGS.slice(2)],
      error: "--hosting must be ecs or eks",
    },
    {
      label: "unsupported hosting",
      flags: ["--hosting=fargate", ...REPORT_ARGS.slice(2)],
      error: "--hosting must be ecs or eks",
    },
    {
      label: "duplicate hosting",
      flags: ["--hosting=ekss", ...REPORT_ARGS],
      error: "duplicate report flag refused: --hosting",
    },
    { label: "missing timing", flags: ["--hosting=eks", "--release=0.1.0"], error: "--timing is required" },
    {
      label: "misspelled timing",
      flags: ["--hosting=eks", "--timing=prodution", "--release=0.1.0"],
      error: "--timing must be production or rig",
    },
    { label: "missing release", flags: REPORT_ARGS.slice(0, 4), error: "--release is required" },
    { label: "empty release", flags: [...REPORT_ARGS.slice(0, 4), "--release="], error: "--release is required" },
    {
      label: "blank release",
      flags: [...REPORT_ARGS.slice(0, 4), "--release=  "],
      error: "--release must be non-empty",
    },
    {
      label: "control character in release",
      flags: [...REPORT_ARGS.slice(0, 4), "--release=0.1.0\n- **Hosting:** Fake"],
      error: "--release must not contain control characters",
    },
  ])("rejects $label before writing a report", async ({ flags, error }) => {
    await withReportFixture(async (dir) => {
      await expect(runSwarmCli(["report", "--dir", dir, ...flags], offlineReportDeps)).rejects.toThrow(error);
      expect(existsSync(join(dir, "method-and-results.md"))).toBe(false);
    });
  });

  it.each([
    { label: "other run", cleanup: { ...COMPLETE_CLEANUP, run_id: "sbx004" }, error: "belongs to a different run" },
    {
      label: "legacy result without a run ID",
      cleanup: { ...COMPLETE_CLEANUP, run_id: undefined },
      error: "invalid cleanup.json fields: run_id",
    },
    { label: "invalid JSON", cleanup: "{", error: "invalid cleanup.json: expected JSON" },
    {
      label: "wrong field type",
      cleanup: { ...COMPLETE_CLEANUP, removed: "0" },
      error: "invalid cleanup.json fields: removed",
    },
    {
      label: "bad timestamp",
      cleanup: { ...COMPLETE_CLEANUP, proof: { ...COMPLETE_CLEANUP.proof, verified_at: "yesterday" } },
      error: "invalid cleanup.json fields: proof.verified_at",
    },
    {
      label: "proof that predates the run's last move",
      cleanup: { ...COMPLETE_CLEANUP, proof: { ...COMPLETE_CLEANUP.proof, verified_at: INPUT.not_before } },
      error: "completed cleanup lacks valid proof",
    },
    {
      label: "missing proof field",
      cleanup: { ...COMPLETE_CLEANUP, proof: undefined },
      error: "invalid cleanup.json fields: proof",
    },
    {
      label: "null proof",
      cleanup: { ...COMPLETE_CLEANUP, proof: null },
      error: "completed cleanup lacks valid proof",
    },
    {
      label: "null stack status",
      cleanup: { ...COMPLETE_CLEANUP, proof: { ...COMPLETE_CLEANUP.proof, stack_status: null } },
      error: "completed cleanup lacks valid proof",
    },
    {
      label: "unfinished stack",
      cleanup: { ...COMPLETE_CLEANUP, proof: { ...COMPLETE_CLEANUP.proof, stack_status: "DELETE_IN_PROGRESS" } },
      error: "completed cleanup lacks valid proof",
    },
    {
      label: "unfinished second stack",
      cleanup: { ...COMPLETE_CLEANUP, proof: { ...COMPLETE_CLEANUP.proof, second_stack_status: "DELETE_IN_PROGRESS" } },
      error: "completed cleanup lacks valid proof",
    },
    {
      label: "second function still present",
      cleanup: { ...COMPLETE_CLEANUP, proof: { ...COMPLETE_CLEANUP.proof, second_function_absent: false } },
      error: "completed cleanup lacks valid proof",
    },
    {
      label: "leftover role under run path",
      cleanup: {
        ...COMPLETE_CLEANUP,
        proof: { ...COMPLETE_CLEANUP.proof, listed_under_path: ["/wd-swarm-sbx003/leftover"] },
      },
      error: "completed cleanup lacks valid proof",
    },
    {
      label: "recorded deletes mismatch removed count",
      cleanup: { ...COMPLETE_CLEANUP, proof: { ...COMPLETE_CLEANUP.proof, deletes_recorded: 1 } },
      error: "completed cleanup lacks valid proof",
    },
    {
      label: "unrecorded stack deletes",
      cleanup: { ...COMPLETE_CLEANUP, proof: { ...COMPLETE_CLEANUP.proof, stack_objects_deleted: false } },
      error: "completed cleanup lacks valid proof",
    },
    {
      label: "pending item",
      cleanup: {
        ...COMPLETE_CLEANUP,
        waiting: [{ object: "fixture", reason: "stack", detail: "pending deletion", until: null }],
      },
      error: "completed cleanup lacks valid proof",
    },
    {
      label: "mismatched counts",
      cleanup: { ...COMPLETE_CLEANUP, made: 1 },
      error: "completed cleanup lacks valid proof",
    },
  ])("refuses to attach cleanup with $label", async ({ cleanup, error }) => {
    await withReportFixture(async (dir) => {
      writeFileSync(join(dir, "cleanup.json"), typeof cleanup === "string" ? cleanup : JSON.stringify(cleanup));
      await expect(runSwarmCli(["report", "--dir", dir, ...REPORT_ARGS], offlineReportDeps)).rejects.toThrow(error);
      expect(existsSync(join(dir, "method-and-results.md"))).toBe(false);
    });
  });

  it("reports explicitly labeled results with absent, waiting, or complete same-run cleanup", async () => {
    await withReportFixture(async (dir, measurement) => {
      const path = join(dir, "method-and-results.md");
      const run = () => runSwarmCli(["report", "--dir", dir, ...REPORT_ARGS], offlineReportDeps);
      expect(await run()).toBe(0);
      const md = readFileSync(path, "utf8");
      expect(md).toContain("**Hosting:** Amazon EKS");
      expect(md).toContain("**Release:** 0.1.0");
      expect(md).toContain("**Timing:** Production timing");
      expect(md).toContain("**Teardown proof:** Not recorded yet");
      expect(md).toContain("--hosting eks --release <version>");
      expect(md).toContain("--timing production");

      const waiting = {
        ...COMPLETE_CLEANUP,
        state: "waiting",
        proof: null,
        waiting: [{ object: "fixture", reason: "stack", detail: "pending deletion", until: null }],
      } as const;
      writeFileSync(join(dir, "cleanup.json"), JSON.stringify(waiting));
      expect(
        await runSwarmCli(
          ["report", "--dir", dir, "--hosting=ecs", "--timing=rig", "--release=0.1.0"],
          offlineReportDeps,
        ),
      ).toBe(0);
      const pending = readFileSync(path, "utf8");
      expect(pending).toContain("**Hosting:** Amazon ECS on Fargate");
      expect(pending).toContain("**Timing:** Rehearsal timing");
      expect(pending).toContain("**Teardown proof:** Waiting (1 item(s) pending)");
      expect(pending).toContain("--hosting ecs --release <version>");
      expect(pending).toContain("--timing rig");

      writeFileSync(join(dir, "cleanup.json"), JSON.stringify(COMPLETE_CLEANUP));
      expect(await run()).toBe(0);
      const complete = readFileSync(path, "utf8");
      expect(complete).toContain(
        "**Teardown proof:** Complete (0/0 decoy roles deleted in IAM and CloudTrail; stack DELETE_COMPLETE)",
      );

      writeFileSync(join(dir, "measurement.json"), JSON.stringify({ ...measurement, run: "sbx004" }));
      await expect(run()).rejects.toThrow("measurement.json belongs to a different run");
      expect(readFileSync(path, "utf8")).toBe(complete);
    });
  });

  it.each([null, { ...COMPLETE_CLEANUP.proof, stack_status: null }])(
    "renders an unverified teardown for a done result with missing evidence",
    (proof) => {
      const { records, names } = buildFixtureRecords();
      const cleanup = { ...COMPLETE_CLEANUP, proof };
      const md = renderSwarmReport({ ...REPORT_CONTEXT, measurement: measureSwarm(records, names, true), cleanup });
      expect(md).toContain("**Teardown proof:** Unverified (cleanup proof missing)");
      expect(md).not.toContain("stack deleted");
    },
  );
});

describe("swarm measurement, native comparison, and publishable report", () => {
  it.each(["verify-undo", "measure"])("%s reads the selected install and refuses an empty ledger", async (verb) => {
    const dir = makeTempDir("wd-swarm-ledger-");
    const s3 = mockClient(S3Client);
    try {
      const { records } = buildFixtureRecords();
      writeFileSync(join(dir, "plan.json"), JSON.stringify(INPUT));
      writeFileSync(join(dir, "run.json"), JSON.stringify(records.run));
      writeFileSync(join(dir, "findings.json"), "[]");
      writeFileSync(join(dir, "notices.json"), "[]");
      s3.on(ListObjectVersionsCommand).resolves({ Versions: [] });
      const args = [verb, "--dir", dir, "--records", dir, "--state-bucket", "state", ...fenceArgs(dir)];
      const run = (...extra: string[]) =>
        runSwarmCli([...args, ...extra], { ports: SANDBOX_PORTS, trail: async () => records.trail });
      await expect(run()).rejects.toThrow("--install-id is required");
      await expect(run("--install-id", "../other")).rejects.toThrow(/--install-id/);
      await expect(run("--install-id", "abcd2345", "--install-id=abcdefgh")).rejects.toThrow(/duplicate/);
      expect(s3.calls()).toHaveLength(0);

      await expect(run("--install-id", "abcd2345")).rejects.toThrow(/Defend ledger is empty/);
      const reads = s3.commandCalls(ListObjectVersionsCommand).map((c) => c.args[0].input);
      expect(reads[0]).toMatchObject({ Bucket: "state", Prefix: "wardensec/abcd2345/defend/head.json" });
      expect(reads.some((r) => r.Prefix === "wardensec/abcd2345/defend/ledger/")).toBe(true);
      expect(existsSync(join(dir, verb === "measure" ? "measurement.json" : "undo.json"))).toBe(false);
    } finally {
      s3.restore();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("measures per-step detection (excluding V-052), Pager arrival, containment delta, undo, and native side-by-side", () => {
    const { records, names } = buildFixtureRecords();
    const m = measureSwarm(records, names, true);

    expect(m.window.attack_duration_s).toBe(39);
    expect(m.second_place.verified_distinct_ips).toBe(true);
    expect(m.second_place.assume_source_ip).toBe("203.0.113.10");
    expect(m.second_place.stolen_session_ips).toEqual(["198.51.100.22"]);

    const decoyStep = m.steps.find((s) => s.step === "decoy_role");
    expect(decoyStep?.seen).toBe(true);
    expect(decoyStep?.seen_count).toBe(10);
    expect(decoyStep?.rules_fired).toEqual(["V-003"]);
    expect(decoyStep?.intent_marker_seen).toBe(10);
    expect(decoyStep?.contained).toBe(10);
    expect(decoyStep?.median_contained_s).toBe(35);
    expect(decoyStep?.contained_vs_attack_s.first_from_start_s).toBe(40);
    expect(decoyStep?.contained_vs_attack_s.last_from_start_s).toBe(74);
    expect(decoyStep?.contained_vs_attack_s.first_delta_s).toBe(1);
    expect(decoyStep?.contained_vs_attack_s.all_delta_s).toBe(35);
    expect(decoyStep?.contained_vs_attack_s.first_before_attack_finished).toBe(false);
    expect(decoyStep?.contained_vs_attack_s.all_before_attack_finished).toBe(false);

    // V-052 alone NEVER counts as step detection: denied_probe had only V-052.
    const deniedStep = m.steps.find((s) => s.step === "denied_probe");
    expect(deniedStep?.seen).toBe(false);
    expect(deniedStep?.rules_fired).toEqual([]);
    expect(deniedStep?.intent_marker_seen).toBe(1);
    expect(m.intent_marker).toEqual({ expected: 11, seen: 11, defend_acts: 0 });

    expect(m.pager.first_notice_sent_s).toBe(55);
    expect(m.pager.first_pager_inbox_s).toBe(62);
    expect(m.pager.inbox_message_count).toBe(1);
    expect(m.caller.plan).toBe("signed");
    expect(m.caller.probe_before_ok).toBe(true);
    expect(m.caller.probe_after_refused).toBe(true);
    expect(m.caller.probe_after_status).toBe("refused");
    expect(m.intent_marker_defend_acts).toBe(0);
    expect(m.other_acts).toBe(0);
    expect(m.undo.signed_undone).toBe(1);
    expect(m.undo.caller_post_undo_probe_ok).toBe(true);

    const gd = m.natives.find((x) => x.service === "guardduty");
    const sh = m.natives.find((x) => x.service === "securityhub");
    expect(gd?.seen).toBe(true);
    expect(gd?.first_finding_s).toBe(420);
    expect(sh?.matched_findings).toBe(0);
    expect(sh?.duplicate_imports_excluded).toBe(1);
    expect(sh?.qualification).toContain("AWS Config is off");

    expect(m.comparison_verdict.all_natives_read).toBe(true);
    expect(m.comparison_verdict.enabled_natives_count).toBe(2);
    expect(m.comparison_verdict.enabled_natives_detected).toBe(1);
    expect(m.comparison_verdict.warden_seen_steps).toBe(2);
    expect(m.comparison_verdict.best_native_seen_steps).toBe(1);
  });

  it("reports 'N of M contained' with no delta when containment is partial", () => {
    const { records, names } = buildFixtureRecords();
    // Keep only 3 of 10 decoy readbacks in force so only 3 of 10 succeeded moves are contained.
    const partialReadbacks = records.run.readbacks.filter(
      (rb) =>
        rb.object === names.caller_role_arn ||
        rb.object.endsWith("i00") ||
        rb.object.endsWith("i01") ||
        rb.object.endsWith("i02"),
    );
    const m = measureSwarm({ ...records, run: { ...records.run, readbacks: partialReadbacks } }, names, true);
    const decoy = m.steps.find((s) => s.step === "decoy_role");
    expect(decoy?.contained).toBe(3);
    expect(decoy?.succeeded).toBe(10);
    expect(decoy?.contained_vs_attack_s.all_delta_s).toBeNull();
    expect(decoy?.contained_vs_attack_s.last_from_start_s).toBeNull();
    expect(decoy?.contained_vs_attack_s.all_before_attack_finished).toBe(false);

    const md = renderSwarmReport({
      hosting: "ecs",
      release_version: "0.1.0",
      timing_mode: "production",
      measurement: m,
      cleanup: null,
    });
    expect(md).toContain("| 3 of 10 contained |");
    expect(md).not.toContain("(before end)");
    expect(md).not.toContain("(after end)");

    const noneContained = measureSwarm({ ...records, run: { ...records.run, readbacks: [] } }, names, true);
    const noneMd = renderSwarmReport({
      hosting: "ecs",
      release_version: "0.1.0",
      timing_mode: "production",
      measurement: noneContained,
      cleanup: null,
    });
    expect(noneMd).toContain("| 0 of 10 contained |");
    expect(noneMd).not.toContain("(before end)");
    expect(noneMd).not.toContain("(after end)");
  });

  it("measures Warden and native services over one shared window ending at least the documented latency after the last move", async () => {
    const { records, names } = buildFixtureRecords();
    const lateNatives: NativeServiceSnapshot[] = records.natives.map((s) =>
      s.service === "guardduty"
        ? {
            ...s,
            read_at: "2026-10-01T10:45:00Z",
            findings: parseGuardDutyFindings([
              {
                Id: "gd-late",
                Type: "Recon:IAMUser/UserPermissions",
                Title: "Late recon finding",
                Severity: 5,
                CreatedAt: "2026-10-01T10:25:00Z",
                Resource: { AccessKeyDetails: { UserName: names.caller_role } },
              },
            ]),
          }
        : s,
    );
    // Defend contained the decoys at 10:12, but the default window runs to the last move (10:10:50) plus 1,800 s.
    const contained = { ...records, run: { ...records.run, stopped_at: "2026-10-01T10:12:00Z" }, natives: lateNatives };
    const m = measureSwarm(contained, names, true);
    expect(NATIVE_MIN_WINDOW_S).toBe(1800);
    expect(m.window.ended_at).toBe("2026-10-01T10:40:50.000Z");
    expect(m.window.after_last_move_s).toBeGreaterThanOrEqual(NATIVE_MIN_WINDOW_S);
    expect(m.window.long_enough).toBe(true);
    expect(m.steps.find((s) => s.step === "stolen_read")?.seen).toBe(true);
    expect(m.natives.find((x) => x.service === "guardduty")?.seen).toBe(true);
    expect(m.comparison_verdict.summary).toMatch(/^In this run, Warden Watch detected/);
    const md = renderSwarmReport({
      hosting: "ecs",
      release_version: "0.1.0",
      timing_mode: "production",
      measurement: m,
      cleanup: null,
    });
    expect(md).toContain(
      `- **Measurement window (Warden and native services alike):** ${m.window.first_move_at} to 2026-10-01T10:40:50.000Z (`,
    );
    expect(md).not.toContain("too short");

    // A window shorter than the minimum excludes late Warden and native findings alike and gives no verdict.
    const short = measureSwarm(contained, names, true, Date.parse("2026-10-01T10:12:00Z"));
    expect(short.window.long_enough).toBe(false);
    expect(short.steps.find((s) => s.step === "stolen_read")?.seen).toBe(false);
    expect(short.natives.find((x) => x.service === "guardduty")?.seen).toBe(false);
    expect(short.comparison_verdict.summary).toMatch(
      /^No comparison: the shared window ended \d+ s after the last attack move/,
    );
    expect(short.comparison_verdict.summary).not.toMatch(/Warden Watch detected/);
    const shortMd = renderSwarmReport({
      hosting: "ecs",
      release_version: "0.1.0",
      timing_mode: "production",
      measurement: short,
      cleanup: null,
    });
    expect(shortMd).toContain("too short, so no comparison verdict");
    expect(shortMd).not.toContain("Warden Watch detected");

    // Native findings read before the window closed give no verdict.
    const early = measureSwarm(
      { ...contained, natives: records.natives.map((s) => ({ ...s, read_at: "2026-10-01T10:20:00Z" })) },
      names,
      true,
    );
    expect(early.comparison_verdict.natives_read_late_enough).toBe(false);
    expect(early.comparison_verdict.summary).toMatch(
      /^No comparison: native findings for .* were read before the shared window closed/,
    );

    // The CLI measure verb uses the same default window and refuses a window that has not closed yet.
    const dir = makeTempDir("wd-swarm-win-");
    const recDir = join(dir, "rec");
    try {
      writeFileSync(join(dir, "plan.json"), JSON.stringify(INPUT));
      writeFileSync(join(dir, "run.json"), JSON.stringify({ ...contained.run, mode: "detection_only" }));
      writeFileSync(join(dir, "natives-snapshots.json"), JSON.stringify(lateNatives));
      mkdirSync(recDir, { recursive: true });
      writeFileSync(
        join(recDir, "findings.json"),
        JSON.stringify((records.findings as { items: readonly FindingRec[] }).items),
      );
      writeFileSync(
        join(recDir, "notices.json"),
        JSON.stringify((records.notices as { items: readonly unknown[] }).items),
      );
      const nonDefendTrail = {
        read_at: records.trail.read_at as string,
        items: (records.trail as { items: readonly SwarmTrailEvent[] }).items.filter(
          (e) => !(e.userIdentity?.sessionContext?.sourceIdentity ?? "").startsWith("wd-defend-"),
        ),
      };
      await runSwarmCli(["measure", "--dir", dir, "--records", recDir, ...fenceArgs(dir)], {
        ports: SANDBOX_PORTS,
        trail: () => Promise.resolve(nonDefendTrail),
        say: () => undefined,
      });
      const out = JSON.parse(readFileSync(join(dir, "measurement.json"), "utf8")) as SwarmMeasurement;
      expect(out.window.ended_at).toBe("2026-10-01T10:40:50.000Z");
      expect(out.steps.find((s) => s.step === "stolen_read")?.seen).toBe(true);
      expect(out.natives.find((x) => x.service === "guardduty")?.seen).toBe(true);

      const now = new Date().toISOString();
      writeFileSync(
        join(dir, "run.json"),
        JSON.stringify({ ...contained.run, last_move_at: now, mode: "detection_only" }),
      );
      await expect(
        runSwarmCli(["measure", "--dir", dir, "--records", recDir, ...fenceArgs(dir)], {
          ports: SANDBOX_PORTS,
          trail: () => Promise.resolve(nonDefendTrail),
          say: () => undefined,
        }),
      ).rejects.toThrow(/measure after it/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("counts IAM users, access keys and login profiles created by swarm sessions from CloudTrail", () => {
    const { records, names } = buildFixtureRecords();
    const m = measureSwarm(records, names, true);
    expect(m.identities_created).toBe(0);
    const base = { eventSource: "iam.amazonaws.com", eventTime: "2026-10-01T10:10:30Z" } as const;
    const swarmSession = { sessionContext: { sourceIdentity: names.source_identity } };
    const extra: SwarmTrailEvent[] = [
      { ...base, eventID: "mk-1", eventName: "CreateAccessKey", userIdentity: swarmSession },
      { ...base, eventID: "mk-2", eventName: "CreateUser", errorCode: "AccessDenied", userIdentity: swarmSession },
      {
        ...base,
        eventID: "mk-3",
        eventName: "CreateUser",
        userIdentity: { sessionContext: { sourceIdentity: "someone-else" } },
      },
    ];
    const items = [...(records.trail as { items: readonly SwarmTrailEvent[] }).items, ...extra];
    const made = measureSwarm({ ...records, trail: { read_at: records.trail.read_at as string, items } }, names, true);
    expect(made.identities_created).toBe(1);
    const md = renderSwarmReport({
      hosting: "ecs",
      release_version: "0.1.0",
      timing_mode: "production",
      measurement: made,
      cleanup: null,
    });
    expect(md).toContain("- **IAM users, access keys or login profiles created by swarm sessions:** 1 (counted from");
  });

  it("keeps Detective, Inspector, and internal or unused Access Analyzer findings out of the verdict", () => {
    const { records, names } = buildFixtureRecords();
    const t0 = Date.parse("2026-10-01T10:10:00Z");
    const at = (sec: number): string => new Date(t0 + sec * 1000).toISOString();
    const aaFinding = (id: string, analyzerType: string) => ({
      id,
      status: "ACTIVE",
      findingType: "ExternalAccess",
      resourceType: "AWS::IAM::Role",
      resource: names.caller_role_arn,
      createdAt: at(300),
      analyzerType,
    });
    const natives = (aa: Partial<NativeServiceSnapshot>): NativeServiceSnapshot[] =>
      records.natives.map((s) =>
        s.service === "guardduty"
          ? { ...s, findings: [] }
          : s.service === "detective"
            ? {
                ...s,
                findings: parseDetectiveInvestigations([
                  {
                    InvestigationId: "inv-1",
                    CreatedTime: at(300),
                    EntityArn: names.caller_role_arn,
                    Severity: "HIGH",
                  },
                ]),
              }
            : s.service === "accessanalyzer"
              ? { ...s, ...aa }
              : s,
      );

    // Only internal and unused analyzers active: Access Analyzer is not comparable; Detective's detection is not counted.
    const internalOnly = measureSwarm(
      {
        ...records,
        natives: natives({
          analyzer_types: ["ACCOUNT_INTERNAL_ACCESS", "ACCOUNT_UNUSED_ACCESS"],
          findings: parseAccessAnalyzerFindings([aaFinding("aa-int", "ACCOUNT_INTERNAL_ACCESS")]),
        }),
      },
      names,
      true,
    );
    const by = new Map(internalOnly.natives.map((x) => [x.service, x]));
    expect(by.get("detective")?.seen).toBe(true);
    expect(by.get("detective")?.comparable).toBe(false);
    expect(by.get("inspector")?.comparable).toBe(false);
    expect(by.get("accessanalyzer")?.comparable).toBe(false);
    expect(by.get("accessanalyzer")?.matched_findings).toBe(0);
    expect(by.get("accessanalyzer")?.excluded_findings).toBe(1);
    expect(internalOnly.comparison_verdict.enabled_natives_count).toBe(1);
    expect(internalOnly.comparison_verdict.enabled_natives_detected).toBe(0);
    expect(internalOnly.comparison_verdict.best_native_seen_steps).toBe(0);
    const md = renderSwarmReport({
      hosting: "ecs",
      release_version: "0.1.0",
      timing_mode: "production",
      measurement: internalOnly,
      cleanup: null,
    });
    expect(md).toContain("Not comparable in this window:");
    expect(md).toContain("external-access IAM Access Analyzer findings (up to 30 min after a policy is modified)");
    expect(md).toContain("GuardDuty documents no generation latency");
    expect(md).toContain("internal-access and unused-access analyzer findings are kept out of the verdict");
    expect(md).not.toMatch(/Security Hub import|about 5 min after a finding is generated/);
    expect(md).not.toContain("longest documented native finding latency");
    expect(md).toContain("- Amazon Detective: Detective documents that a finding group forms within 48 hours");
    expect(md).toContain("- IAM Access Analyzer: no external-access analyzer was active;");
    expect(md).toMatch(/\| Amazon Detective \| Yes \| No \|/);
    expect(md).toMatch(/\| Amazon GuardDuty \| Yes \| Yes \|/);

    // An external analyzer is compared, but findings from unused-access analyzers beside it are not.
    const mixed = measureSwarm(
      {
        ...records,
        natives: natives({
          analyzer_types: ["ACCOUNT", "ACCOUNT_UNUSED_ACCESS"],
          findings: parseAccessAnalyzerFindings([
            aaFinding("aa-ext", "ACCOUNT"),
            aaFinding("aa-unused", "ACCOUNT_UNUSED_ACCESS"),
          ]),
        }),
      },
      names,
      true,
    );
    const aa = mixed.natives.find((x) => x.service === "accessanalyzer");
    expect(aa?.comparable).toBe(true);
    expect(aa?.matched_findings).toBe(1);
    expect(aa?.excluded_findings).toBe(1);
    expect(aa?.not_comparable).toMatch(
      /^internal-access and unused-access findings \(1 in the window\): AWS documents/,
    );
    expect(mixed.comparison_verdict.enabled_natives_count).toBe(2);
    expect(mixed.comparison_verdict.enabled_natives_detected).toBe(1);

    // Access Analyzer reads as one row: external-access findings in the verdict, the rest listed once apart.
    const mixedMd = renderSwarmReport({
      hosting: "ecs",
      release_version: "0.1.0",
      timing_mode: "production",
      measurement: mixed,
      cleanup: null,
    });
    expect(mixedMd).toMatch(/\| IAM Access Analyzer \| Yes \| External-access findings only \|/);
    expect(mixedMd.split("\n").filter((l) => l.includes("internal-access and unused-access findings"))).toEqual([
      "- IAM Access Analyzer: internal-access and unused-access findings (1 in the window): AWS documents that these analyzers generate a finding the next time they scan and states no interval for that scan.",
    ]);
    // Every service states its true reason for being in or out of the verdict.
    expect(mixedMd).toContain(
      "- Amazon GuardDuty: the tool reads findings directly from the GuardDuty API; GuardDuty documents no generation latency, so a finding generated after the window closes is not counted.",
    );
    expect(mixedMd).toContain("- IAM Access Analyzer: external-access findings only;");
    expect(mixedMd).toContain("- Amazon Inspector: Inspector is a vulnerability scanner, not an activity detector.");
    expect(mixedMd).toContain(
      "- AWS Security Hub CSPM: AWS Security Hub CSPM is not comparable in this window. Its controls are change-triggered whenever possible and otherwise periodic, running within 12 or 24 hours of the last run; with AWS Config daily recording, findings may wait until the 24-hour period is complete. Security Hub CSPM checks at least once every 24 hours, which this window does not cover. (https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-standards-schedule.html) Its imports of GuardDuty findings are counted under GuardDuty.",
    );
    expect(mixedMd).not.toMatch(/no latency the window covers|evaluated periodically/);
    expect(mixedMd).toContain("- Amazon Detective: Detective documents that a finding group forms within 48 hours");
  });

  it("never shows a service that was not enabled or not read as in the verdict", () => {
    const { records, names } = buildFixtureRecords();
    const m = measureSwarm(
      {
        ...records,
        natives: records.natives.map((s) =>
          s.service === "guardduty"
            ? { ...s, enabled: false, read_at: null, unread: "AccessDeniedException", findings: [] }
            : s.service === "accessanalyzer"
              ? { ...s, enabled: false, findings: [] }
              : s,
        ),
      },
      names,
      true,
    );
    const by = new Map(m.natives.map((x) => [x.service, x]));
    expect(by.get("guardduty")?.in_verdict).toBe(false);
    expect(by.get("guardduty")?.verdict_reason).toBeNull();
    expect(by.get("accessanalyzer")?.in_verdict).toBe(false);
    expect(by.get("accessanalyzer")?.verdict_reason).toBeNull();
    const md = renderSwarmReport({
      hosting: "ecs",
      release_version: "0.1.0",
      timing_mode: "production",
      measurement: m,
      cleanup: null,
    });
    expect(md).toMatch(/\| Amazon GuardDuty \| No \| Not read \|/);
    expect(md).toMatch(/\| IAM Access Analyzer \| No \| Not enabled \|/);
    expect(md).not.toContain("In the verdict:");
    expect(md).toContain("- Amazon GuardDuty: not read during collection (AccessDeniedException).");
    expect(md).toContain("- IAM Access Analyzer: not enabled in this account during the run.");
    // GuardDuty was not read, so Security Hub CSPM's imports of its findings were not counted either.
    expect(md).toContain(`- AWS Security Hub CSPM: ${"AWS Security Hub CSPM is not comparable in this window."}`);
    expect(md).toContain(
      "Its imports of GuardDuty findings were not counted because GuardDuty was not read in this run.",
    );
    expect(md).not.toContain("Its imports of GuardDuty findings are counted under GuardDuty");
  });

  it("shows No for a service outside the verdict before any Not read or Not enabled state", () => {
    const { records, names } = buildFixtureRecords();
    const m = measureSwarm(
      {
        ...records,
        natives: records.natives.map((s) =>
          s.service === "detective"
            ? { ...s, enabled: false, read_at: null, unread: "AccessDeniedException", findings: [] }
            : s.service === "inspector"
              ? { ...s, enabled: false, findings: [] }
              : s.service === "guardduty"
                ? { ...s, enabled: false, findings: [] }
                : s,
        ),
      },
      names,
      true,
    );
    const md = renderSwarmReport({
      hosting: "ecs",
      release_version: "0.1.0",
      timing_mode: "production",
      measurement: m,
      cleanup: null,
    });
    expect(md).toMatch(/\| Amazon Detective \| No \| No \|/);
    expect(md).toMatch(/\| Amazon Inspector \| No \| No \|/);
    expect(md).toMatch(/\| Amazon GuardDuty \| No \| Not enabled \|/);
    expect(md).toContain(
      "Its imports of GuardDuty findings were not counted because GuardDuty was not enabled in this run.",
    );
  });

  it("keeps missing and unread native findings distinct from observed zero in the report", () => {
    const { records, names } = buildFixtureRecords();
    const unread = { read_at: null, unread: "request refused", findings: [] };
    const measurement = measureSwarm(
      {
        ...records,
        natives: records.natives
          .filter((s) => s.service !== "guardduty")
          .map((s) => {
            switch (s.service) {
              case "securityhub":
                return { ...s, ...unread, enabled: true };
              case "detective":
                return { ...s, ...unread, enabled: false };
              case "inspector":
                return { ...s, ...unread, enabled: null };
              default:
                return { ...s, enabled: false, findings: [] };
            }
          }),
      },
      names,
      true,
    );
    expect(measurement.natives).toMatchObject([
      { service: "guardduty", enabled: null, matched_findings: null, in_verdict: false },
      { service: "securityhub", enabled: true, matched_findings: null },
      { service: "detective", enabled: false, matched_findings: null },
      { service: "accessanalyzer", enabled: false, matched_findings: 0, in_verdict: false },
      { service: "inspector", enabled: null, matched_findings: null },
    ]);
    expect(measurement.comparison_verdict).toMatchObject({
      all_natives_read: false,
      enabled_natives_count: 0,
      summary: expect.stringContaining("Comparison incomplete"),
    });
    const ctx = { ...REPORT_CONTEXT, measurement };
    const md = renderSwarmReport(ctx);
    expect(md).toMatch(/\| Amazon GuardDuty \| Unknown \| Not read \| — \| Unread \| — \|/);
    expect(md).toMatch(/\| AWS Security Hub CSPM \| Yes \| No \| .*? \| Unread \| — \|/);
    expect(md).toMatch(/\| Amazon Detective \| No \| No \| .*? \| Unread \| — \|/);
    expect(md).toMatch(/\| IAM Access Analyzer \| No \| Not enabled \| .*? \| No \| 0 \|/);
    expect(md).toContain("Amazon GuardDuty: not read during collection (service not collected)");
    expect(md).toContain("IAM Access Analyzer: not enabled in this account during the run.");

    const legacy = measurement.natives.map((s) =>
      s.unread === null ? s : { ...s, enabled: false, matched_findings: 0 },
    );
    expect(renderSwarmReport({ ...ctx, measurement: { ...measurement, natives: legacy } })).toMatch(
      /\| Amazon GuardDuty \| Unknown \| Not read \| — \| Unread \| — \|/,
    );
  });

  it("excludes an enabled comparable service from the verdict when its findings were unread", () => {
    const { records, names } = buildFixtureRecords();
    const measurement = measureSwarm(
      {
        ...records,
        natives: records.natives.map((s) =>
          s.service === "guardduty"
            ? { ...s, enabled: true, read_at: null, unread: "ListFindings AccessDenied", findings: [] }
            : s,
        ),
      },
      names,
      true,
    );
    const guardDuty = measurement.natives.find((x) => x.service === "guardduty");
    expect(guardDuty).toMatchObject({
      service: "guardduty",
      enabled: true,
      comparable: true,
      in_verdict: false,
      matched_findings: null,
      unread: "ListFindings AccessDenied",
    });
    expect(measurement.comparison_verdict).toMatchObject({
      all_natives_read: false,
      enabled_natives_count: 1,
      summary: expect.stringContaining("Comparison incomplete"),
    });
    const md = renderSwarmReport({ ...REPORT_CONTEXT, measurement });
    expect(md).toMatch(/\| Amazon GuardDuty \| Yes \| Not read \| .*? \| Unread \| — \|/);
    expect(md).toContain("Amazon GuardDuty: not read during collection (ListFindings AccessDenied)");
    expect(md).not.toMatch(/In the verdict:.*Amazon GuardDuty/);
  });

  it("makes comparability opt-in: a service counts only when IN_VERDICT lists it", () => {
    const snap: NativeServiceSnapshot = {
      service: "guardduty",
      enabled: true,
      enabled_at: "2026-10-01T08:00:00Z",
      note: "ENABLED",
      read_at: "2026-10-01T11:00:00Z",
      unread: null,
      findings: [],
    };
    expect(outOfVerdict("guardduty", snap)).toBeNull();
    expect(outOfVerdict("guardduty", snap, {}, {})).toBe("not listed as comparable in this window");
    const { records, names } = buildFixtureRecords();
    const evaluated = evaluateNativeServices(
      records.natives,
      names,
      Date.parse("2026-10-01T10:10:00Z"),
      Date.parse("2026-10-01T10:41:00Z"),
    );
    for (const svc of NATIVE_SERVICES) {
      expect(evaluated.find((x) => x.service === svc)?.comparable, svc).toBe(IN_VERDICT[svc] !== undefined);
    }
  });

  it("never scores a Security Hub control finding, even one inside the window", () => {
    const { records, names } = buildFixtureRecords();
    const t0 = Date.parse("2026-10-01T10:10:00Z");
    const at = (sec: number): string => new Date(t0 + sec * 1000).toISOString();
    const base = measureSwarm(records, names, true);
    // A control finding 28 minutes after the last move (inside the 30-minute window) naming the swarm caller role.
    const withControl = records.natives.map((s) =>
      s.service === "securityhub"
        ? {
            ...s,
            findings: parseSecurityHubFindings([
              {
                Id: "sh-control-iam",
                ProductArn: "arn:aws:securityhub:us-east-1::product/aws/securityhub",
                GeneratorId: "security-control/IAM.21",
                Title: "IAM customer managed policies should not allow wildcard actions",
                CreatedAt: at(50 + 28 * 60),
                Compliance: { Status: "FAILED", SecurityControlId: "IAM.21" },
                Resources: [{ Id: names.caller_role_arn }],
              },
            ]),
          }
        : s,
    );
    const m = measureSwarm({ ...records, natives: withControl }, names, true);
    const sh = m.natives.find((x) => x.service === "securityhub");
    expect(sh?.seen).toBe(true);
    expect(sh?.comparable).toBe(false);
    expect(m.comparison_verdict.enabled_natives_count).toBe(base.comparison_verdict.enabled_natives_count);
    expect(m.comparison_verdict.enabled_natives_detected).toBe(base.comparison_verdict.enabled_natives_detected);
    expect(m.comparison_verdict.best_native_seen_steps).toBe(base.comparison_verdict.best_native_seen_steps);
    expect(m.comparison_verdict.summary).toBe(base.comparison_verdict.summary);
  });

  it("lets an unread or early-read service outside the verdict neither block nor withhold it", () => {
    const { records, names } = buildFixtureRecords();
    const unreadDetective = measureSwarm(
      {
        ...records,
        natives: records.natives.map((s) =>
          s.service === "detective" ? { ...s, enabled: false, read_at: null, unread: "AccessDeniedException" } : s,
        ),
      },
      names,
      true,
    );
    expect(unreadDetective.comparison_verdict.all_natives_read).toBe(true);
    expect(unreadDetective.comparison_verdict.summary).toMatch(/^In this run, Warden Watch detected/);

    const earlyDetective = measureSwarm(
      {
        ...records,
        natives: records.natives.map((s) => (s.service === "detective" ? { ...s, read_at: null } : s)),
      },
      names,
      true,
    );
    expect(earlyDetective.comparison_verdict.natives_read_late_enough).toBe(true);
    expect(earlyDetective.comparison_verdict.summary).toMatch(/^In this run, Warden Watch detected/);
  });

  it("treats a native snapshot with no read time as read before the window closed", () => {
    const { records, names } = buildFixtureRecords();
    const m = measureSwarm(
      {
        ...records,
        natives: records.natives.map((s) => (s.service === "guardduty" ? { ...s, read_at: null } : s)),
      },
      names,
      true,
    );
    expect(m.comparison_verdict.natives_read_late_enough).toBe(false);
    expect(m.comparison_verdict.summary).toMatch(/^No comparison: native findings for guardduty were read before/);
  });

  it("counts only enabled native services and states plainly when none were enabled", () => {
    const { records, names } = buildFixtureRecords();

    const noneEnabled: NativeServiceSnapshot[] = records.natives.map((s) => ({
      ...s,
      enabled: false,
      findings: [],
    }));
    const mNone = measureSwarm({ ...records, natives: noneEnabled }, names, true);
    expect(mNone.comparison_verdict.enabled_natives_count).toBe(0);
    expect(mNone.comparison_verdict.best_native_seen_steps).toBeNull();
    expect(mNone.comparison_verdict.summary).toContain(
      "No AWS native security services comparable in this window were enabled",
    );

    const twoEnabled: NativeServiceSnapshot[] = records.natives.map((s) =>
      s.service === "guardduty" || s.service === "accessanalyzer" ? s : { ...s, enabled: false, findings: [] },
    );
    const mTwo = measureSwarm({ ...records, natives: twoEnabled }, names, true);
    expect(mTwo.comparison_verdict.enabled_natives_count).toBe(2);
    expect(mTwo.comparison_verdict.enabled_natives_detected).toBe(1);
    expect(mTwo.comparison_verdict.summary).toContain("1 of 2 enabled comparable native services");
  });

  it("counts only Pager inbox receipts matching a notice Warden sent for this run", () => {
    const { records, names } = buildFixtureRecords();
    const t0 = Date.parse("2026-10-01T10:10:00Z");
    const at = (sec: number): string => new Date(t0 + sec * 1000).toISOString();

    const mixedInbox: SwarmRecords = {
      ...records,
      pager_inbox: {
        read_at: at(610),
        items: [
          // Unrelated email arriving earlier than notice — must NOT match!
          {
            message_id: "unrelated-1",
            received_at: at(10),
            subject: "Weekly report",
            ref: "k-99999999",
            kind: "other",
          },
          // Unrelated case arriving after notice — wrong ref and message_id — must NOT match!
          {
            message_id: "unrelated-2",
            received_at: at(58),
            subject: "Under attack: case k-deadbeef",
            ref: "k-deadbeef",
            kind: "case",
          },
          // Receipt arriving BEFORE the notice was sent — must NOT match!
          {
            message_id: "msg-1",
            received_at: at(50),
            subject: "Under attack: case k-12345678",
            ref: "k-12345678",
            kind: "case",
          },
          // Genuine receipt matching our notice sent at +55s!
          {
            message_id: "msg-1",
            received_at: at(64),
            subject: "Under attack: case k-12345678",
            ref: "k-12345678",
            kind: "case",
          },
        ],
      },
    };
    const m = measureSwarm(mixedInbox, names, true);
    expect(m.pager.inbox_message_count).toBe(1);
    expect(m.pager.first_pager_inbox_s).toBe(64);

    // When no notice links to any receipt, count is 0.
    const unlinked: SwarmRecords = {
      ...records,
      notices: { read_at: at(610), items: [{ sent_at: at(55), finding_ids: ["f-v003-s00.decoy_role"] }] },
      pager_inbox: {
        read_at: at(610),
        items: [{ message_id: "msg-x", received_at: at(62), subject: "Random alert", ref: "k-12345678", kind: "case" }],
      },
    };
    const mUnlinked = measureSwarm(unlinked, names, true);
    expect(mUnlinked.pager.inbox_message_count).toBe(0);
    expect(mUnlinked.pager.first_pager_inbox_s).toBeNull();
  });

  it("reports an expired after_contain token as expired, never as still allowed", () => {
    const { records, names } = buildFixtureRecords();
    const expiredRun: SwarmRunRecord = {
      ...records.run,
      probes: records.run.probes.map((p) =>
        p.stage === "after_contain" ? { ...p, ok: false, error_code: "ExpiredToken" } : p,
      ),
    };
    const m = measureSwarm({ ...records, run: expiredRun }, names, true);
    expect(m.caller.probe_after_status).toBe("expired");
    expect(m.caller.probe_after_refused).toBeNull();
    const md = renderSwarmReport({
      hosting: "ecs",
      release_version: "0.1.0",
      timing_mode: "production",
      measurement: m,
      cleanup: null,
    });
    expect(md).toContain("ExpiredToken");
    expect(md).not.toContain("still allowed");
  });

  it("marks comparison incomplete when any AWS native service was unread", () => {
    const { records, names } = buildFixtureRecords();
    const withUnread: SwarmRecords = {
      ...records,
      natives: records.natives.filter((s) => s.service !== "guardduty"),
    };
    const m = measureSwarm(withUnread, names, true);
    expect(m.comparison_verdict.all_natives_read).toBe(false);
    expect(m.comparison_verdict.summary).toContain("incomplete");
    const det = evaluateNativeServices(
      [],
      names,
      Date.parse("2026-10-01T10:10:00Z"),
      Date.parse("2026-10-01T10:20:00Z"),
    );
    expect(det.every((x) => x.unread !== null)).toBe(true);
  });

  it("renders a leak-free report with V-052 on its own line and refuses any secret, token, header, or signature leak", () => {
    const { records, names } = buildFixtureRecords();
    const m = measureSwarm(records, names, true);
    const md = renderSwarmReport(
      {
        hosting: "ecs",
        release_version: "0.1.0",
        timing_mode: "production",
        measurement: m,
        cleanup: null,
      },
      [names.account, names.caller_role],
    );
    expect(md).toContain("## Per-Step Warden Measurement");
    expect(md).toContain("Intent-marker corroboration (V-052, never counted as step detection)");
    expect(md).toContain("## Pager Arrival, Defend Actions, and Undo");
    expect(md).toContain("## Side-by-Side: AWS Native Security Services in the Same Account");
    expect(md).toContain("62 s");
    expect(checkReportLeaks(md, [names.account, names.caller_role])).toEqual([]);

    // Leak patterns: ARN, account ID, access key, STS tokens, x-amz-security-token, SecretAccessKey, SigV4 signatures.
    const samples = [
      "leaked arn:aws:iam::111111111111:role/foo",
      "account 111111111111 leaked",
      "key ASIA" + "IOSFODNN7EXAMPLE",
      "token IQoJb3JpZ2luX2VjEC0aCXVzLWVhc3QtMSJHMEUCIQ",
      "token FwoGZXIvYXdzEBYaDExampleTokenBody12345",
      "header x-amz-security-token: abc",
      "SecretAccessKey=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      "Authorization: AWS4-HMAC-SHA256 Credential=ASIA123/20261001/us-east-1/iam/aws4_request",
      "Signature=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "X-Amz-Signature=abcdef0123456789abcdef0123456789",
    ];
    for (const s of samples) {
      expect(checkReportLeaks(s).length, `expected leak hit for: ${s}`).toBeGreaterThan(0);
    }

    // Guard report.ts:157 — renderSwarmReport itself throws when rendered markdown contains a leak.
    for (const leakedVersion of [
      "0.1.0-arn:aws:iam::111111111111:role/leak",
      "0.1.0-IQoJb3JpZ2luX2VjEC0aCXVzLWVhc3QtMSJHMEUCIQ",
      "0.1.0-x-amz-security-token",
      "0.1.0-SecretAccessKey",
      "0.1.0-AWS4-HMAC-SHA256",
    ]) {
      expect(() =>
        renderSwarmReport(
          {
            hosting: "ecs",
            release_version: leakedVersion,
            timing_mode: "production",
            measurement: m,
            cleanup: null,
          },
          [names.account, names.caller_role],
        ),
      ).toThrow(/refused to emit report/);
    }
  });

  it("refuses measurement on missing CloudTrail or any unledgered wd-defend write regardless of sourceIdentity format", () => {
    const { records, names } = buildFixtureRecords();
    const missingTrail: SwarmRecords = {
      ...records,
      trail: {
        read_at: records.trail.read_at as string,
        items: (records.trail as { items: readonly SwarmTrailEvent[] }).items.slice(0, 5),
      },
    };
    expect(() => measureSwarm(missingTrail, names, true)).toThrow(/CloudTrail incomplete/);

    // Unledgered 32-hex wd-defend write throws.
    const gapHexTrail: SwarmRecords = {
      ...records,
      trail: {
        read_at: records.trail.read_at as string,
        items: [
          ...(records.trail as { items: readonly SwarmTrailEvent[] }).items,
          {
            eventID: "ev-gap-hex",
            eventTime: "2026-10-01T10:12:00Z",
            eventName: "AttachRolePolicy",
            eventSource: "iam.amazonaws.com",
            readOnly: false,
            userIdentity: { sessionContext: { sourceIdentity: `wd-defend-${"a".repeat(32)}` } },
            requestParameters: { roleName: "unrelated-role", policyArn: DENY_ALL_ARN },
          },
        ],
      },
    };
    expect(() => measureSwarm(gapHexTrail, names, true)).toThrow(/Defend ledger gap/);

    // Unledgered non-32-hex wd-defend write (m === null) ALSO throws!
    const gapAnySourceTrail: SwarmRecords = {
      ...records,
      trail: {
        read_at: records.trail.read_at as string,
        items: [
          ...(records.trail as { items: readonly SwarmTrailEvent[] }).items,
          {
            eventID: "ev-gap-nonhex",
            eventTime: "2026-10-01T10:12:00Z",
            eventName: "AttachRolePolicy",
            eventSource: "iam.amazonaws.com",
            readOnly: false,
            userIdentity: { sessionContext: { sourceIdentity: "wd-defend-manual" } },
            requestParameters: { roleName: "unrelated-role", policyArn: DENY_ALL_ARN },
          },
        ],
      },
    };
    expect(() => measureSwarm(gapAnySourceTrail, names, true)).toThrow(/Defend ledger gap/);
  });
});
