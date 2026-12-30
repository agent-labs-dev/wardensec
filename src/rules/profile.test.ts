import { describe, expect, it } from "vitest";
import { fnd, rec } from "../diff/__fixtures__/records.js";
import type { Finding, RuleId } from "../model/index.js";
import { profileKeeps } from "../model/profile.js";
import { baseInput, healthyReceipts, receipt } from "./__fixtures__/estate.js";
import { trailRecord } from "./__fixtures__/V-002.js";
import { revocationEstate } from "./__fixtures__/V-004.js";
import { V002 } from "./core/V-002.js";
import { V004 } from "./core/V-004.js";
import { buildRuleCtx, RuleCtxInput } from "./ctx.js";
import { runEngine } from "./engine.js";
import { RULES, ruleById } from "./index.js";
import { handedOffTo, profileEvaluates, profileEvaluatesCheck } from "./profile.js";
import type { CheckDecl, Rule } from "./types.js";

const rules = ruleById();
function rule(id: string) {
  const r = rules.get(id as RuleId);
  if (r === undefined) throw new Error(id);
  return r;
}

describe("profileEvaluates (run profiles)", () => {
  it("full evaluates everything; log only a rule whose needs it reads and whose modes it keeps", () => {
    expect(profileEvaluates("full", rule("V-014b"))).toBe(true);
    // V-017a declares its checks: as a whole it reads the flow logs, which the log run never does, so the log run is
    // judged check by check (profileEvaluatesCheck, below).
    expect(profileEvaluates("log", rule("V-017a"))).toBe(false);
    expect(profileEvaluates("log", rule("V-020a"))).toBe(true);
    expect(profileEvaluates("log", rule("V-025"))).toBe(true);
    // Posture-only, or needing a kind the log run does not read.
    expect(profileEvaluates("log", rule("V-014b"))).toBe(false);
    expect(profileEvaluates("log", rule("V-019a"))).toBe(false);
    expect(profileEvaluates("log", rule("V-003"))).toBe(false);
  });
});

describe("handedOffTo", () => {
  it("hands a log finding of a log-evaluated rule to the companion; never a posture or a meta finding", () => {
    const r = rec("ec2.instance", "i-1", {}, { region: "us-west-2" });
    const to = handedOffTo(["log"]);
    // Keyed on the check: an identity-event code of V-017a is handed off, a flow-log code is not.
    const v017a = (code: string) => {
      const f = fnd("V-017a", [{ ref: r.eid, fields: ["material"] }], { mode: "log" });
      return { ...f, facts: { ...f.facts, code } };
    };
    expect(to(v017a("LOGIN_PROBE"))).toBe(true);
    expect(to(v017a("PORT_SCAN"))).toBe(false);
    expect(to(fnd("V-014b", [{ ref: r.eid, fields: ["material"] }], { mode: "state" }))).toBe(false);
    expect(to(fnd("V-025", [], { mode: "meta" }))).toBe(false);
    expect(handedOffTo([])(v017a("LOGIN_PROBE"))).toBe(false);
  });
});

// hand-off keyed on (rule_id, check). A rule that declares checks is handed off check by check, so a flow-log check is
// never handed to an hourly run that never reads flow logs, whatever the rule's other checks do. Optional needs never
// decide it; snapshot needs come from the full run's held state.
describe("hand-off by check", () => {
  const TRAIL: CheckDecl = { id: "TRAIL_CHECK", mode: "log", needs: ["ev:identity"] };
  const FLOW: CheckDecl = { id: "FLOW_CHECK", mode: "log", needs: ["ev:identity", "flow.source"] };
  const SENSOR: CheckDecl = { id: "SENSOR_CHECK", mode: "log", needs: ["ev:identity"], optional: ["flow.source"] };
  const STATE: CheckDecl = {
    id: "STATE_CHECK",
    mode: "log",
    needs: ["ev:identity"],
    snapshot_needs: { kinds: ["iam.role"], max_age_hours: 26 },
  };
  const POSTURE: CheckDecl = { id: "POSTURE_CHECK", mode: "state", needs: ["ev:identity"] };
  const base = rule("V-017a");
  const mixed: Rule = {
    ...base,
    mode: ["log", "state"],
    needs: ["ev:identity", "flow.source"],
    checkFact: "check",
    checks: [TRAIL, FLOW, SENSOR, STATE, POSTURE],
  };
  const registry = new Map<RuleId, Rule>([[mixed.id, mixed]]);
  const r = rec("ec2.instance", "i-1", {}, { region: "us-west-2" });
  const finding = (check: string | undefined, mode: Finding["mode"] = "log"): Finding => {
    const f = fnd("V-017a", [{ ref: r.eid, fields: ["material"] }], { mode });
    return check === undefined ? f : { ...f, facts: { ...f.facts, check } };
  };

  it("profileEvaluatesCheck: the log run evaluates a check whose needs it reads, never a flow check", () => {
    expect(profileEvaluatesCheck("log", mixed, TRAIL)).toBe(true);
    expect(profileEvaluatesCheck("log", mixed, FLOW)).toBe(false);
    expect(profileEvaluatesCheck("log", mixed, SENSOR)).toBe(true);
    expect(profileEvaluatesCheck("log", mixed, STATE)).toBe(true);
    expect(profileEvaluatesCheck("log", mixed, POSTURE)).toBe(false);
    for (const c of [TRAIL, FLOW, SENSOR, STATE, POSTURE]) expect(profileEvaluatesCheck("full", mixed, c)).toBe(true);
    // The rule as a whole needs flow logs: rule-level hand-off would hand off none of its checks.
    expect(profileEvaluates("log", mixed)).toBe(false);
  });

  it("flow checks are never handed off; the rule's hourly checks are", () => {
    const to = handedOffTo(["log"], registry);
    expect(to(finding("FLOW_CHECK"))).toBe(false);
    expect(to(finding("TRAIL_CHECK"))).toBe(true);
    // An optional sensor the hourly run lacks never keeps a check from being handed off.
    expect(to(finding("SENSOR_CHECK"))).toBe(true);
    expect(to(finding("STATE_CHECK"))).toBe(true);
    expect(to(finding("POSTURE_CHECK", "state"))).toBe(false);
  });

  it("a finding naming no declared check is never handed off", () => {
    const to = handedOffTo(["log"], registry);
    expect(to(finding(undefined))).toBe(false);
    expect(to(finding("NOT_A_CHECK"))).toBe(false);
  });
});

// ("Hourly after this change"): what the hourly run evaluates, check by check, pinned. A change to this list is a
// change to what is detected within the hour, and is made here on purpose.
describe("the pinned hourly list", () => {
  const HOURLY: Readonly<Record<string, readonly string[] | "whole">> = {
    "V-002": [
      "ev_archive",
      "ev_bucket",
      "ev_bucket_unresolved",
      "ev_cmk",
      "ev_cmk_unresolved",
      "ev_destination",
      "ev_detector",
      "ev_disassociate",
      "ev_eks_logging",
      "ev_filter",
      "ev_ipset",
      "ev_threatintel",
      "ev_trail_insights",
      "ev_trail_selectors",
      "ev_trail_stop",
      "ev_trail_update",
      "trail_logging",
    ],
    // a user or role made between two scans is reported by the next change check (held IAM read, keyed name).
    "V-003": [
      "DEPLOYER_ROLE_PASSED",
      "INSTALL_PRINCIPAL",
      "NEW_ROLE_BY_NON_DEPLOYER",
      "NEW_USER_BY_NON_DEPLOYER",
      "POLICY_DEFAULT_VERSION",
      "POLICY_DEFAULT_VERSION_UNOBSERVED",
      "SERVICE_LINKED_ROLE_CREATED",
      "USER_CHAIN",
      "USER_CHAIN_UNOBSERVED",
    ],
    "V-004": ["burst", "post_revocation", "post_revocation_unobserved"],
    // every V-005 check reads sign-family events and the aggregates only, so the hourly run judges them all.
    "V-005": ["KEY_ENUMERATION", "SIGN_PAIR_NEW", "SIGN_REFUSED_BURST", "SIGN_SPLIT", "SIGN_VOLUME_SPIKE"],
    // V-006's log checks read event families only; its two inventory checks need the full run's key records.
    "V-006": [
      "ALIAS_REPOINTED",
      "KEY_DISABLED_IN_USE",
      "KEY_MATERIAL_IMPORTED",
      "KEY_POLICY_REPLACED",
      "KEY_REPLICATED",
      "SIGN_GRANT_CREATED",
    ],
    "V-008": ["copy_export_event", "exposed_then_reverted", "rds_public_event", "share_event"],
    "V-009": ["trust_event"],
    "V-012": ["event"],
    "V-016": "whole",
    "V-017": ["REGION_SWEEP"],
    "V-017a": [
      "DENIED_IDENTITY_BURST",
      "DENIED_OUT_OF_ORG",
      "INSTANCE_CREDS_OFF_HOST",
      "KNOWN_BAD_CALLER",
      "LOGIN_PROBE",
      "PRINCIPAL_NEW_NETWORK",
      "SHARED_NETWORK_FLEET",
    ],
    "V-020a": "whole",
    // every V-018 check reads event families and the aggregates only, so the hourly run judges them all.
    "V-018": [
      "INSTANCE_SECRET_HARVEST",
      "KMS_DECRYPT_SPIKE",
      "PARAMETER_PATH_DECRYPT",
      "SECRET_BURST",
      "SECRET_READS_REFUSED",
      "SECRET_SWEEP_NEW",
      "STORE_LISTING_NEW",
    ],
    "V-022": ["ROOT_ACTIVITY"],
    "V-025": "whole",
    // every V-026 check reads only compute-family events and the aggregates, so the hourly run judges them all.
    "V-026": [
      "AI_CONTROLS_REMOVED",
      "FLEET_REQUEST_NEW",
      "GPU_LAUNCH_NEW",
      "MAIL_SENDING_NEW",
      "ML_COMPUTE_NEW",
      "MODEL_ACCESS_NEW",
    ],
    // the hourly run reads the full run's pinned counters and judges the current hour's events in memory; it never
    // writes a baseline.
    "V-043": [
      "COMPOSITE",
      "ENUMERATION_BURST",
      "FIRST_PRIVILEGED_USE",
      "NEW_API_FAMILY",
      "NEW_HOUR",
      "NEW_REGION",
      "NEW_UA_CLASS",
      "VOLUME_SPIKE",
    ],
    // V-027: every check but the flow sensor's daily EGRESS_VOLUME; DATA_UNREAD reads the held trail records.
    "V-027": [
      "DATA_UNREAD",
      "DELETE_BURST",
      "ENCRYPTION_REMOVED",
      "LIFECYCLE_EXPIRY",
      "READ_BURST",
      "REPLICATION_OUT",
      "SSE_C_WRITE",
      "VERSIONING_SUSPENDED",
    ],
    // the four hourly eks-audit slices' checks; the classes query's, the node claims' and EC2's stay with the full run
    // (model/profile.ts LOG_PROFILE_KINDS).
    "V-029": [
      "ADMISSION_MANAGER_IMPERSONATED",
      "ANONYMOUS_ALLOWED",
      "AWSAUTH_WRITE",
      "RBAC_WRITE_BY_NON_DEPLOYER",
      "SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER",
      "TOKEN_FOR_SYSTEM_SA",
    ],
    // every V-024 event check hourly, the alarm path and the deployer's direct use included.
    "V-024": [
      "ALERT_CUT_EVENT",
      "ALERT_CUT_FLOOD",
      "DEPLOY_ROLE_DIRECT_USE",
      "SELF_ALARM_PATH_CUT",
      "SUPPRESSION_RULE_ADDED",
    ],
    "V-032": "whole",
    // the distribution and edge-function changes are lookup events; the bucket checks read the full run's state and the
    // object writes need the trail stream.
    "V-037": ["frontend_change"],
    "V-038": ["control_plane"],
    "V-044": ["BAIT_ATTEMPTED", "BAIT_WRITTEN"],
    "V-052": ["INTENT_MARKER"],
    // V-045: every event check hourly; the wholesale state checks run with the full run.
    "V-045": [
      "EMBER_ALTERED",
      "EMBER_INSPECTED",
      "EMBER_KEY_USED",
      "EMBER_KMS_USED",
      "EMBER_PARAMETER_READ",
      "EMBER_ROLE_ASSUMED",
      "EMBER_SECRET_READ",
    ],
  };

  it("every rule and check the log profile evaluates is pinned, and nothing else", () => {
    const actual: Record<string, readonly string[] | "whole"> = {};
    for (const r of RULES) {
      if (r.checks === undefined) {
        if (profileEvaluates("log", r)) actual[r.id] = "whole";
        continue;
      }
      const ids = r.checks.filter((c) => profileEvaluatesCheck("log", r, c)).map((c) => c.id);
      if (ids.length > 0) actual[r.id] = ids.sort();
    }
    expect(actual).toEqual(HOURLY);
  });

  it("the rules the hourly list names declare their checks", () => {
    for (const id of ["V-002", "V-003", "V-004", "V-008", "V-009", "V-012", "V-017a", "V-022"]) {
      expect(rule(id).checks?.length ?? 0, id).toBeGreaterThan(0);
    }
  });

  it("no flow-log check is ever hourly", () => {
    for (const r of RULES) {
      for (const c of r.checks ?? []) {
        if (c.needs.some((n) => n.startsWith("flow."))) expect(profileEvaluatesCheck("log", r, c), c.id).toBe(false);
      }
    }
  });
});

describe("a trail that stops logging is known within the hour", () => {
  it("the hourly run reads the trail's own posture and keeps the stop as a log finding; the daily run as posture", () => {
    const hourlyReceipts = healthyReceipts().map((r) =>
      ["cloudtrail-events", "cloudtrail-posture", "ec2", "guardduty", "eks-audit"].includes(r.collector)
        ? r
        : receipt(r.collector, {
            status: "SKIPPED",
            reason: "ByProfile",
            ...(r.cluster ? { cluster: r.cluster } : {}),
          }),
    );
    const run = (profile: "log" | "full", receipts = healthyReceipts()) =>
      runEngine(
        [V002],
        buildRuleCtx(
          RuleCtxInput.parse(
            baseInput({
              run: { run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN", hub_account: "123456789012", profile },
              evidence: [trailRecord("org-trail", { logging: false })],
              receipts,
            }),
          ),
        ),
        "detect",
      ).findings.filter((f) => f.facts.check === "trail_logging");
    const hourly = run("log", hourlyReceipts);
    expect(hourly.map((f) => f.mode)).toEqual(["log"]);
    expect(hourly.every((f) => profileKeeps("log", f.mode))).toBe(true);
    expect(run("full").map((f) => f.mode)).toEqual(["state"]);
  });
});

describe("an hourly check that needs state reads the newest full run's", () => {
  const LOG_COLLECTORS = ["cloudtrail-events", "cloudtrail-posture", "ec2", "guardduty", "eks-audit"];
  const hourlyReceipts = () =>
    healthyReceipts().map((r) =>
      LOG_COLLECTORS.includes(r.collector)
        ? r
        : receipt(r.collector, {
            status: "SKIPPED",
            reason: "ByProfile",
            ...(r.cluster ? { cluster: r.cluster } : {}),
          }),
    );
  const hourly = (age_hours: number) => {
    const estate = revocationEstate();
    return runEngine(
      [V004],
      buildRuleCtx(
        RuleCtxInput.parse(
          baseInput({
            run: { run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN", hub_account: "123456789012", profile: "log" },
            events: estate.events,
            receipts: hourlyReceipts(),
            held: {
              status: "read",
              run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMP",
              age_hours,
              evidence: estate.evidence,
              receipts: healthyReceipts(),
              regions_by_account: { "123456789012": ["us-east-1"] },
              clusters: [],
            },
          }),
        ),
      ),
      "detect",
    );
  };

  it("V-004 judges a key used after its own revocation against the full run's keys, and says how old they are", () => {
    const out = hourly(3.5);
    const found = out.findings.filter((f) => f.facts.code === "post_revocation");
    expect(found).toHaveLength(2);
    expect(found.every((f) => f.facts.state_age_hours === 3)).toBe(true);
    expect(found.find((f) => f.facts.revocation === "inactive")?.facts.key_status).toBe("Inactive");
    expect(out.rejected).toEqual([]);
    // The daily checks read today's IAM state, which the hourly run never collects: skipped, never guessed.
    expect(out.skipped.map((x) => x.check).sort()).toEqual(["mint", "multi_active", "quarantined"]);
  });

  it("older than 26 hours, the state is not judged: the checks that need it are UNOBSERVED", () => {
    const out = hourly(27);
    expect(out.findings).toEqual([]);
    expect(out.needs.filter((n) => n.held === "stale").map((n) => n.check)).toEqual([
      "burst",
      "post_revocation",
      "post_revocation_unobserved",
    ]);
  });
});
