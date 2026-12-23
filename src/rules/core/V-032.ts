import type { AccountId, EventRecord, Facts, FieldPath, Finding, Region, SourceRef } from "../../model/index.js";
import { EVENT_FAMILIES, fingerprintFor, ruleMajor } from "../../model/index.js";
import { citeEvent, lastCallOf, makeFinding } from "../build.js";
import { isVerifiedTrue, verified } from "../facts/index.js";
import type { Rule, RuleCtx } from "../types.js";

// V-032 Host execution through cloud APIs (row V-032; aws PS-05).
const RULE_ID = "V-032";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws PS-05"];
const MAX_CITATIONS = 25;

export const TITLES = {
  RUN_COMMAND: "Command run on hosts through SSM",
  SHELL_SESSION: "Interactive shell session opened on a host through SSM",
  SSH_KEY_PUSHED: "SSH key pushed to a host through EC2 Instance Connect",
  SERIAL_CONSOLE_KEY: "SSH key pushed to a host's serial console",
  USER_DATA_CHANGED: "Instance user data rewritten",
  SERIAL_CONSOLE_ENABLED: "Serial console access enabled for the account",
} as const;
type Code = keyof typeof TITLES;

const CODE_BY_KEY: Readonly<Record<string, Code>> = {
  "ssm.amazonaws.com|SendCommand": "RUN_COMMAND",
  "ssm.amazonaws.com|StartSession": "SHELL_SESSION",
  "ec2-instance-connect.amazonaws.com|SendSSHPublicKey": "SSH_KEY_PUSHED",
  "ec2-instance-connect.amazonaws.com|SendSerialConsoleSSHPublicKey": "SERIAL_CONSOLE_KEY",
  "ec2.amazonaws.com|EnableSerialConsoleAccess": "SERIAL_CONSOLE_ENABLED",
};

const FIELDS: FieldPath[] = ["event_name", "principal.arn_h", "principal.is_deployer", "request"];

// ModifyInstanceAttribute is host execution only when it carries user data: the console and the CLI write it as
// `userData: {value}`, the `--attribute userData` form as `attribute: "userData"`.
function codeOf(e: EventRecord): Code | null {
  if (e.event_source === "ec2.amazonaws.com" && e.event_name === "ModifyInstanceAttribute") {
    const n = e.request["userData.count"];
    return (typeof n === "number" && n > 0) || e.request.attribute === "userData" ? "USER_DATA_CHANGED" : null;
  }
  return CODE_BY_KEY[`${e.event_source}|${e.event_name}`] ?? null;
}

// A deployer on the signed policy's list at the event's time (run/event-policy.ts sets is_deployer) runs its own
// commands, keys and user data: it is not judged, as in alpha.2.
function judged(e: EventRecord): boolean {
  if (e.error_code !== undefined) return false;
  const p = e.principal;
  return !p.is_deployer && p.type !== "AWSService" && p.slr !== true;
}

// The hosts a call reached, as the request names them: a SendCommand's instance list, else one named instance.
function targets(e: EventRecord): number {
  const n = e.request["instanceIds.count"];
  if (typeof n === "number") return n;
  return typeof e.request.instanceId === "string" || typeof e.request.target === "string" ? 1 : 0;
}

interface Group {
  code: Code;
  account: AccountId;
  region: Region;
  events: EventRecord[];
}

function conditionKeys(code: string, principal: string, account: string, region: string): string[] {
  return [code, `p:${principal}`, `scope:${account}/${region}`];
}

function finding(rule: Rule, ctx: RuleCtx, g: Group): Finding {
  const head = g.events[0] as EventRecord;
  const observed = new Set(g.events.map((e) => signedDeployer(e) ?? "unknown"));
  const outsideFact = ctx.facts.reach.callerOutsideOrgAny(g.events);
  const rootFact = ctx.facts.reach.callerRootAny(g.events);
  const escalatesFact = ctx.facts.reach.callerEscalates(g.events);
  const serialKeyFact = verified("reach", "host_exec_serial_console_key", g.code === "SERIAL_CONSOLE_KEY", {
    source: "cloudtrail.event",
    kind: "event",
    observed_at: head.time,
    refs: [head.tid],
  });
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: "high",
    ceiling: "critical",
    band: rule.band,
    escalate: [
      { when: serialKeyFact, to: "critical" },
      { when: escalatesFact, to: "critical" },
    ],
    externalPrincipal: outsideFact,
    basis: [rootFact],
  });
  const facts: Facts = {
    code: g.code,
    principal_h: head.principal.arn_h,
    principal_type: head.principal.type,
    calls: g.events.length,
    ...lastCallOf(g.events),
    targets: g.events.reduce((n, e) => n + targets(e), 0),
    outside_org: isVerifiedTrue(outsideFact),
    by_root: isVerifiedTrue(rootFact),
    with_mfa: g.events.every((e) => e.principal.mfa),
    deployer_context: observed.size === 1 ? ([...observed][0] ?? "unknown") : "partial",
  };
  return makeFinding(rule, ctx.clock, {
    conditionKeys: conditionKeys(g.code, head.principal.arn_h, g.account, g.region),
    mode: "log",
    title: TITLES[g.code],
    account: g.account,
    region: g.region,
    resources: [{ handle: head.principal.handle, type: "AWS::IAM::Principal", asset_class: "identity" }],
    evidence: g.events
      .slice(0, MAX_CITATIONS)
      .map((e) => citeEvent(e, signedDeployer(e) === undefined ? FIELDS : [...FIELDS, `request.${SIGNED_DEPLOYER}`])),
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: ["T1651"], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
}

export const V032: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Host execution through cloud APIs",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["log"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: ["ev:host_exec"],
  eventWatch: [...EVENT_FAMILIES.host_exec],
  remediation: "R-14",
  fixtures: {
    positive: [
      "fixtures/rules/V-032/pos/commands-sessions-and-keys.json",
      "fixtures/rules/V-032/pos/user-data-and-serial-console.json",
    ],
    negative: [
      "fixtures/rules/V-032/neg/deployer-service-and-denied.json",
      "fixtures/rules/V-032/neg/signed-deployer-pipeline.json",
    ],
    empty: ["fixtures/rules/V-032/empty/events-receipt-failed.json"],
  },
  evaluate(ctx) {
    const groups = new Map<string, Group>();
    const events = [...ctx.events].sort((a, b) =>
      a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : 1,
    );
    for (const e of events) {
      const code = codeOf(e);
      if (code === null || !judged(e)) continue;
      const k = conditionKeys(code, e.principal.arn_h, e.account, e.region).join("|");
      const g = groups.get(k);
      if (g === undefined) groups.set(k, { code, account: e.account, region: e.region, events: [e] });
      else g.events.push(e);
    }
    return [...groups.values()].map((g) => finding(V032, ctx, g));
  },
  fingerprint(f) {
    return fingerprintFor(
      RULE_ID,
      ruleMajor(VERSION),
      conditionKeys(String(f.facts.code), String(f.facts.principal_h), f.account, String(f.region)),
    );
  },
};

import { SIGNED_DEPLOYER, signedDeployer } from "../../model/event.js";
