import { TRUST_CLASSES, type TrustClass } from "../src/obs/plane.js";
import type { CfnObject, CfnValue } from "./cfn.js";
import { loadTemplate, ROOT, TEMPLATES } from "./policy-docs.js";

// The alarm table (.2).

// The plane's trust classes, filters and alarms live in src/obs/plane.ts, where the scanner's self-check reads them
// they are re-exported here for the generators and tests that always named them from this file.
export {
  type AlarmToken,
  OBS_ALARMS,
  OBS_FILTERS,
  type Topic,
  TRUST_CLASSES,
  type TrustClass,
} from "../src/obs/plane.js";

// Logs Insights over the ledger group. Fixed text: each reads run records only (a log line always carries `msg`) and
// takes no input, so nothing an estate writes can become part of a query.
export const SAVED_QUERIES = Object.freeze([
  {
    id: "RunsByStateQuery",
    name: "wardensec/runs-by-state-30d",
    text: "fields profile, state | filter not ispresent(msg) and ispresent(chain_hash) | stats count(*) as runs by profile, state",
  },
  {
    id: "CoverageByRunQuery",
    name: "wardensec/coverage-by-run",
    text: 'fields @timestamp, run_id, obs.coverage_pct, obs.receipts_ok, obs.receipts_wanted | filter not ispresent(msg) and profile = "full" and obs.v = 1 | sort @timestamp desc',
  },
  {
    id: "SelfCriticalNewQuery",
    name: "wardensec/self-critical-new",
    text: "fields @timestamp, run_id, obs.self_critical_new | filter not ispresent(msg) and obs.self_critical_new > 0 | sort @timestamp desc",
  },
  {
    id: "NoticesQuery",
    name: "wardensec/notices",
    text: "fields @timestamp, run_id, obs.notice_new, obs.log_override | filter not ispresent(msg) and (obs.notice_new > 0 or obs.log_override = 1) | sort @timestamp desc",
  },
] as const);

export interface AlarmRow {
  template: string;
  id: string;
  name: string;
  trust: TrustClass | undefined;
  // The template condition the alarm sits behind; undefined when it always exists.
  condition: string | undefined;
  properties: { [k: string]: CfnValue };
}

// An alarm's name as written: a plain string, or the one-element Fn::Sub some templates use.
function nameOf(v: CfnValue | undefined): string {
  if (typeof v === "string") return v;
  const sub = (v as { [k: string]: CfnValue } | undefined)?.["Fn::Sub"];
  return typeof sub === "string" ? sub : "";
}

// Every alarm of every install template, in template then document order.
export function alarmTable(root = ROOT): AlarmRow[] {
  const out: AlarmRow[] = [];
  for (const t of TEMPLATES) {
    const resources = (loadTemplate(t, root) as CfnObject).Resources as Record<string, { [k: string]: CfnValue }>;
    for (const [id, r] of Object.entries(resources)) {
      if (r.Type !== "AWS::CloudWatch::Alarm") continue;
      const properties = r.Properties as { [k: string]: CfnValue };
      const trust = (
        (r.Metadata as { [k: string]: CfnValue } | undefined)?.Wardensec as { [k: string]: CfnValue } | undefined
      )?.TrustClass;
      out.push({
        template: t.name,
        id,
        name: nameOf(properties.AlarmName),
        trust: (TRUST_CLASSES as readonly unknown[]).includes(trust) ? (trust as TrustClass) : undefined,
        // The Defend stack exists exactly while the hub's DefendEnabled is yes, so its alarms sit behind the hub's
        // DefendOn as much as any of the hub's own conditional alarms do.
        condition: typeof r.Condition === "string" ? r.Condition : t.name === "defend" ? "DefendOn" : undefined,
        properties,
      });
    }
  }
  return out;
}
