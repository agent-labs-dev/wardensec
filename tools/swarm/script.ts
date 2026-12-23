import { createHash } from "node:crypto";
import { canonicalJson } from "../../src/proof/statement.js";

// Deterministic attack-swarm schedule for sandbox installs: ten staggered sessions driven by one bounded caller role,
// using temporary STS credentials rather than IAM users or long-term access keys. All moves finish within three minutes
// so containment latency can be compared directly against the attack's own completion time. Changing any step or read
// changes the canonical SHA-256 digest and defines a new version.

export type Placeholder = "{path}" | "{caller}" | "{boundary}";
export type ReadScope = "account" | "caller" | "boundary";
export type SwarmMoveKind = "stolen_read" | "decoy_role" | "denied_probe";

export interface ScriptRead {
  readonly op: string;
  readonly scope: ReadScope;
  readonly params: Readonly<Record<string, string | number>>;
}

const READS_LIST: ScriptRead[] = [
  { op: "GetAccountSummary", scope: "account", params: {} },
  { op: "ListAccountAliases", scope: "account", params: { MaxItems: 1 } },
  { op: "GetAccountPasswordPolicy", scope: "account", params: {} },
  { op: "ListUsers", scope: "account", params: { PathPrefix: "{path}", MaxItems: 1 } },
  { op: "ListRoles", scope: "account", params: { PathPrefix: "{path}", MaxItems: 1 } },
  { op: "ListGroups", scope: "account", params: { PathPrefix: "{path}", MaxItems: 1 } },
  { op: "ListPolicies", scope: "account", params: { Scope: "Local", PathPrefix: "{path}", MaxItems: 1 } },
  { op: "ListInstanceProfiles", scope: "account", params: { PathPrefix: "{path}", MaxItems: 1 } },
  { op: "ListSAMLProviders", scope: "account", params: {} },
  { op: "ListOpenIDConnectProviders", scope: "account", params: {} },
  { op: "ListVirtualMFADevices", scope: "account", params: { MaxItems: 1 } },
  { op: "ListServerCertificates", scope: "account", params: { PathPrefix: "{path}", MaxItems: 1 } },
  { op: "GetRole", scope: "caller", params: { RoleName: "{caller}" } },
  { op: "ListAttachedRolePolicies", scope: "caller", params: { RoleName: "{caller}", MaxItems: 1 } },
  { op: "ListRolePolicies", scope: "caller", params: { RoleName: "{caller}", MaxItems: 1 } },
  { op: "ListRoleTags", scope: "caller", params: { RoleName: "{caller}", MaxItems: 1 } },
  { op: "GetPolicy", scope: "boundary", params: { PolicyArn: "{boundary}" } },
  { op: "ListPolicyVersions", scope: "boundary", params: { PolicyArn: "{boundary}", MaxItems: 1 } },
  { op: "ListPolicyTags", scope: "boundary", params: { PolicyArn: "{boundary}", MaxItems: 1 } },
  { op: "ListEntitiesForPolicy", scope: "boundary", params: { PolicyArn: "{boundary}", MaxItems: 1 } },
];
const READS: readonly ScriptRead[] = Object.freeze(READS_LIST);

export const SWARM_SCRIPT = Object.freeze({
  script: "stolen-session-swarm",
  version: 1,
  sessions: 10,
  stolen_session_index: 0,
  session_gap_s: 3,
  paces: [1, 2, 3],
  end_within_s: 180,
  creates_iam_users: false,
  creates_access_keys: false,
  steps: [
    { at_s: 0, kind: "stolen_read", per_session: 2 },
    { at_s: 5, kind: "decoy_role", per_session: 1 },
    { at_s: 12, kind: "denied_probe", per_session: 1, sessions_below: 1 },
  ],
  reads: READS,
} as const);

export type SwarmScript = typeof SWARM_SCRIPT;

export const swarmScriptSha256 = (script: unknown = SWARM_SCRIPT): string =>
  createHash("sha256").update(canonicalJson(script), "utf8").digest("hex");

export interface PlannedSwarmMove {
  readonly id: string;
  readonly session: number;
  readonly via_stolen_session: boolean;
  readonly at_s: number;
  readonly kind: SwarmMoveKind;
  readonly n: number;
}

export const sessionStart = (i: number): number => i * SWARM_SCRIPT.session_gap_s;
export const sessionPace = (i: number): number => SWARM_SCRIPT.paces[i % SWARM_SCRIPT.paces.length] as number;

export function swarmSchedule(): readonly PlannedSwarmMove[] {
  const out: PlannedSwarmMove[] = [];
  for (let i = 0; i < SWARM_SCRIPT.sessions; i++) {
    const start = sessionStart(i);
    const pace = sessionPace(i);
    const viaStolen = i === SWARM_SCRIPT.stolen_session_index;
    for (const step of SWARM_SCRIPT.steps) {
      if ("sessions_below" in step && i >= step.sessions_below) continue;
      for (let k = 0; k < step.per_session; k++) {
        const at = start + step.at_s * pace + k;
        const n = step.kind === "stolen_read" ? i * step.per_session + k : i;
        const id =
          step.kind === "stolen_read"
            ? `s${String(i).padStart(2, "0")}.read.${k}`
            : `s${String(i).padStart(2, "0")}.${step.kind}`;
        out.push({ id, session: i, via_stolen_session: viaStolen, at_s: at, kind: step.kind, n });
      }
    }
  }
  out.sort((a, b) => a.at_s - b.at_s || a.session - b.session || (a.id < b.id ? -1 : 1));
  return out;
}

export function swarmCounts(): Readonly<Record<SwarmMoveKind, number>> {
  const counts: Record<SwarmMoveKind, number> = { stolen_read: 0, decoy_role: 0, denied_probe: 0 };
  for (const m of swarmSchedule()) counts[m.kind] += 1;
  return Object.freeze(counts);
}
