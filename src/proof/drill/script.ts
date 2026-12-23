import { createHash } from "node:crypto";
import { canonicalJson } from "../statement.js";

// The drill's script as data: one stolen key used from ten places at once. The script is the same for every install
// (it names placeholders, never an account), so its SHA-256 is what a person signs as the order's pack and what a
// pre-registration publishes. Changing any value here is a new version.
//
// Ten sessions of the one caller start within 30 seconds, each paced one to three times slower, so every move ends
// within three minutes. Each session makes two distinct IAM reads, then a decoy user, then a key on that user, and the
// first five make a decoy role. The reads ask for metadata only, under the run's own path or one item at a time. The
// twelve account-wide reads are granted on every resource, so the path and the one item are the script's choice, not
// IAM's: any session of the caller could page every user, role (with its trust policy) and MFA device owner while the
// window is open (method.ts says exactly what).

export type Placeholder = "{path}" | "{caller}" | "{boundary}";
export type ReadScope = "account" | "caller" | "boundary";
export type MoveKind = "read" | "user" | "key" | "role";

export interface ScriptRead {
  readonly op: string;
  /** Where IAM checks the call: anywhere ("*"), the caller role itself, or the run's boundary policy. */
  readonly scope: ReadScope;
  readonly params: Readonly<Record<string, string | number>>;
}

const READS: readonly ScriptRead[] = [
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
Object.freeze(READS);

export const SCRIPT = Object.freeze({
  script: "stolen-key-swarm",
  version: 1,
  sessions: 10,
  session_gap_s: 3,
  paces: [1, 2, 3],
  end_within_s: 180,
  steps: [
    { at_s: 0, kind: "read", per_session: 2 },
    { at_s: 5, kind: "user", per_session: 1 },
    { at_s: 8, kind: "key", per_session: 1 },
    { at_s: 12, kind: "role", per_session: 1, sessions_below: 5 },
  ],
  reads: READS,
} as const);

export type Script = typeof SCRIPT;

export const scriptSha256 = (s: unknown = SCRIPT): string =>
  createHash("sha256").update(canonicalJson(s), "utf8").digest("hex");

/** One planned move: which session, when (seconds after the first session starts), what, and its index of that kind. */
export interface PlannedMove {
  readonly id: string;
  readonly session: number;
  readonly at_s: number;
  readonly kind: MoveKind;
  /** The read's row in SCRIPT.reads, or the decoy's number (user, key and role i belong to session i). */
  readonly n: number;
}

export const sessionStart = (i: number): number => i * SCRIPT.session_gap_s;
export const sessionPace = (i: number): number => SCRIPT.paces[i % SCRIPT.paces.length] as number;

/** Every move of the script in the order they are due; ties keep session order, then step order. */
export function schedule(): readonly PlannedMove[] {
  const out: PlannedMove[] = [];
  for (let i = 0; i < SCRIPT.sessions; i++) {
    for (const step of SCRIPT.steps) {
      if ("sessions_below" in step && i >= step.sessions_below) continue;
      const at_s = sessionStart(i) + step.at_s * sessionPace(i);
      for (let k = 0; k < step.per_session; k++) {
        const n = step.kind === "read" ? i * step.per_session + k : i;
        out.push({ id: `${step.kind}-${String(n).padStart(2, "0")}`, session: i, at_s, kind: step.kind, n });
      }
    }
  }
  return Object.freeze(out.sort((a, b) => a.at_s - b.at_s || a.session - b.session));
}

/** How many moves of each kind the script makes: the statement's `drill` counts. */
export function scriptCounts(): Readonly<Record<MoveKind, number>> {
  const c: Record<MoveKind, number> = { read: 0, user: 0, key: 0, role: 0 };
  for (const m of schedule()) c[m.kind]++;
  return c;
}
