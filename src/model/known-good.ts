import { globMatch } from "../graph/glob.js";
import { OPEN_STATES } from "./finding-counts.js";
import type { AccountId, EventRecord, EvidenceRecord, Finding, FindingId } from "./index.js";

export interface KnownGoodCandidate {
  readonly account: AccountId;
  readonly rule_id: "V-009" | "V-023" | "V-027";
  readonly fid: FindingId;
}

export interface KnownGoodCoverage {
  readonly regions_by_account?: Readonly<Record<string, readonly string[]>>;
}

const ACCOUNT_RE = /^[0-9]{12}$/;
const ECR_PULL_ACTIONS = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"] as const;

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

const asArray = (v: unknown): readonly unknown[] => (Array.isArray(v) ? v : v === undefined ? [] : [v]);

function stringList(v: unknown): string[] {
  return asArray(v).filter((x): x is string => typeof x === "string");
}

function allowsEcrPull(st: Record<string, unknown>): boolean {
  if (st.Effect !== "Allow" || st.NotPrincipal !== undefined) return false;
  const hit = (patterns: readonly string[]) =>
    ECR_PULL_ACTIONS.some((a) =>
      patterns.some((p) => globMatch(p, a, { mode: "plain", caseInsensitive: true }) === true),
    );
  if (st.NotAction !== undefined) {
    const notActions = stringList(st.NotAction);
    return !ECR_PULL_ACTIONS.every((a) =>
      notActions.some((p) => globMatch(p, a, { mode: "plain", caseInsensitive: true }) === true),
    );
  }
  return hit(stringList(st.Action));
}

function awsPrincipals(
  doc: unknown,
  matchStatement?: (st: Record<string, unknown>) => boolean,
): readonly Record<string, unknown>[] {
  if (!isRecord(doc)) return [];
  const out: Record<string, unknown>[] = [];
  for (const st of asArray(doc.Statement)) {
    if (!isRecord(st) || st.Effect !== "Allow") continue;
    if (matchStatement !== undefined && !matchStatement(st)) continue;
    const principal = st.Principal;
    if (!isRecord(principal)) continue;
    for (const entry of asArray(principal.AWS)) {
      if (isRecord(entry)) out.push(entry);
    }
  }
  return out;
}

function ownAccountsOf(
  evidence: ReadonlyMap<string, EvidenceRecord> | undefined,
  coverage: KnownGoodCoverage | undefined,
): ReadonlySet<string> {
  const ids = new Set<string>();
  for (const rec of evidence?.values() ?? []) {
    if (rec.kind !== "orgs.account") continue;
    const id = rec.material.Id;
    if (typeof id === "string" && ACCOUNT_RE.test(id)) ids.add(id);
  }
  for (const id of Object.keys(coverage?.regions_by_account ?? {})) {
    if (ACCOUNT_RE.test(id)) ids.add(id);
  }
  return ids;
}

function accountsForV009(f: Finding, evidence: ReadonlyMap<string, EvidenceRecord> | undefined): string[] {
  if (
    (f.facts.check !== "external_account_trust" && f.facts.check !== "third_party_no_external_id") ||
    f.facts.known_external === true
  ) {
    return [];
  }
  const targetH = typeof f.facts.principal_h === "string" ? f.facts.principal_h : undefined;
  if (targetH === undefined) return [];
  const out: string[] = [];
  for (const c of f.evidence) {
    const rec = evidence?.get(c.ref);
    if (rec?.kind !== "iam.role") continue;
    for (const p of awsPrincipals(rec.material.AssumeRolePolicyDocument)) {
      if (p.h === targetH && typeof p.account === "string" && ACCOUNT_RE.test(p.account) && p.account !== f.account) {
        out.push(p.account);
      }
    }
  }
  return out;
}

function accountsForV023(
  f: Finding,
  evidence: ReadonlyMap<string, EvidenceRecord> | undefined,
  ownAccounts: ReadonlySet<string>,
): string[] {
  if (f.facts.check !== "repo_external") return [];
  const out: string[] = [];
  for (const c of f.evidence) {
    const rec = evidence?.get(c.ref);
    if (rec?.kind !== "ecr.repository") continue;
    for (const p of awsPrincipals(rec.material.Policy, allowsEcrPull)) {
      if (
        typeof p.account === "string" &&
        ACCOUNT_RE.test(p.account) &&
        p.account !== f.account &&
        !ownAccounts.has(p.account)
      ) {
        out.push(p.account);
      }
    }
  }
  return out;
}

function accountsForV027(
  f: Finding,
  eventsByTid: ReadonlyMap<string, EventRecord>,
  ownAccounts: ReadonlySet<string>,
): string[] {
  if (f.facts.destination !== "external") return [];
  const out: string[] = [];
  for (const c of f.evidence) {
    const ev = eventsByTid.get(c.ref);
    if (ev === undefined) continue;
    const acct = ev.request["replication.destinationAccount"];
    if (typeof acct === "string" && ACCOUNT_RE.test(acct) && acct !== f.account && !ownAccounts.has(acct)) {
      out.push(acct);
    }
  }
  return out;
}

/** Extract outside accounts from open V-009, V-023 and V-027 findings using their cited evidence and events. */
export function knownGoodCandidatesOf(
  orderedFindings: readonly Finding[],
  evidence: ReadonlyMap<string, EvidenceRecord> | undefined,
  events: readonly EventRecord[] | undefined,
  coverage?: KnownGoodCoverage,
): KnownGoodCandidate[] {
  const ownAccounts = ownAccountsOf(evidence, coverage);
  const eventsByTid = new Map<string, EventRecord>();
  for (const ev of events ?? []) eventsByTid.set(ev.tid, ev);
  const seen = new Set<string>();
  const out: KnownGoodCandidate[] = [];
  for (const f of orderedFindings) {
    if (!OPEN_STATES.has(f.state)) continue;
    if (f.rule_id !== "V-009" && f.rule_id !== "V-023" && f.rule_id !== "V-027") continue;
    const accts =
      f.rule_id === "V-009"
        ? accountsForV009(f, evidence)
        : f.rule_id === "V-023"
          ? accountsForV023(f, evidence, ownAccounts)
          : accountsForV027(f, eventsByTid, ownAccounts);
    for (const account of [...new Set(accts)].sort()) {
      const key = `${account}:${f.rule_id}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ account, rule_id: f.rule_id, fid: f.finding_id });
      if (out.length >= 50) return out;
    }
  }
  return out;
}

/** Read the candidate's outside account id outside display-surface finding-reader scans. */
export function candidateAccount(candidate: KnownGoodCandidate): AccountId {
  return candidate.account;
}
