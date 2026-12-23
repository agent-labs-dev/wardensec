import type { EvidenceKind } from "../model/evidence.js";
import type { Finding } from "../model/finding.js";
import { profileKeeps, profileReadsKind, type RunProfile } from "../model/profile.js";
import { collectorForNeed } from "./ctx.js";
import { ruleById } from "./index.js";
import type { CheckDecl, Rule, RuleNeed } from "./types.js";

// Whether a run of `profile` evaluates `rule` at all: every need of the rule is a kind the profile's collectors read,
// and the rule has a mode the profile keeps.
export function profileEvaluates(profile: RunProfile, rule: Pick<Rule, "needs" | "mode">): boolean {
  if (profile === "full") return true;
  if (!rule.mode.some((m) => profileKeeps(profile, m))) return false;
  return readsAll(profile, rule.needs);
}

// The same answer for one check of a rule that declares them: the profile keeps the check's mode and reads every one of
// its needs. Optional needs are read when present and never decide it; snapshot needs are met from the full run's held
// state, which the profile does not collect.
export function profileEvaluatesCheck(
  profile: RunProfile,
  rule: Pick<Rule, "mode">,
  check: Pick<CheckDecl, "mode" | "needs">,
): boolean {
  if (profile === "full") return true;
  if (!rule.mode.includes(check.mode) || !profileKeeps(profile, check.mode)) return false;
  return readsAll(profile, check.needs);
}

function readsAll(profile: RunProfile, needs: readonly RuleNeed[]): boolean {
  return needs.every((need) => {
    const collector = collectorForNeed(need);
    const kind = need.startsWith("ev:") ? null : (need as EvidenceKind);
    return collector !== null && profileReadsKind(profile, collector, kind);
  });
}

// The check a finding names, for a rule that declares checks; undefined for a rule that declares none, null for a
// finding that names no declared check.
function checkOf(rule: Rule, f: Finding): CheckDecl | null | undefined {
  if (rule.checks === undefined) return undefined;
  const id = f.facts[rule.checkFact ?? "check"];
  return rule.checks.find((c) => c.id === id) ?? null;
}

// The digest's hand-off (config digest.companion_profiles): a finding a companion run of one of these profiles
// evaluates and keeps posted from that run, hours ago, and is not an item of this one. Meta findings are every run's
// own — each profile's self-checks are its own — and are never handed off.
export function handedOffTo(profiles: readonly RunProfile[], rules = ruleById()): (f: Finding) => boolean {
  if (profiles.length === 0) return () => false;
  return (f) => {
    if (f.mode === "meta") return false;
    const rule = rules.get(f.rule_id);
    if (rule === undefined) return false;
    const check = checkOf(rule, f);
    if (check === null) return false;
    return profiles.some(
      (p) =>
        profileKeeps(p, f.mode) &&
        (check === undefined ? profileEvaluates(p, rule) : profileEvaluatesCheck(p, rule, check)),
    );
  };
}
