import { describe, expect, it } from "vitest";
import { fromLastModified } from "../authority/kernel/clock.js";
import { type FoldState, fold } from "../authority/kernel/fold.js";
import { type ActiveChange, replayKey } from "../authority/kernel/policykeys.js";
import { lkgPolicyView, policyView } from "../authority/project.js";
import type { Finding } from "../model/index.js";
import { foldValues, type PolicyValues, unverifiedQuiet } from "../policy/effective.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { proposable, proposalValues } from "./propose.js";

// Defend proposals use the last known good's policy while the fold is degraded, so a finding the last good state
// allowlisted does not suddenly propose an act when the ledger cannot be read. Detection still goes loud on the
// defaults; only what may propose is held to the last known good.

const ACCOUNT = "111122223333";
const BUCKETS = "allowlists.intentionally_public_buckets";

function states() {
  const L = new Ledger();
  L.genesis([newKey(keeperId(1))]);
  const now = L.now();
  const at = fromLastModified(now.late);
  const s = fold(L.input(), now);
  const changes: ActiveChange[] = [
    { change: { key: BUCKETS, op: "add", value: "pub-a" } as ActiveChange["change"], class: "quiet", seq: 4 },
  ];
  const lkg: FoldState = {
    ...s,
    policy_changes: { [BUCKETS]: changes },
    policy: { [BUCKETS]: replayKey(BUCKETS, changes, at).value },
  };
  const degraded: FoldState = { ...s, degraded: "unread" };
  return { lkg, degraded, at };
}

function finding(name: string, quiet: boolean, state = "NEW"): Finding {
  return {
    finding_id: `f/${name.replace(/[^a-z]/g, "").padEnd(10, "x")}`,
    fingerprint: name,
    state,
    severity: { assigned: quiet ? "low" : "high" },
  } as unknown as Finding;
}
const detect = (v: PolicyValues): Finding[] => {
  const l = new Set((v[BUCKETS] ?? []) as string[]);
  return ["pub-a", "private-b"].map((b) => finding(b, l.has(b)));
};

describe("Defend proposals in a degraded fold", () => {
  it("take the last known good's policy, not the defaults detection applies", () => {
    const { lkg, degraded } = states();
    expect(foldValues(degraded)).toEqual({});
    expect(proposalValues(degraded, lkg)).toEqual({ [BUCKETS]: ["pub-a"] });
    // The same values the run's proposals view holds (authority/project.ts lkgPolicyView).
    expect(proposalValues(degraded, lkg)).toEqual(lkgPolicyView(degraded, lkg).values);
    // Degraded with no last known good: the defaults, as the view gives.
    expect(proposalValues(degraded, degraded)).toEqual(lkgPolicyView(degraded, null).values);
  });

  it("never let a finding the last known good quieted propose; the loud rest still may", () => {
    const { lkg, degraded, at } = states();
    const findings = detect(foldValues(degraded));
    expect(findings.map((f) => f.severity.assigned)).toEqual(["high", "high"]);
    const u = unverifiedQuiet({ state: degraded, held: lkg, at, account: ACCOUNT, findings, detect });
    expect(proposable(findings, u.marks).map((f) => f.fingerprint)).toEqual(["private-b"]);
  });

  it("on a clean fold propose under the fold's own policy, and never from a suppressed finding", () => {
    const { lkg } = states();
    expect(proposalValues(lkg, lkg)).toEqual(policyView(lkg).values);
    expect(proposalValues(lkg, lkg)).toEqual(lkgPolicyView(lkg, null).values);
    const findings = [finding("private-b", false), finding("held-c", false, "SUPPRESSED")];
    expect(proposable(findings, []).map((f) => f.fingerprint)).toEqual(["private-b"]);
  });
});
