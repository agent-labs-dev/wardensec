import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import type { Finding } from "../../model/index.js";
import { Allowlists, EVENT_FAMILIES, Finding as FindingSchema, PolicyFile } from "../../model/index.js";
import { decideAllowlists } from "../../policy/allowlists.js";
import { ACCOUNT, baseInput, healthyReceipts, OTHER_ACCOUNT, receipt } from "../__fixtures__/estate.js";
import {
  arnH,
  burstEstate,
  daysAgo,
  deployer,
  eventsFailedReceipts,
  hoursAgo,
  iamFailedReceipts,
  keyH,
  keyRecord,
  mintEstate,
  mintEvent,
  revocationEstate,
  revokeEvent,
  rotationEstate,
  routineEstate,
  runner,
  secondsAgo,
  useEvent,
  userH,
  userRecord,
} from "../__fixtures__/V-004.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { TITLES, V004 } from "./V-004.js";

// Engine + calibration with no allowlist decisions: the severities a fixture asserts. The run reads a volume source
// unless a test says otherwise, so the post-revocation clause is decided rather than marked.
function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(
    RuleCtxInput.parse(baseInput({ run: { ...baseInput().run, cloudtrail_source: "cwlogs" }, ...input })),
  );
  const out = runEngine([V004], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  const findings = calibrateAll(out.findings, new Map(), ["core"]).findings;
  for (const f of findings) {
    expect(FindingSchema.safeParse(f).success).toBe(true);
    expect(V004.fingerprint(f)).toBe(f.fingerprint);
    expect(f.region).toBe("global");
  }
  return { ...out, findings, events: ctx.events };
}

const byCode = (findings: readonly Finding[], code: string): Finding[] => findings.filter((f) => f.facts.code === code);
const one = (findings: readonly Finding[], code: string, pick: (f: Finding) => boolean = () => true): Finding => {
  const f = byCode(findings, code).find(pick);
  if (f === undefined) throw new Error(`no ${code} finding`);
  return f;
};

describe("V-004 access-key anomalies", () => {
  it("declares the catalog row: band, needs, the key family as eventWatch, R-04, every static title", () => {
    expect(V004).toMatchObject({
      id: "V-004",
      title: "Access-key anomalies",
      pack: "core",
      band: ["high", "critical"],
      needs: ["iam.access_key", "iam.user", "ev:key"],
      remediation: "R-04",
    });
    expect(new Set(V004.mode)).toEqual(new Set(["log", "state", "diff"]));
    expect([...(V004.eventWatch ?? [])].sort()).toEqual([...EVENT_FAMILIES.key].sort());
    for (const t of Object.values(TITLES)) expect(V004.titles).toContain(t);
  });

  it("ignores a new inventory row on the first scan", () => {
    const inactive = keyRecord("carol-1", { user: "carol", status: "Inactive", created: daysAgo(400) });
    const active = keyRecord("carol-2", { user: "carol", created: daysAgo(2) });
    const { findings } = run({
      run: { ...baseInput().run, bootstrap: true, watching_since: daysAgo(1) },
      evidence: [userRecord("carol"), inactive, active],
      changes: [{ eid: active.eid, kind: "NEW", changed_paths: [] }],
    });
    expect(findings.filter((f) => f.facts.via === "diff" || f.title === TITLES.dormant_user)).toEqual([]);
  });

  it("detects a new key on a later scan beside an aged active key", () => {
    const { findings } = run({ ...mintEstate(), run: { ...baseInput().run, watching_since: daysAgo(2) } });
    expect(byCode(findings, "mint").filter((f) => f.facts.via === "diff")).toHaveLength(1);
  });

  it("treats a key created before watching began as existing state, and a key created after it as new", () => {
    const old = keyRecord("dan-1", { user: "dan", created: daysAgo(300), last_used: daysAgo(1) });
    const found = keyRecord("dan-2", { user: "dan", created: daysAgo(20) });
    const later = (since: string) =>
      run({
        run: { ...baseInput().run, watching_since: since },
        evidence: [userRecord("dan"), old, found],
        changes: [{ eid: found.eid, kind: "NEW", changed_paths: [] }],
      }).findings.filter((f) => f.facts.via === "diff");
    expect(later(daysAgo(10))).toEqual([]);
    expect(later(daysAgo(30))).toHaveLength(1);
  });

  it("does not read a completed rotation as a mint on a dormant user, and still reports a mint on one", () => {
    const mintOn = (old: Parameters<typeof keyRecord>[1]) =>
      run({
        evidence: [
          userRecord("erin"),
          keyRecord("erin-1", old),
          keyRecord("erin-2", { user: "erin", created: hoursAgo(2) }),
        ],
        events: [mintEvent({ by: "erin", time: hoursAgo(2), key: "erin-2" })],
      }).findings.filter((f) => f.title === TITLES.dormant_user);
    expect(mintOn({ user: "erin", status: "Inactive", created: daysAgo(400), last_used: hoursAgo(1) })).toEqual([]);
    expect(mintOn({ user: "erin", status: "Inactive", created: daysAgo(400), last_used: daysAgo(200) })).toHaveLength(
      1,
    );
    expect(mintOn({ user: "erin", created: daysAgo(400), last_used: daysAgo(1) })).toHaveLength(1);
    // An unobserved CreateAccessKey (diff mint, minted_by "unknown") must never exclude the old Inactive key as a rotation.
    const diffKey = keyRecord("erin-3", { user: "erin", created: hoursAgo(2) });
    const unobserved = run({
      run: { ...baseInput().run, watching_since: daysAgo(2) },
      evidence: [
        userRecord("erin"),
        keyRecord("erin-1", { user: "erin", status: "Inactive", created: daysAgo(400), last_used: hoursAgo(1) }),
        diffKey,
      ],
      changes: [{ eid: diffKey.eid, kind: "NEW", changed_paths: [] }],
    }).findings.filter((f) => f.title === TITLES.dormant_user);
    expect(unobserved).toHaveLength(1);
    expect(unobserved[0]?.facts).toMatchObject({ via: "diff", minted_by: "unknown", dormant_target: true });
  });

  it("burst: three keys on three users in 8 s by one session is one CRITICAL log finding; its mints emit no per-mint item", () => {
    const { findings } = run(burstEstate());
    const burst = one(findings, "burst");
    expect(burst).toMatchObject({
      title: TITLES.burst,
      mode: "log",
      severity: { floor: "high", ceiling: "critical", assigned: "critical", reasons: ["freshness"] },
      remediation_template: "R-04",
      attack: { attck: ["T1098.001"] },
    });
    expect(burst.facts).toMatchObject({
      principal_h: arnH("role:ci-runner"),
      principal_type: "AssumedRole",
      keys_created: 3,
      users: 3,
      keys_unresolved: 0,
      window_seconds: 8,
      cross_user_mints: 3,
      // Every target's existing key is 300 d old: the burst also landed on aged owners.
      dormant_targets: 3,
      deployer: false,
      freshness_sensitive: true,
    });
    expect(burst.evidence.filter((c) => c.ref.startsWith("t/"))).toHaveLength(3);
    expect(burst.evidence.filter((c) => c.ref.startsWith("e/"))).toHaveLength(3);
    // The subject is the caller, then the targets (what-line: title + handles).
    expect(burst.resources[0]).toEqual({ handle: "user-7", type: "AWS::STS::AssumedRole", asset_class: "identity" });
    expect(burst.resources).toHaveLength(4);
    expect(byCode(findings, "mint")).toEqual([]);
    // Every target now holds two Active keys minted by someone else: standing HIGH, never rotation-shaped.
    const multi = byCode(findings, "multi_active");
    expect(multi).toHaveLength(3);
    for (const m of multi) {
      expect(m).toMatchObject({ title: TITLES.multi_active, mode: "state", severity: { assigned: "high" } });
      expect(m.facts).toMatchObject({ keys_active: 2, minted_by: "other", rotation_shaped: false });
    }
    expect(findings).toHaveLength(4);
  });

  it("burst needs three mints inside 60 s and two resolved users; spaced or single-user mints fall to the per-mint clauses", () => {
    const t = (s: number) => secondsAgo(7200 - s);
    const spaced = run({
      evidence: [
        userRecord("alice"),
        userRecord("bob"),
        userRecord("carol"),
        keyRecord("alice-2", { user: "alice", created: t(0) }),
        keyRecord("bob-2", { user: "bob", created: t(40) }),
        keyRecord("carol-2", { user: "carol", created: t(80) }),
      ],
      events: [
        mintEvent({ ...runner(t(0)), key: "alice-2" }),
        mintEvent({ ...runner(t(40)), key: "bob-2" }),
        mintEvent({ ...runner(t(80)), key: "carol-2" }),
      ],
    });
    expect(byCode(spaced.findings, "burst")).toEqual([]);
    expect(byCode(spaced.findings, "mint").map((f) => f.title)).toEqual([
      TITLES.cross_user,
      TITLES.cross_user,
      TITLES.cross_user,
    ]);
    const single = run({
      evidence: [
        userRecord("alice"),
        keyRecord("alice-1", { user: "alice", created: daysAgo(10), last_used: daysAgo(1) }),
        keyRecord("alice-2", { user: "alice", created: t(0) }),
        keyRecord("alice-3", { user: "alice", created: t(2) }),
        keyRecord("alice-4", { user: "alice", created: t(4) }),
      ],
      events: [
        mintEvent({ by: "alice", time: t(0), key: "alice-2" }),
        mintEvent({ by: "alice", time: t(2), key: "alice-3" }),
        mintEvent({ by: "alice", time: t(4), key: "alice-4" }),
      ],
    });
    expect(byCode(single.findings, "burst")).toEqual([]);
    expect(byCode(single.findings, "mint")).toEqual([]);
    expect(one(single.findings, "multi_active").facts).toMatchObject({ keys_active: 4, rotation_shaped: true });
  });

  it("burst: minted keys no longer listed count as keys, never as users; the unresolved title says so", () => {
    const t = (s: number) => secondsAgo(7200 - s);
    const { findings } = run({
      evidence: [userRecord("alice")],
      events: [
        mintEvent({ ...runner(t(0)), key: "gone-1" }),
        mintEvent({ ...runner(t(5)), key: "gone-2" }),
        mintEvent({ ...runner(t(9)), key: "gone-3" }),
      ],
    });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ title: TITLES.burst_unresolved, severity: { assigned: "critical" } });
    expect(findings[0]?.facts).toMatchObject({ keys_created: 3, users: 0, keys_unresolved: 3 });
    expect(findings[0]?.evidence.every((c) => c.ref.startsWith("t/"))).toBe(true);
  });

  it("mint: userName != caller through the access_key_h join, an aged or idle owner, and a diff-only new key", () => {
    const { findings } = run(mintEstate());
    const bob = one(findings, "mint", (f) => f.facts.cross_user === true);
    expect(bob).toMatchObject({ title: TITLES.cross_user, mode: "log", severity: { assigned: "critical" } });
    expect(bob.facts).toMatchObject({
      key_h: keyH("bob-2"),
      principal_h: arnH("role:iac-deploy"),
      via: "event",
      minted_by: "deployer",
      cross_user: true,
      dormant_target: false,
      target_keys_active: 2,
      target_admin_direct: false,
      admin_via_group: "unobserved",
      rotation_shaped: true,
      freshness_sensitive: true,
    });
    expect(bob.coverage_note).toBe("admin via group membership unobserved (this rule reads the user record only)");
    expect(bob.resources.map((r) => r.type)).toEqual([
      "AWS::STS::AssumedRole",
      "AWS::IAM::User",
      "AWS::IAM::AccessKey",
    ]);

    const alice = one(findings, "mint", (f) => f.facts.minted_by === "self");
    expect(alice).toMatchObject({ title: TITLES.dormant_user, mode: "log", severity: { assigned: "critical" } });
    expect(alice.facts).toMatchObject({
      cross_user: false,
      dormant_target: true,
      target_aged: true,
      target_idle: true,
      other_keys: 1,
      other_key_max_age_days: 200,
      other_key_max_idle_days: 45,
      rotation_shaped: true,
    });

    const carol = one(findings, "mint", (f) => f.facts.via === "diff");
    expect(carol).toMatchObject({ title: TITLES.dormant_user, mode: "diff", severity: { assigned: "critical" } });
    expect(carol.facts).toMatchObject({ minted_by: "unknown", target_aged: true, target_idle: false });
    expect(carol.facts.principal_h).toBeUndefined();
    expect(carol.evidence.every((c) => c.ref.startsWith("e/"))).toBe(true);
    expect(carol.resources[0]?.type).toBe("AWS::IAM::User");

    const multi = byCode(findings, "multi_active");
    expect(multi.map((f) => [f.facts.minted_by, f.facts.rotation_shaped, f.title]).sort()).toEqual([
      ["deployer", true, TITLES.rotation],
      ["self", true, TITLES.rotation],
      ["unknown", false, TITLES.multi_active],
    ]);
    expect(one(findings, "multi_active", (f) => f.facts.minted_by === "unknown").facts.new_key_in_diff).toBe(true);
    expect(findings).toHaveLength(6);
  });

  it("mint: a fresh owner with a recent key and a self-mint is not reported; an out-of-org caller marks the exposure", () => {
    const quiet = run({
      evidence: [
        userRecord("alice"),
        keyRecord("alice-1", { user: "alice", created: daysAgo(20), last_used: daysAgo(1) }),
        keyRecord("alice-2", { user: "alice", created: hoursAgo(1) }),
      ],
      events: [mintEvent({ by: "alice", time: hoursAgo(1), key: "alice-2" })],
    });
    expect(byCode(quiet.findings, "mint")).toEqual([]);
    expect(one(quiet.findings, "multi_active").title).toBe(TITLES.rotation);
    const external = run({
      evidence: [userRecord("alice"), keyRecord("alice-2", { user: "alice", created: hoursAgo(1) })],
      events: [mintEvent({ ...runner(hoursAgo(1)), key: "alice-2", in_org: false })],
    });
    const f = one(external.findings, "mint");
    expect(f.exposure).toEqual({ internet: false, external_principal: true });
    expect(f.severity.reasons).toEqual(["external_principal", "freshness"]);
    expect(f.facts.rotation_shaped).toBe(false);
  });

  it("I7: the deployer allowlist lowers only the rotation-shaped sub-findings that cite an IaC-shaped mint", () => {
    const input = RuleCtxInput.parse(baseInput(mintEstate()));
    const ctx = buildRuleCtx(input);
    const out = runEngine([V004], ctx, "detect");
    const allowlists = Allowlists.parse({ deployer_principals: ["arn:aws:iam::*:role/iac-deploy"] });
    const decisions = decideAllowlists(out.findings, ctx.events, { policy: PolicyFile.parse({}), allowlists });
    const findings = calibrateAll(out.findings, decisions.decisions, ["core"]).findings;
    const bobMint = one(findings, "mint", (f) => f.facts.cross_user === true);
    expect(bobMint.severity).toMatchObject({ assigned: "high", reasons: ["freshness", "deployer:-1"] });
    const bobMulti = one(findings, "multi_active", (f) => f.facts.minted_by === "deployer");
    expect(bobMulti.severity).toMatchObject({ assigned: "high", reasons: ["deployer:-1"] });
    const aliceMint = one(findings, "mint", (f) => f.facts.minted_by === "self");
    expect(aliceMint.severity).toMatchObject({ assigned: "critical", reasons: ["freshness"] });
    // Not rotation-shaped (an admin owner): never lowered even when the mint is IaC-shaped.
    const admin = run({
      evidence: [
        userRecord("dave", { admin: true }),
        keyRecord("dave-1", { user: "dave", created: daysAgo(20), last_used: daysAgo(1) }),
        keyRecord("dave-2", { user: "dave", created: hoursAgo(1) }),
      ],
      events: [mintEvent({ ...deployer(hoursAgo(1)), key: "dave-2" })],
    });
    const adminMint = one(admin.findings, "mint");
    expect(adminMint.facts).toMatchObject({ cross_user: true, minted_by: "deployer", rotation_shaped: false });
    const adminDecisions = decideAllowlists(admin.findings, admin.events, {
      policy: PolicyFile.parse({}),
      allowlists,
    });
    expect(adminDecisions.decisions.get(adminMint.finding_id)?.deployer).toBe(false);
  });

  it("post-revocation: a key used after its own UpdateAccessKey(Inactive) or DeleteAccessKey; re-activation and earlier use do not count", () => {
    const { findings } = run(revocationEstate());
    expect(findings).toHaveLength(2);
    const inactive = one(findings, "post_revocation", (f) => f.facts.revocation === "inactive");
    expect(inactive).toMatchObject({
      title: TITLES.post_revocation,
      mode: "log",
      severity: { floor: "critical", assigned: "critical", reasons: ["freshness"] },
      attack: { attck: ["T1078.004"] },
    });
    expect(inactive.facts).toMatchObject({
      key_h: keyH("bob-1"),
      principal_h: arnH("bob"),
      uses: 2,
      successes: 1,
      denied: 1,
      first_use_after_seconds: 3600,
      key_status: "Inactive",
      freshness_sensitive: true,
    });
    expect(inactive.evidence.map((c) => c.fields)).toEqual([
      ["event_name", "request.accessKeyId", "request.status"],
      ["event_name", "principal.access_key_h"],
      ["event_name", "principal.access_key_h"],
    ]);
    const deleted = one(findings, "post_revocation", (f) => f.facts.revocation === "delete");
    expect(deleted.severity).toMatchObject({ floor: "high", assigned: "critical" });
    expect(deleted.facts).toMatchObject({ uses: 1, successes: 0, denied: 1, key_status: "gone" });
    expect(deleted.resources).toHaveLength(1);
  });

  it("post-revocation under a lookup source: one UNOBSERVED marker per account with a revocation, read-only use unread", () => {
    const lookup = run({ ...revocationEstate(), run: { ...baseInput().run, cloudtrail_source: "lookup" } });
    const marker = one(lookup.findings, "post_revocation_unobserved");
    expect(marker).toMatchObject({
      state: "UNOBSERVED",
      mode: "log",
      title: TITLES.post_revocation_unobserved,
      severity: { floor: "high" },
      facts: { revocations: 3, source: "lookup", rotation_shaped: false },
    });
    expect(marker.coverage_note).toMatch(/lookup source/);
    expect(marker.evidence.every((c) => c.ref.startsWith("t/"))).toBe(true);
    expect(byCode(lookup.findings, "post_revocation")).toHaveLength(2);
    // A run that did not say its source is marked too; a volume source, or no revocation, is not.
    const unsaid = run({ ...revocationEstate(), run: baseInput().run });
    expect(one(unsaid.findings, "post_revocation_unobserved").facts.source).toBe("unknown");
    expect(byCode(run(revocationEstate()).findings, "post_revocation_unobserved")).toEqual([]);
    expect(
      byCode(
        run({ ...mintEstate(), run: { ...baseInput().run, cloudtrail_source: "lookup" } }).findings,
        "post_revocation_unobserved",
      ),
    ).toEqual([]);
  });

  it("post-revocation: the revoking call itself, and use by the key before its revocation, never count", () => {
    const { findings } = run({
      evidence: [
        userRecord("alice"),
        keyRecord("alice-1", { user: "alice", created: daysAgo(5), last_used: hoursAgo(2) }),
      ],
      events: [
        useEvent({ by: "alice", time: hoursAgo(3), key: "alice-1" }),
        // The key deletes itself: the revocation is signed with the key it revokes.
        revokeEvent({ by: "alice", time: hoursAgo(2), key: "alice-1", kind: "delete", signed_with: "alice-1" }),
      ],
    });
    expect(findings).toEqual([]);
  });

  it(">1 Active key: rotation-shaped HIGH within 7 d, CRITICAL once overdue or when the old key is used after the new one", () => {
    const { findings } = run(rotationEstate());
    expect(findings).toHaveLength(4);
    const alice = one(findings, "multi_active", (f) => f.facts.user_h === userH("alice"));
    expect(alice).toMatchObject({
      title: TITLES.rotation,
      mode: "state",
      severity: { floor: "high", assigned: "high", reasons: [] },
    });
    expect(alice.facts).toMatchObject({
      keys_active: 2,
      newest_key_age_days: 0,
      minted_by: "self",
      rotation_shaped: true,
      grace_days_left: 7,
      overdue: false,
      old_keys: 1,
      old_key_max_age_days: 60,
      old_keys_over_90d: 0,
      old_keys_idle_over_45d: 0,
      old_keys_used_after_new: 0,
      admin_direct: false,
      admin_via_group: "unobserved",
    });
    expect(alice.facts.freshness_sensitive).toBeUndefined();
    // The cited mint event is the I7 hook; the user's policy fields and each key's material are cited.
    expect(alice.evidence.map((c) => c.ref.slice(0, 2))).toEqual(["e/", "e/", "e/", "t/"]);
    expect(alice.evidence[0]?.fields).toEqual([
      "material.Arn_h",
      "material.AttachedManagedPolicies",
      "material.UserPolicyList",
    ]);
    const bob = one(findings, "multi_active", (f) => f.facts.user_h === userH("bob"));
    expect(bob).toMatchObject({
      title: TITLES.rotation_overdue,
      severity: { floor: "critical", assigned: "critical" },
    });
    expect(bob.facts).toMatchObject({
      newest_key_age_days: 10,
      overdue: true,
      grace_days_left: 0,
      minted_by: "unknown",
      rotation_shaped: false,
      old_keys_over_90d: 1,
      old_key_min_idle_days: 20,
      old_keys_used_after_new: 0,
    });
    const carol = one(findings, "multi_active", (f) => f.facts.user_h === userH("carol"));
    expect(carol).toMatchObject({ title: TITLES.old_key_used, severity: { floor: "critical", assigned: "critical" } });
    expect(carol.facts).toMatchObject({ overdue: false, old_keys_used_after_new: 1 });
    const dave = one(findings, "multi_active", (f) => f.facts.user_h === userH("dave"));
    expect(dave).toMatchObject({ title: TITLES.multi_active, severity: { assigned: "high" } });
    expect(dave.facts).toMatchObject({ admin_direct: true, minted_by: "self", rotation_shaped: false });
  });

  it("admin is decided from attached AWS-managed and unconditioned inline `*` documents; group admin stays unobserved", () => {
    const inline = run({
      evidence: [
        userRecord("erin", { inline_admin: true }),
        keyRecord("erin-1", { user: "erin", created: daysAgo(20), last_used: daysAgo(1) }),
        keyRecord("erin-2", { user: "erin", created: hoursAgo(1) }),
      ],
      events: [mintEvent({ by: "erin", time: hoursAgo(1), key: "erin-2" })],
    });
    const f = one(inline.findings, "multi_active");
    expect(f.facts).toMatchObject({ admin_direct: true, rotation_shaped: false, admin_via_group: "unobserved" });
    expect(f.title).toBe(TITLES.multi_active);
    expect(f.coverage_note).toMatch(/reads the user record only/);
  });

  it("annotates key age and idle time as numbers only (I2): no title or fact claims non-use", () => {
    const { findings } = run({ ...rotationEstate(), ...mintEstate() });
    for (const f of findings) {
      expect(f.title).not.toMatch(/\b(unused|dormant|removable)\b/i);
      expect(f.structural_nonuse).toBeUndefined();
      expect(f.facts.claims_nonuse).toBeUndefined();
      expect(f.coverage_note ?? "").not.toMatch(/\b(unused|dormant|removable)\b/i);
    }
  });

  it("reads last-used but never cites it: a last-used tick moves no fingerprint, citation hash or field (volatile)", () => {
    // One estate, so the event ids are shared; only the volatile side of every key moves.
    const estate = rotationEstate();
    const before = run(estate);
    const after = run({
      ...estate,
      evidence: estate.evidence?.map((r) =>
        r.kind === "iam.access_key"
          ? {
              ...r,
              volatile: { AccessKeyLastUsed: { LastUsedDate: secondsAgo(60), ServiceName: "s3", Region: "eu-west-1" } },
              vhash: "9".repeat(64),
            }
          : r,
      ),
    });
    for (const f of [...before.findings, ...after.findings]) {
      for (const c of f.evidence) expect(c.fields.every((p) => !p.startsWith("volatile"))).toBe(true);
    }
    // Every old key now reads "used after the new key". The phase is a condition key, so the escalation posts as its
    // own NEW while the HIGH form RESOLVES — never an in-place escalation the differ cannot see.
    expect(byCode(after.findings, "multi_active").every((f) => f.title === TITLES.old_key_used)).toBe(true);
    expect(byCode(after.findings, "multi_active").every((f) => f.facts.phase === "used")).toBe(true);
    const phases = (fs: readonly Finding[]) =>
      byCode(fs, "multi_active")
        .map((f) => String(f.facts.phase))
        .sort();
    expect(phases(before.findings)).toEqual(["overdue", "rotation", "standing", "used"]);
    for (const b of before.findings) {
      const a = after.findings.find((f) => f.facts.user_h === b.facts.user_h && f.facts.code === b.facts.code);
      expect(a).toBeDefined();
      expect(a?.fingerprint === b.fingerprint).toBe(b.facts.phase === "used");
      // Citations hash material only: the tick moved no cited page.
      expect(a?.evidence.map((c) => c.ahash_at_eval)).toEqual(b.evidence.map((c) => c.ahash_at_eval));
    }
  });

  it("joins inside one account only: a mint whose key lives in another account resolves nothing", () => {
    const { findings } = run({
      evidence: [
        userRecord("alice", { account: OTHER_ACCOUNT }),
        keyRecord("alice-1", { user: "alice", created: daysAgo(300), last_used: daysAgo(90), account: OTHER_ACCOUNT }),
        keyRecord("alice-2", { user: "alice", created: hoursAgo(1), account: OTHER_ACCOUNT }),
      ],
      events: [mintEvent({ ...runner(hoursAgo(1)), key: "alice-2" })],
      regions_by_account: { [ACCOUNT]: ["us-east-1"], [OTHER_ACCOUNT]: ["us-east-1"] },
      receipts: [
        ...healthyReceipts(),
        receipt("iam", { account: OTHER_ACCOUNT }),
        receipt("cloudtrail-events", { account: OTHER_ACCOUNT }),
      ],
    });
    expect(byCode(findings, "mint")).toEqual([]);
    expect(byCode(findings, "burst")).toEqual([]);
    const multi = one(findings, "multi_active");
    expect(multi.account).toBe(OTHER_ACCOUNT);
    expect(multi.facts.minted_by).toBe("unknown");
  });

  it("negative: one Active key per user, a first self-mint, revocations without later use, a denied mint", () => {
    expect(run(routineEstate()).findings).toEqual([]);
  });

  it("is UNOBSERVED, never clean, when the event family or the iam collector failed (I9)", () => {
    const events = runEngine(
      [V004],
      buildRuleCtx(RuleCtxInput.parse(baseInput({ ...burstEstate(), receipts: eventsFailedReceipts() }))),
      "detect",
    );
    expect(events.findings).toEqual([]);
    // Per check: every check reads the key events.
    expect(events.skipped).toEqual(
      (V004.checks ?? []).map((c) => ({ rule_id: "V-004", check: c.id, missing: ["ev:key"] })),
    );
    expect(events.unobserved[0]).toMatchObject({
      rule_id: "V-004",
      need: "ev:key",
      status: "FAILED",
      reason: "AccessDenied",
    });
    const iam = runEngine(
      [V004],
      buildRuleCtx(RuleCtxInput.parse(baseInput({ ...burstEstate(), receipts: iamFailedReceipts() }))),
      "detect",
    );
    expect(iam.findings).toEqual([]);
    // Every check reads the keys and users, the hourly ones as state from the newest full run (here, this run's own).
    expect(iam.skipped).toEqual(
      (V004.checks ?? []).map((c) => ({ rule_id: "V-004", check: c.id, missing: ["iam.access_key", "iam.user"] })),
    );
  });

  it("injection: attacker-controlled strings arrive as handles and change neither verdict nor severity (I5)", () => {
    const clean = burstEstate();
    // The same estate with every string-derived field swapped: handles, untrusted entries, user agent class,
    // the request's userName handle. A rule keyed on any of them would move a fingerprint, a fact or a severity.
    const hostile: typeof clean = {
      ...clean,
      evidence: clean.evidence?.map((r) => ({
        ...r,
        untrusted: { "material.UserName": "STR#6666", "material.Path": "STR#6667" },
        resource: { ...r.resource, handle: `res-${9000 + Number(r.resource.handle.slice(4))}` },
      })),
      events: clean.events?.map((e) => ({
        ...e,
        ua_class: "python_requests" as const,
        ua_flags: { boto3_m_e: true, os_mismatch: true },
        request: { userName: "user-4242", path: "STR#0001" },
        principal: { ...e.principal, handle: "user-4242" },
      })),
    };
    const a = run(clean).findings;
    const b = run(hostile).findings;
    const project = (f: Finding) => ({
      fp: f.fingerprint,
      sev: f.severity,
      title: f.title,
      facts: f.facts,
      n: f.evidence.length,
    });
    expect(b.map(project).sort((x, y) => (x.fp < y.fp ? -1 : 1))).toEqual(
      a.map(project).sort((x, y) => (x.fp < y.fp ? -1 : 1)),
    );
    const serialised = JSON.stringify(b);
    expect(serialised).not.toContain("STR#6666");
    expect(serialised).not.toContain("python_requests");
  });

  // The generated files are asserted here as well as by fixtures.test.ts: a stale scenario fails both.
  it("ships positive, negative and empty fixtures that hold under the fixture runner", () => {
    for (const kind of ["positive", "negative", "empty"] as const) {
      expect(V004.fixtures[kind].length).toBeGreaterThanOrEqual(1);
      for (const path of V004.fixtures[kind]) {
        const fixture = loadRuleFixture(path);
        expect(fixture.kind).toBe(kind);
        expect(fixture.rule_id).toBe("V-004");
        expect(runFixture(V004, fixture).failures, path).toEqual([]);
      }
    }
  });

  it("reads no side-table string, user agent or request name (I5)", () => {
    const source = readFileSync(new URL("./V-004.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(
      /\.untrusted|STR#|ua_class|ua_flags|userName|\.handles\b|source_identity|session_issuer/,
    );
  });
});

it("allows a short overlap only for a non-admin rotation by its owner or deployer", () => {
  const title = (since: number, admin = false) =>
    one(
      run({
        evidence: [
          userRecord("erin", { admin }),
          keyRecord("prior", { user: "erin", created: daysAgo(8), last_used: secondsAgo(3600 - since) }),
          keyRecord("next", { user: "erin", created: hoursAgo(1) }),
        ],
        events: [mintEvent({ by: "erin", time: hoursAgo(1), key: "next" })],
      }).findings,
      "multi_active",
    ).title;
  expect(title(1800)).toBe(TITLES.rotation);
  expect(title(1801)).toBe(TITLES.old_key_used);
  expect(title(1, true)).toBe(TITLES.old_key_used);
});

it("recognizes equivalent service-wide grants on access key owners", () => {
  const selections: Record<string, string[]>[] = [
    { Action: ["*:*"], Resource: ["*"] },
    { Action: ["IaM:**"], Resource: ["*"] },
    { Action: ["iam:?*"], NotResource: [userH("other")] },
    { NotAction: ["s3:*"], Resource: ["*"] },
  ];
  for (const selection of selections) {
    const user = userRecord("erin");
    user.material.UserPolicyList = [{ PolicyDocument: { Statement: [{ Effect: "Allow", ...selection }] } }];
    const rows = run({
      evidence: [
        user,
        keyRecord("old", { user: "erin", created: daysAgo(30) }),
        keyRecord("new", { user: "erin", created: hoursAgo(1) }),
      ],
    }).findings;
    expect(one(rows, "multi_active").facts.admin_direct).toBe(true);
  }
});

it("uses the account's resolved stream when the configured source is automatic", () => {
  const window = {
    account: ACCOUNT,
    region: "us-east-1",
    from: daysAgo(1),
    to: secondsAgo(0),
    source: "cwlogs" as const,
  };
  const findings = run({
    ...revocationEstate(),
    run: {
      ...baseInput().run,
      cloudtrail_source: "auto",
      event_windows: [window, { ...window, account: OTHER_ACCOUNT, source: "lookup" }],
    },
  }).findings;
  expect(byCode(findings, "post_revocation_unobserved")).toEqual([]);
});
