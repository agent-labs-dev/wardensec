import { describe, expect, it } from "vitest";
import type { EventRecord, Finding } from "../../model/index.js";
import { RevocationHistory, rollRevocations, verifiedRevocations } from "../../model/resolved.js";
import { baseInput, event } from "../__fixtures__/estate.js";
import {
  ADMIN_H,
  ALICE_H,
  ALICE_KEY_H,
  aliceCall,
  BOB_H,
  CWLOGS,
  daysAgo,
  FEDERATED_H,
  federatedCall,
  h,
  input,
  KMS_KEY_H,
  keyUsedAfterDeletion,
  kmsUse,
  mintSession,
  minutesAgo,
  policyAndHistory,
  policyRevocation,
  quietEvents,
  ROLE_H,
  ROLE_SESSION_H,
  reactivateKey,
  revokeKey,
  roleSessionCall,
  SESSION_KEY_H,
  scheduleKeyDeletion,
  sessionOutlivesKey,
  V016_FIXTURES,
} from "../__fixtures__/V-016.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { TITLES, V016 } from "./V-016.js";

function run(i: Input): Finding[] {
  const ctx = buildRuleCtx(RuleCtxInput.parse(i));
  const out = runEngine([V016], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

const codes = (fs: readonly Finding[]): string[] => fs.map((f) => String(f.facts.code)).sort();
const only = (fs: readonly Finding[]): Finding => {
  expect(fs).toHaveLength(1);
  return fs[0] as Finding;
};

describe("V-016 post-revocation success — the window's revocations", () => {
  it("retires persisted points after successful reactivation without erasing a later revocation", () => {
    const events = [revokeKey(minutesAgo(180), "inactive"), scheduleKeyDeletion(minutesAgo(180))];
    const prior = verifiedRevocations(events);
    const undo = [reactivateKey(minutesAgo(120)), kmsUse(minutesAgo(120), "CancelKeyDeletion", ADMIN_H)];
    const rolled = (changes: EventRecord[]) => rollRevocations(prior, minutesAgo(0), 30, changes);
    expect(rolled(undo)).toEqual([]);
    expect(rolled(undo.map((e) => ({ ...e, error_code: "AccessDenied" })))).toEqual(prior);
    expect(rolled([revokeKey(minutesAgo(30)), ...undo])).toEqual([
      policyRevocation("access_key", ALICE_KEY_H, minutesAgo(30)),
    ]);
    const history = { baseline: [], resolved: [], revocations: prior };
    expect(run(input([...undo, aliceCall(minutesAgo(30)), kmsUse(minutesAgo(30))], { history }))).toEqual([]);
    expect(only(run(input([aliceCall(minutesAgo(150)), ...undo], { history }))).facts.successes).toBe(1);
  });

  it("round trips only verified revocations and never treats ordinary resolution as revocation", () => {
    const now = minutesAgo(0);
    const previous = { fingerprint: "a".repeat(64), resolved_at: minutesAgo(10) };
    const events = [revokeKey(minutesAgo(120)), { ...scheduleKeyDeletion(minutesAgo(90)), error_code: "AccessDenied" }];
    const revocations = RevocationHistory.parse(
      JSON.parse(JSON.stringify(rollRevocations(verifiedRevocations(events), now, 30))),
    );
    expect(revocations).toEqual([policyRevocation("access_key", ALICE_KEY_H, minutesAgo(120))]);
    const later = [aliceCall(minutesAgo(60)), kmsUse(minutesAgo(50))];
    const history = { baseline: [], resolved: [previous] };
    expect(run(input(later, { history }))).toEqual([]);
    expect(only(run(input(later, { history: { ...history, revocations } }))).facts).toMatchObject({
      revocation_origin: "history",
      revocation_kind: "access_key",
      first_use_after_seconds: 3600,
    });
  });

  it("requires explicit console success after revocation, but accepts a write without a response", () => {
    const login = aliceCall(minutesAgo(30), { name: "ConsoleLogin", source: "signin.amazonaws.com" });
    const revoked = revokeKey(minutesAgo(60));
    const ctx = buildRuleCtx(RuleCtxInput.parse(input([revoked])));
    for (const [e, success] of [
      [{ ...login, request: { ConsoleLogin: "Failure" } }, false],
      [login, false],
      [{ ...login, request: { ConsoleLogin: "Success", LoginFailure: "other" } }, false],
      [{ ...login, request: { ConsoleLogin: "Success" }, error_code: "AccessDenied" }, false],
      [{ ...login, request: { ConsoleLogin: "Success" } }, true],
      [aliceCall(minutesAgo(30), { name: "PutObject", read_only: false }), true],
    ] as const) {
      expect(run(input([revoked, e]))).toHaveLength(Number(success));
      expect(ctx.facts.use.eventSucceeded(e).value).toBe(success);
    }
  });

  it("a deleted key that keeps working is one CRITICAL finding per acting identity, citing the deletion first", () => {
    const events = [revokeKey(minutesAgo(120)), aliceCall(minutesAgo(90)), aliceCall(minutesAgo(30))];
    const f = only(run(input(events)));
    expect(f.facts).toMatchObject({
      code: "POST_REVOCATION_USE",
      subject_h: ALICE_KEY_H,
      principal_h: ALICE_H,
      revocation_kind: "access_key",
      revocation_origin: "event",
      successes: 2,
      minted: 0,
      lineage_depth: 0,
      first_use_after_seconds: 1800,
      reactivated: false,
    });
    expect(f.title).toBe(TITLES.POST_REVOCATION_USE);
    expect(f.severity.floor).toBe("critical");
    expect(f.mode).toBe("log");
    expect(f.region).toBe("global");
    expect(f.evidence.map((c) => c.ref)).toEqual(events.map((e) => e.tid));
  });

  it("a deactivated key counts like a deleted one; a re-activation in between is stated, never a pardon", () => {
    const deact = run(input([revokeKey(minutesAgo(120), "inactive"), aliceCall(minutesAgo(60))]));
    expect(only(deact).facts.reactivated).toBe(false);
    const re = run(
      input([revokeKey(minutesAgo(120), "inactive"), reactivateKey(minutesAgo(90)), aliceCall(minutesAgo(60))]),
    );
    expect(only(re).facts).toMatchObject({ code: "POST_REVOCATION_USE", reactivated: true });
  });

  it("a revoked credential that mints is POST_REVOCATION_MINT, and keeps the use's fingerprint", () => {
    const used = only(run(input([revokeKey(minutesAgo(120)), aliceCall(minutesAgo(90))])));
    const minted = only(run(input(keyUsedAfterDeletion())));
    expect(minted.facts).toMatchObject({ code: "POST_REVOCATION_MINT", successes: 2, minted: 1 });
    expect(minted.title).toBe(TITLES.POST_REVOCATION_MINT);
    expect(minted.fingerprint).toBe(used.fingerprint);
    expect(V016.fingerprint(minted)).toBe(minted.fingerprint);
  });

  it("only successes after the point count: earlier use, denied use and a failed revocation are quiet", () => {
    expect(run(input(quietEvents()))).toEqual([]);
  });

  it("the revoking call itself, made with the key it deletes, is not a use of it", () => {
    const self = { ...revokeKey(minutesAgo(10)), principal: { ...aliceCall(minutesAgo(10)).principal } };
    expect(run(input([self]))).toEqual([]);
  });

  it("a KMS key scheduled for deletion and then brought back: the cryptographic use counts, the cancel is stated", () => {
    const f = only(
      run(
        input([
          scheduleKeyDeletion(minutesAgo(200)),
          kmsUse(minutesAgo(100), "CancelKeyDeletion", ADMIN_H),
          kmsUse(minutesAgo(50), "Decrypt", ADMIN_H),
        ]),
      ),
    );
    expect(f.facts).toMatchObject({ code: "POST_REVOCATION_USE", subject_h: KMS_KEY_H, revocation_kind: "kms_key" });
    // CancelKeyDeletion is the key's reactivation, never a use of it.
    expect(f.facts).toMatchObject({ successes: 1, reactivated: true });
  });

  it("an administrator managing a KMS key scheduled for deletion is not using it", () => {
    const managed = [
      scheduleKeyDeletion(minutesAgo(200)),
      kmsUse(minutesAgo(150), "PutKeyPolicy", ADMIN_H),
      kmsUse(minutesAgo(140), "CreateGrant", ADMIN_H),
      kmsUse(minutesAgo(130), "DisableKey", ADMIN_H),
      kmsUse(minutesAgo(100), "CancelKeyDeletion", ADMIN_H),
    ];
    expect(run(input(managed))).toEqual([]);
  });
});

describe("V-016 lineage — sessions outlive the key that minted them", () => {
  it("a federation session minted before the deactivation and used after it is POST_REVOCATION_LINEAGE", () => {
    const events = sessionOutlivesKey();
    const f = only(run(input(events)));
    expect(f.facts).toMatchObject({
      code: "POST_REVOCATION_LINEAGE",
      subject_h: SESSION_KEY_H,
      root_subject_h: ALICE_KEY_H,
      principal_h: FEDERATED_H,
      lineage_depth: 1,
      revocation_origin: "event",
      successes: 2,
    });
    // The revocation, the mint that links the session to the key, then the uses.
    expect(f.evidence.map((c) => c.ref)).toEqual([events[1], events[0], events[2], events[3]].map((e) => e?.tid));
    expect(f.attack.attck).toContain("T1550.001");
  });

  it("follows a chain: key → federation session → role session, the shallowest link credited", () => {
    const roleKey = h("asia:role-from-federation");
    const events = [
      mintSession(minutesAgo(300)),
      federatedCall(minutesAgo(280), SESSION_KEY_H, {
        source: "sts.amazonaws.com",
        name: "AssumeRole",
        read_only: false,
        response_key_h: roleKey,
      }),
      revokeKey(minutesAgo(200)),
      {
        ...roleSessionCall(minutesAgo(100)),
        principal: { ...roleSessionCall(minutesAgo(100)).principal, access_key_h: roleKey },
      },
    ];
    const f = only(run(input(events)));
    expect(f.facts).toMatchObject({ code: "POST_REVOCATION_LINEAGE", subject_h: roleKey, lineage_depth: 2 });
  });

  it("a session minted by a key nobody revoked is nobody's lineage", () => {
    expect(run(input([mintSession(minutesAgo(300)), federatedCall(minutesAgo(100))]))).toEqual([]);
  });
});

describe("V-016 operator and history revocations (I6: 30 days)", () => {
  it("policy role and KMS revocations and a resolved revocation-class finding all re-open on a success", () => {
    const fs = run(input([], policyAndHistory()));
    expect(codes(fs)).toEqual(["POST_REVOCATION_USE", "POST_REVOCATION_USE", "POST_REVOCATION_USE"]);
    expect(fs.map((f) => f.facts.revocation_origin).sort()).toEqual(["history", "policy", "policy"]);
    const role = fs.find((f) => f.facts.subject_h === ROLE_H);
    expect(role?.facts).toMatchObject({ revocation_kind: "role", principal_h: ROLE_SESSION_H });
    // No window event revoked these: the uses alone are cited.
    for (const f of fs) expect(f.evidence.length).toBeGreaterThan(0);
  });

  it("forgets a revocation after 30 days, and never reads one dated in the future", () => {
    const old = { policy: { revocations_h: [policyRevocation("role", ROLE_H, daysAgo(31))] } } as Partial<Input>;
    expect(run(input([roleSessionCall(minutesAgo(5))], old))).toEqual([]);
    const ahead = { policy: { revocations_h: [policyRevocation("role", ROLE_H, daysAgo(-1))] } } as Partial<Input>;
    expect(run(input([roleSessionCall(minutesAgo(5))], ahead))).toEqual([]);
  });

  it("a session revocation names one session: other sessions of the same role are not it", () => {
    const sess = {
      policy: { revocations_h: [policyRevocation("session", ROLE_SESSION_H, daysAgo(1))] },
    } as Partial<Input>;
    expect(only(run(input([roleSessionCall(minutesAgo(5))], sess))).facts.revocation_kind).toBe("session");
    const other = {
      policy: { revocations_h: [policyRevocation("session", h("arn:assumed-role/ops/s2"), daysAgo(1))] },
    };
    expect(run(input([roleSessionCall(minutesAgo(5))], other as Partial<Input>))).toEqual([]);
  });

  it("a user revocation reaches the user's own calls and the sessions it issued", () => {
    const user = { policy: { revocations_h: [policyRevocation("user", ALICE_H, daysAgo(1))] } } as Partial<Input>;
    const fs = run(input([aliceCall(minutesAgo(30)), federatedCall(minutesAgo(20))], user));
    expect(fs.map((f) => f.facts.principal_h).sort()).toEqual([ALICE_H, FEDERATED_H].sort());
  });
});

describe("V-016 coverage (I9: proof or silence)", () => {
  it("under a lookup source a revocation in the window raises one UNOBSERVED marker per account, nothing else", () => {
    const lookup = { ...CWLOGS, cloudtrail_source: "lookup" as const };
    const fs = run(baseInput({ events: [revokeKey(minutesAgo(30))], run: lookup }));
    const f = only(fs);
    expect(f.state).toBe("UNOBSERVED");
    expect(f.title).toBe(TITLES.POST_REVOCATION_UNOBSERVED);
    expect(f.facts).toMatchObject({ code: "POST_REVOCATION_UNOBSERVED", revocations: 1, from_window: 1 });
    expect(f.coverage_note).toBeDefined();
    // The same window read from CloudWatch Logs states nothing: no success followed.
    expect(run(input([revokeKey(minutesAgo(30))]))).toEqual([]);
  });

  it("the marker counts the policy and history revocations beside the window's own", () => {
    const lookup = { ...CWLOGS, cloudtrail_source: "lookup" as const };
    const policy = { revocations_h: [policyRevocation("user", BOB_H, daysAgo(1))] };
    const fs = run(baseInput({ events: [revokeKey(minutesAgo(30))], run: lookup, policy } as Partial<Input>));
    expect(only(fs).facts).toMatchObject({ revocations: 2, from_window: 1, from_policy: 1, from_history: 0 });
  });

  it("the engine holds the rule UNOBSERVED when the events receipt failed", () => {
    const fixture = loadRuleFixture(V016.fixtures.empty[0] as string);
    expect(runFixture(V016, fixture).failures).toEqual([]);
  });
});

describe("V-016 contract", () => {
  it("is registered, never-quiet shaped (critical band, no deployer reading) and matches its catalog row", () => {
    expect(RULES.map((r) => r.id)).toContain("V-016");
    expect(V016.band).toEqual(["critical", "critical"]);
    expect(ruleContractViolations(V016)).toEqual([]);
    expect(catalogMismatches(V016, catalogEntry(loadCatalog(), "V-016"))).toEqual([]);
  });

  it("a deployer's session is judged like anyone's: the revocation is a fact about the credential (I7)", () => {
    const deployer: EventRecord = aliceCall(minutesAgo(30), { is_deployer: true });
    expect(only(run(input([revokeKey(minutesAgo(60)), deployer]))).facts.code).toBe("POST_REVOCATION_USE");
  });

  it("an unrelated identity's calls never join a revoked subject", () => {
    const other = event({ time: minutesAgo(5), principal_h: BOB_H, access_key_h: h("akia:bob") });
    expect(run(input([revokeKey(minutesAgo(60)), other]))).toEqual([]);
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V016.fixtures.positive, ...V016.fixtures.negative, ...V016.fixtures.empty].sort();
    expect(V016_FIXTURES.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of V016_FIXTURES) {
      const loaded = loadRuleFixture(path);
      expect(loaded.name).toBe(fixture.name);
      expect(runFixture(V016, loaded).failures).toEqual([]);
    }
  });
});

it("only clears the automatic-source gap when all of the account's windows are streamed", () => {
  const revoke = revokeKey(minutesAgo(30));
  const window = {
    account: revoke.account,
    region: revoke.region,
    from: minutesAgo(60),
    to: minutesAgo(0),
    source: "cwlogs" as const,
  };
  const automatic = { ...CWLOGS, cloudtrail_source: "auto" as const };
  expect(run(baseInput({ events: [revoke], run: { ...automatic, event_windows: [window] } }))).toEqual([]);
  const mixed = run(
    baseInput({
      events: [revoke],
      run: { ...automatic, event_windows: [window, { ...window, region: "eu-west-1", source: "lookup" }] },
    }),
  );
  expect(only(mixed).state).toBe("UNOBSERVED");
});
