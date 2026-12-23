import { describe, expect, it } from "vitest";
import { type ActVector, contextOf, loadActVectors } from "../testing/act-vectors.js";
import { ACT_CHECKS, type ActCheck, type ActContext, type ActJudgement, judgeAct } from "./checks.js";

// (defend 6, `checks.mutation.test.ts`). Every entry of ACT_CHECKS is needed: disable it alone, and at least one
// adversarial vector in `src/verifier/__vectors__/acts/` escapes refusal. A check no vector needs fails the build, so a
// check appended without its vectors fails here too.
//
// "Disabled" keeps the dataflow and drops the gate: the check refuses and waits nothing. Two checks also hand state to
// the end of the judge, so their mutants hand on the permissive value: signatures counts every signature as presented
// (unverified), and quorum declares the act's signers met. A mutant that throws is not an acceptance (the judge fails
// closed); a vector "escapes" when the mutant's outcome is not `refused` and differs from the vector's expectation,
// so an act left waiting for a quorum it could never honestly reach counts as escaped too.

type State = Parameters<ActCheck["run"]>[1];

/** The check with its gate removed (see the header). */
function disabled(c: ActCheck): ActCheck {
  const run = (ctx: ActContext, st: State): null => {
    if (c.id === "signatures") {
      const sigs = (st.request?.sigs ?? []) as readonly { readonly credential_id?: unknown; readonly kind?: unknown }[];
      st.signers = sigs.map((s) => {
        const owner = ctx.roster.keepers.find((k) => k.credentials.some((x) => x.credential_id === s.credential_id));
        return {
          keeper_id: owner?.keeper_id ?? "k_stranger",
          credential_id: String(s.credential_id),
          kind: s.kind === "sshsig" ? "sshsig" : "webauthn",
          key_class: "synced",
          counter: 0,
          mark: { last_counter: 0, last_counter_at: 0 },
        };
      });
    }
    if (c.id === "quorum") {
      st.quorum = {
        outcome: "met",
        keepers: [...new Set(st.signers.map((s) => s.keeper_id))],
        bridge: false,
        solo: false,
        hold_s: 0,
      };
    }
    return null;
  };
  return { ...c, run };
}

function judge(v: ActVector, checks: readonly ActCheck[] = ACT_CHECKS): ActJudgement | "threw" {
  try {
    return judgeAct(contextOf(v), checks);
  } catch {
    return "threw";
  }
}

function escapes(v: ActVector, got: ActJudgement | "threw"): boolean {
  if (got === "threw" || got.outcome === "refused") return false;
  return got.outcome !== v.expect.outcome;
}

const vectors = loadActVectors();

describe("adversarial act vectors (src/verifier/__vectors__/acts/)", () => {
  it("are named once each, and every expected refusal is one its check may give", () => {
    expect(vectors.length).toBeGreaterThanOrEqual(30);
    expect(new Set(vectors.map((v) => v.name)).size).toBe(vectors.length);
    for (const v of vectors) {
      if (v.expect.outcome !== "refused") continue;
      const { check, why } = v.expect;
      expect(ACT_CHECKS.find((c) => c.n === check)?.refusals, v.name).toContain(why);
    }
  });

  it.each(vectors.map((v) => [v.name, v] as const))("%s", (_name, v) => {
    const got = judge(v);
    if (got === "threw") throw new Error(`${v.name}: the judge threw`);
    if (v.expect.outcome === "refused") expect(got).toMatchObject({ ...v.expect });
    else expect(got.outcome).toBe(v.expect.outcome);
  });
});

describe("ACT_CHECKS mutation: each check, disabled alone, lets an adversarial vector through", () => {
  const adversarial = vectors.filter((v) => v.expect.outcome !== "passed");

  it.each(ACT_CHECKS.map((c) => [`${c.n} ${c.id}`, c] as const))("check %s is needed", (_label, c) => {
    const mutant = ACT_CHECKS.map((x) => (x === c ? disabled(x) : x));
    const through = adversarial.filter((v) => escapes(v, judge(v, mutant))).map((v) => v.name);
    expect(through.length, `no vector needs check ${c.n} (${c.id})`).toBeGreaterThan(0);
  });

  // A code no vector reaches is either unreachable through the parser or declared and never returned. Both are
  // named here, so a new unreached code fails until it has its vector or its reason.
  const UNREACHED: Readonly<Record<string, string>> = {
    "4:stale": "parseActRequest already refuses a body whose life exceeds its class's span",
  };
  it("each refusal code a check names is reached by some vector, or is named as unreachable", () => {
    const reached = new Set(
      vectors.flatMap((v) => (v.expect.outcome === "refused" ? [`${v.expect.check}:${v.expect.why}`] : [])),
    );
    const missing = ACT_CHECKS.flatMap((c) => c.refusals.map((w) => `${c.n}:${w}`)).filter((k) => !reached.has(k));
    expect(missing).toEqual(Object.keys(UNREACHED));
  });
});
