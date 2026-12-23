import { describe, expect, it } from "vitest";
import type { ExactTarget } from "../defend/case-input.js";
import { ACCOUNT, RUN_ID } from "../model/__fixtures__/samples.js";
import type { Handle } from "../model/primitives.js";
import { property, type Rand } from "../testing/rng.js";
import { instanceTarget, keyTarget, podTarget, roleTarget, userTarget } from "../verifier/testing/case-input.js";
import { ACTOR_KINDS, ACTOR_ROLES, type Actor, type ActorId, type ActorKind } from "./actor.js";
import type { CaseStatement } from "./casefile.js";
import type { Claim, CodeClaim } from "./claims.js";
import { buildPlanRequest, type CasePlanRequest, type PlanRequestInput, statementIdOf } from "./planreq.js";
import type { CodeStatement } from "./status.js";
import { buildEvidenceStore, type EvidenceStoreInput } from "./store.js";

// property: no linked-only actor ever appears in `CasePlanRequest.requests`, whatever the statements say
// about it; every item is a lineage actor's own exact target with a confirmed statement behind it; every identity actor
// is either asked for or told why not; the request does not depend on input order.

const STORE = buildEvidenceStore({
  run_id: RUN_ID,
  profile: "full",
  aws_now: "2026-09-08T09:10:00Z",
  horizon: "2026-09-08T09:00:00Z",
  evidence: [],
  events: [],
  findings: [],
  history: { baseline: [], resolved: [] },
  aggregates: null,
  coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
} as EvidenceStoreInput);

const NETWORK: ReadonlySet<ActorKind> = new Set(["source_ip", "asn", "user_agent"]);
const handleOf = (kind: ActorKind, n: number): Handle =>
  (kind === "principal"
    ? `user-${n}`
    : kind === "access_key"
      ? `cred-${n}`
      : kind === "session"
        ? `sess-${n}`
        : `res-${n}`) as Handle;

function exactFor(r: Rand, kind: ActorKind, n: number): ExactTarget | undefined {
  if (r.chance(0.15)) return undefined;
  switch (kind) {
    case "principal":
      return r.chance(0.5)
        ? { kind: "iam.user", target: userTarget(`u${n}`, ACCOUNT) }
        : { kind: "iam.role", target: roleTarget(`r${n % 3}`, ACCOUNT) };
    case "access_key":
      return { kind: "iam.access_key", target: keyTarget(`u${n % 4}`, `k${n}`, ACCOUNT) };
    case "session":
      return r.chance(0.5)
        ? { kind: "sts.session", issuer: roleTarget(`r${n % 3}`, ACCOUNT) }
        : { kind: "sts.session", issuer: userTarget(`u${n % 4}`, ACCOUNT) };
    case "workload":
      return r.chance(0.7)
        ? {
            kind: "ec2.instance",
            target: instanceTarget(`i-0123456789abcde${(n % 16).toString(16)}`, ACCOUNT),
            vpc_id: "vpc-0123456789abcdef0",
            role: r.chance(0.8) ? roleTarget(`r${n % 3}`, ACCOUNT) : null,
          }
        : { kind: "k8s.pod", target: podTarget(`p${n}`), node: null, role: roleTarget(`r${n % 3}`, ACCOUNT) };
    case "source_ip":
      return { kind: "ip", address: `203.0.113.${n % 250}` };
    default:
      return undefined;
  }
}

interface World {
  readonly input: PlanRequestInput;
  readonly linked: ReadonlySet<ActorId>;
}

function world(r: Rand): World {
  const actors: Actor[] = [];
  const exact: Record<string, ExactTarget> = {};
  const n = r.int(1, 24);
  for (let i = 0; i < n; i++) {
    const kind = r.pick(ACTOR_KINDS);
    const actor_id = `a/x${i}` as ActorId;
    actors.push({
      actor_id,
      kind,
      value: handleOf(kind, i),
      first_seen: "2026-09-08T08:00:00.000Z",
      last_seen: "2026-09-08T08:30:00.000Z",
      entry: r.chance(0.4) ? "linked" : "lineage",
      role_in_case: r.pick(ACTOR_ROLES),
      evidence: [],
    });
    const x = exactFor(r, kind, i);
    if (x !== undefined) exact[actor_id] = x;
  }
  const pickHandle = (): string => r.pick(actors).value;
  const statements: CaseStatement[] = [];
  const code: CodeStatement[] = [];
  const status = (): CaseStatement["status"] => (r.chance(0.75) ? "confirmed" : r.pick(["undecidable", "rejected"]));
  for (let i = r.int(0, 20); i > 0; i--) {
    const pick = r.int(0, 3);
    const claim: Claim =
      pick === 0
        ? ({ t: "minted", parent: pickHandle(), child: pickHandle() } as Claim)
        : pick === 1
          ? ({ t: "did", actor: pickHandle(), action: "ListUsers", at: "2026-09-08T08" } as Claim)
          : pick === 2
            ? ({ t: "same_source", a: pickHandle(), b: pickHandle() } as unknown as Claim)
            : ({ t: "escalates", principal: pickHandle(), via: "AttachUserPolicy" } as unknown as Claim);
    statements.push({ claim, status: status(), proposed_by: r.chance(0.3) ? "t4" : "code", cites: [] });
  }
  for (let i = r.int(0, 8); i > 0; i--) {
    const claim = { t: "seen_active", subject: pickHandle() } as CodeClaim;
    code.push({ claim, status: status(), cites: [] });
  }
  return {
    input: {
      case: { case_id: "f".repeat(64) as never, status: r.pick(["active_attack", "suspected"]), findings: [], actors },
      case_sha256: "c".repeat(64),
      built_at: "2026-09-08T09:10:00.000Z",
      statements,
      code,
      exact,
      protected_arns: r.chance(0.2) ? [String(roleTarget("r0", ACCOUNT).arn)] : [],
    },
    linked: new Set(actors.filter((a) => a.entry === "linked").map((a) => a.actor_id)),
  };
}

const build = (w: World): CasePlanRequest => buildPlanRequest(w.input, STORE) as CasePlanRequest;

describe("CasePlanRequest properties", () => {
  it("never puts a linked-only actor in the requests", () => {
    let asked = 0;
    let linkedNamed = 0;
    property({ seed: 808, runs: 400 }, (r) => {
      const w = world(r);
      const q = build(w);
      asked += q.requests.length;
      linkedNamed += q.not_suggested.filter((x) => x.reason === "linked").length;
      for (const it of q.requests) expect(w.linked.has(it.actor_id)).toBe(false);
    });
    // Not vacuous: the worlds do ask for things, and do carry linked actors.
    expect(asked).toBeGreaterThan(100);
    expect(linkedNamed).toBeGreaterThan(100);
  });

  it("targets only a lineage actor's own exact target, with a confirmed statement behind each item", () => {
    property({ seed: 809, runs: 400 }, (r) => {
      const w = world(r);
      const q = build(w);
      const confirmed = new Set([
        ...w.input.statements.filter((s) => s.status === "confirmed").map((s) => statementIdOf(s.claim)),
        ...w.input.code.filter((s) => s.status === "confirmed").map((s) => statementIdOf(s.claim)),
      ]);
      for (const [i, it] of q.requests.entries()) {
        const a = w.input.case.actors.find((x) => x.actor_id === it.actor_id);
        expect(a?.entry).toBe("lineage");
        const x = w.input.exact[it.actor_id];
        const own = x?.kind === "sts.session" ? x.issuer : x !== undefined && "target" in x ? x.target : undefined;
        expect(it.target).toEqual(own);
        expect(it.action === "aws.ec2.instance.isolate").toBe(a?.kind === "workload");
        expect(q.because[i]?.length ?? 0).toBeGreaterThan(0);
        for (const s of q.because[i] ?? []) expect(confirmed.has(s)).toBe(true);
        expect(w.input.protected_arns).not.toContain(String(it.target.arn));
      }
    });
  });

  it("accounts for every identity actor, and keeps network actors as context", () => {
    property({ seed: 810, runs: 300 }, (r) => {
      const w = world(r);
      const q = build(w);
      const asked = new Set(q.requests.map((x) => x.actor_id));
      const told = new Set(q.not_suggested.map((x) => x.actor_id));
      const context = new Set(q.context.map((x) => x.actor_id));
      for (const a of w.input.case.actors) {
        if (NETWORK.has(a.kind)) {
          expect(context.has(a.actor_id) && !asked.has(a.actor_id) && !told.has(a.actor_id)).toBe(true);
        } else {
          expect(asked.has(a.actor_id) !== told.has(a.actor_id), a.actor_id).toBe(true);
        }
      }
    });
  });

  it("does not depend on the order actors and statements arrive in", () => {
    property({ seed: 811, runs: 200 }, (r) => {
      const w = world(r);
      const shuffled: World = {
        ...w,
        input: {
          ...w.input,
          case: { ...w.input.case, actors: r.shuffle(w.input.case.actors) },
          statements: r.shuffle(w.input.statements),
          code: r.shuffle(w.input.code),
        },
      };
      expect(build(shuffled)).toEqual(build(w));
    });
  });

  it("is unmoved by linked actors and whatever statements name them", () => {
    property({ seed: 812, runs: 200 }, (r) => {
      const w = world(r);
      const lineageOnly: World = {
        ...w,
        input: {
          ...w.input,
          case: { ...w.input.case, actors: w.input.case.actors.filter((a) => a.entry === "lineage") },
        },
      };
      expect(build(w).requests).toEqual(build(lineageOnly).requests);
    });
  });
});
