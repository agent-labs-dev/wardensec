import { describe, expect, it } from "vitest";
import { property, type Rand, seededRng } from "../testing/rng.js";
import {
  actorValues,
  coverPrincipals,
  FOLLOWUP_WINDOW_HOURS,
  type ResolveContext,
  type ResolvedRead,
  resolveRead,
} from "./followup.js";
import { FollowUpRead } from "./turn.js";

// acceptance: the closed follow-up reads resolved from handles by code, safe values only, embers refused, window caps,
// and no tip-off: in a suspected case no request carries an actor's identifier.

const KEY = "AKIAABCDEFGHIJKLMNOP";
const EMBER_KEY = "AKIAEMBEREMBEREMBERX";
const USER_ARN = "arn:aws:iam::123456789012:user/alice";
const ROLE_ARN = "arn:aws:iam::123456789012:role/deploy";
const EMBER_ARN = "arn:aws:iam::123456789012:user/ember-admin";
const PRINCIPAL_ID = "AIDAABCDEFGHIJKLMNOPQ";
const CLUSTER_ARN = "arn:aws:eks:us-east-1:123456789012:cluster/prod";
const K8S = "system:serviceaccount:default:builder";
const ENI = "eni-0123456789abcdef0";
const ADDR = "203.0.113.7";
const BUCKET_ARN = "arn:aws:s3:::payroll";

// The run's side table: handle -> the value code resolves it to.
const TABLE: Record<string, string> = {
  "cred-1": KEY,
  "cred-2": EMBER_KEY,
  "cred-3": "AKIA' OR 1=1 --XXXXXX",
  "user-1": USER_ARN,
  "user-2": ROLE_ARN,
  "user-3": EMBER_ARN,
  "user-4": PRINCIPAL_ID,
  "user-5": 'arn:aws:iam::123456789012:user/x" | stats count(*)',
  "res-1": CLUSTER_ARN,
  "res-2": BUCKET_ARN,
  "STR#1": K8S,
  "STR#2": "system:unrecorded",
  "net-1": ENI,
  "net-2": ADDR,
  "net-3": "203.0.113.7; rm -rf /",
};

function ctx(over: Partial<ResolveContext> = {}): ResolveContext {
  return {
    urgency: "suspected",
    lookup: (h) => TABLE[h],
    closure: new Set(Object.keys(TABLE)),
    k8s_identities: new Set([K8S]),
    embers: new Set([EMBER_KEY, EMBER_ARN]),
    ...over,
  };
}

const W = (hours: number) => {
  const to = new Date(Date.parse("2026-10-20T12:00:00Z") + (hours - 1) * 3_600_000).toISOString().slice(0, 13);
  return { from: "2026-10-20T12", to };
};
const read = (v: unknown) => FollowUpRead.parse(v);
const code = (r: ReturnType<typeof resolveRead>) => (r.ok ? "ok" : r.code);

describe("follow-up reads: values", () => {
  it("resolves each handle to a value of its exact format and refuses anything else as FOLLOWUP_UNSAFE_VALUE", () => {
    expect(code(resolveRead(read({ read: "trail.by_credential", credential: "cred-1", window: W(2) }), ctx()))).toBe(
      "ok",
    );
    expect(code(resolveRead(read({ read: "trail.by_credential", credential: "cred-3", window: W(2) }), ctx()))).toBe(
      "FOLLOWUP_UNSAFE_VALUE",
    );
    // A principal ARN where a credential belongs is the wrong format too.
    expect(code(resolveRead(read({ read: "trail.by_credential", credential: "user-1", window: W(2) }), ctx()))).toBe(
      "FOLLOWUP_UNSAFE_VALUE",
    );
    for (const p of ["user-1", "user-2", "user-4"])
      expect(code(resolveRead(read({ read: "trail.by_principal", principal: p, window: W(2) }), ctx()))).toBe("ok");
    expect(code(resolveRead(read({ read: "trail.by_principal", principal: "user-5", window: W(2) }), ctx()))).toBe(
      "FOLLOWUP_UNSAFE_VALUE",
    );
    expect(code(resolveRead(read({ read: "flow.by_eni", network: "net-1", window: W(2) }), ctx()))).toBe("ok");
    expect(code(resolveRead(read({ read: "flow.by_addr", network: "net-2", window: W(2) }), ctx()))).toBe("ok");
    expect(code(resolveRead(read({ read: "flow.by_addr", network: "net-3", window: W(2) }), ctx()))).toBe(
      "FOLLOWUP_UNSAFE_VALUE",
    );
    expect(code(resolveRead(read({ read: "flow.by_eni", network: "net-2", window: W(2) }), ctx()))).toBe(
      "FOLLOWUP_UNSAFE_VALUE",
    );
  });

  it("takes a Kubernetes identity only when the evidence store recorded it, and in its narrow alphabet", () => {
    const eks = (identity: string) =>
      resolveRead(read({ read: "eksaudit.by_identity", cluster: "res-1", identity, window: W(6) }), ctx());
    expect(code(eks("STR#1"))).toBe("ok");
    expect(code(eks("STR#2"))).toBe("FOLLOWUP_UNSAFE_VALUE");
    const upper = ctx({ k8s_identities: new Set(["System:Bad Name"]), lookup: () => "System:Bad Name" });
    expect(
      code(
        resolveRead(read({ read: "eksaudit.by_identity", cluster: "res-1", identity: "STR#1", window: W(1) }), upper),
      ),
    ).toBe("FOLLOWUP_UNSAFE_VALUE");
  });

  it("refuses a handle the case has not seen or the table never issued", () => {
    const r = read({ read: "trail.by_credential", credential: "cred-9", window: W(1) });
    expect(code(resolveRead(r, ctx({ closure: new Set([...Object.keys(TABLE), "cred-9"]) })))).toBe(
      "FOLLOWUP_UNSAFE_VALUE",
    );
    expect(code(resolveRead(read({ read: "iam.entity", subject: "user-1" }), ctx({ closure: new Set() })))).toBe(
      "FOLLOWUP_UNSAFE_VALUE",
    );
  });

  it("holds the window: 24 hours for the trail, 6 for EKS audit and flow, never inverted", () => {
    expect(FOLLOWUP_WINDOW_HOURS["trail.by_credential"]).toBe(24);
    expect(FOLLOWUP_WINDOW_HOURS["flow.by_eni"]).toBe(6);
    const trail = (h: number) =>
      resolveRead(read({ read: "trail.by_names", names: ["StopLogging"], window: W(h) }), ctx());
    expect(code(trail(24))).toBe("ok");
    expect(code(trail(25))).toBe("FOLLOWUP_WINDOW");
    const flow = (h: number) => resolveRead(read({ read: "flow.by_eni", network: "net-1", window: W(h) }), ctx());
    expect(code(flow(6))).toBe("ok");
    expect(code(flow(7))).toBe("FOLLOWUP_WINDOW");
    const inverted = { from: "2026-10-20T12", to: "2026-10-20T11" };
    expect(code(resolveRead(read({ read: "flow.by_eni", network: "net-1", window: inverted }), ctx()))).toBe(
      "FOLLOWUP_WINDOW",
    );
    expect(
      code(
        resolveRead(
          read({ read: "flow.by_eni", network: "net-1", window: { from: "2026-02-30T01", to: "2026-03-01T01" } }),
          ctx(),
        ),
      ),
    ).toBe("FOLLOWUP_WINDOW");
  });
});

describe("follow-up reads: embers", () => {
  it("refuses any read whose parameters resolve to an ember, in either urgency", () => {
    for (const urgency of ["suspected", "active_attack"] as const) {
      const c = ctx({ urgency });
      const reads = [
        { read: "trail.by_credential", credential: "cred-2", window: W(1) },
        { read: "trail.by_principal", principal: "user-3", window: W(1) },
        { read: "iam.entity", subject: "user-3" },
        { read: "iam.simulate", principal: "user-3", actions: ["iam:CreateAccessKey"], resources: [] },
        { read: "iam.simulate", principal: "user-1", actions: ["iam:CreateAccessKey"], resources: ["user-3"] },
      ];
      for (const r of reads) expect(code(resolveRead(read(r), c)), JSON.stringify(r)).toBe("FOLLOWUP_EMBER");
    }
  });
});

// A random read over the table's handles, valid in shape.
function randomRead(r: Rand): FollowUpRead {
  const h = (prefix: string) => r.pick(Object.keys(TABLE).filter((k) => k.startsWith(prefix)));
  const w = W(r.int(1, 6));
  return read(
    r.pick([
      () => ({ read: "trail.by_credential", credential: h("cred-"), window: w }),
      () => ({ read: "trail.by_principal", principal: h("user-"), window: w }),
      () => ({ read: "trail.by_names", names: [r.pick(["StopLogging", "CreateAccessKey"])], window: w }),
      () => ({ read: "eksaudit.by_identity", cluster: "res-1", identity: h("STR#"), window: w }),
      () => ({ read: "flow.by_eni", network: h("net-"), window: w }),
      () => ({ read: "flow.by_addr", network: h("net-"), window: w }),
      () => ({ read: "iam.entity", subject: r.pick([h("user-"), h("cred-")]) }),
      () => ({
        read: "iam.simulate",
        principal: h("user-"),
        actions: ["iam:CreateAccessKey", "s3:GetObject"],
        resources: r.chance(0.5) ? ["res-2"] : [],
      }),
    ])(),
  );
}

describe("follow-up reads: no tip-off", () => {
  it("in a suspected case no request names an actor: window-only queries, stored events, the sweep's cache (property)", () => {
    let resolved = 0;
    property({ seed: 0xa608, runs: 2000 }, (r) => {
      const res = resolveRead(randomRead(r), ctx({ urgency: "suspected" }));
      if (!res.ok) return;
      resolved += 1;
      const wire = JSON.stringify(res.plan.requests);
      for (const v of [...actorValues(res.plan), ...Object.values(TABLE)]) {
        if (v === CLUSTER_ARN) continue;
        expect(wire, `${res.plan.read} ${v}`).not.toContain(v);
      }
      for (const req of res.plan.requests)
        expect(["store", "insights", "lookup_names", "sweep_cache"]).toContain(req.api);
    });
    expect(resolved).toBeGreaterThan(500);
  });

  it("makes targeted requests only for an active attack", () => {
    const by = (urgency: "suspected" | "active_attack", v: unknown): ResolvedRead => {
      const res = resolveRead(read(v), ctx({ urgency }));
      if (!res.ok) throw new Error(res.code);
      return res.plan;
    };
    const cred = { read: "trail.by_credential", credential: "cred-1", window: W(2) };
    expect(by("active_attack", cred).requests).toContainEqual(
      expect.objectContaining({ api: "lookup_events", attribute: "AccessKeyId", value: KEY }),
    );
    expect(JSON.stringify(by("suspected", cred).requests)).not.toContain(KEY);
    const ent = { read: "iam.entity", subject: "user-1" };
    expect(by("active_attack", ent).requests).toEqual([{ api: "iam_entity", arn: USER_ARN }]);
    expect(by("suspected", ent).requests).toEqual([{ api: "sweep_cache" }]);
    const sim = { read: "iam.simulate", principal: "user-2", actions: ["iam:PassRole"], resources: ["res-2"] };
    expect(by("active_attack", sim).requests).toEqual([
      { api: "simulate", principal_arn: ROLE_ARN, actions: ["iam:PassRole"], resource_arns: [BUCKET_ARN] },
    ]);
    expect(by("suspected", sim).requests).toEqual([{ api: "sweep_cache" }]);
  });

  it("rides three distinct cover principals on every tick, drawn from the candidates", () => {
    const all = Array.from({ length: 20 }, (_, i) => `arn:aws:iam::123456789012:role/r${i}`);
    property({ seed: 0xa6081, runs: 200 }, (r) => {
      const c = coverPrincipals(all, () => r.float());
      expect(c).toHaveLength(3);
      expect(new Set(c).size).toBe(3);
      for (const p of c) expect(all).toContain(p);
    });
    expect(coverPrincipals(all.slice(0, 2), seededRng(1))).toHaveLength(2);
  });
});
