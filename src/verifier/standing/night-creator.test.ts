import { describe, expect, it } from "vitest";
import {
  ACCT,
  at,
  createAccessKey,
  event,
  type Raw,
  role,
  user,
  uuid,
} from "../../rules/clauses/__fixtures__/trail.js";
import { type CreatorBaselines, creatorOf, judgeCreator, type Seen } from "../../rules/clauses/creator.js";
import { delivered, MemorySlots, nightCtx, order } from "./__fixtures__/night.js";
import { evaluateNightWatch, type NightDecision } from "./night-watch.js";

// A firing freezes only when its creator is unusual by the sweep's baselines or by the record itself, and is not on the
// order's signed automation list; otherwise night watch builds the plan, pages and holds.

const PIPELINE = `arn:aws:iam::${ACCT}:role/deploy-pipeline`;
const ROTATOR = `arn:aws:iam::${ACCT}:role/key-rotation`;

function baselines(over: Partial<Record<"creations" | "network" | "nightActivity", Seen>> = {}): CreatorBaselines {
  const of = (k: keyof typeof over): Seen => (Object.hasOwn(over, k) ? (over[k] ?? null) : "seen");
  return { creations: () => of("creations"), network: () => of("network"), nightActivity: () => of("nightActivity") };
}

/** A role session minting a key on bob at 02:00Z (inside the 22:00 to 07:00 window). */
const mintBy = (roleName: string, s = 0): Raw =>
  createAccessKey(role(roleName), "bob", { eventTime: at(s), eventID: uuid() });

function decide(trigger: Raw, c: Parameters<typeof nightCtx>[1] = {}, o = order()): Promise<NightDecision> {
  return evaluateNightWatch(delivered(trigger), [], nightCtx(o, c), new MemorySlots());
}

const holds = (d: NightDecision) => (d.outcome === "ignore" ? [d.why] : d.held.map((h) => `${h.role}:${h.hold}`));

describe("a creator with history pages and holds", () => {
  it("a 02:00 deploy by a pipeline that has made keys, from this network, at night before: held and paged", async () => {
    const d = await decide(mintBy("deploy-pipeline"), { creator: baselines() });
    expect(d.outcome).toBe("hold");
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(d.fire).toEqual([]);
    expect(holds(d)).toEqual(["offspring:creator_usual", "origin:origin"]);
    expect(d.alarms).toContain("DEFEND_ORDER_HELD");
    expect(d.creator).toEqual({ unusual: false, why: "has_history" });
    // A hold that acts on nothing claims nothing, so another order may still act on the same event.
    expect(d.slots).toEqual([]);
  });

  it("the same pipeline's first key in 30 days, or from a network it never used, or its first night: freezes", async () => {
    for (const [signal, b] of [
      ["first_creation_30d", baselines({ creations: "new" })],
      ["new_network", baselines({ network: "new" })],
      ["first_night_activity_30d", baselines({ nightActivity: "new" })],
    ] as const) {
      const d = await decide(mintBy("deploy-pipeline"), { creator: b });
      expect(d.outcome, signal).toBe("fire");
      if (d.outcome === "ignore") throw new Error(d.why);
      expect(d.creator).toEqual({ unusual: true, signals: [signal] });
      expect(d.fire.map((t) => t.target.kind)).toEqual(["access_key"]);
    }
  });

  it("holds when the baselines cannot be read and the record shows nothing unusual", async () => {
    const unread = await decide(mintBy("deploy-pipeline"), { creator: null });
    expect(holds(unread)).toEqual(["offspring:creator_unknown", "origin:origin"]);
    const partial = await decide(mintBy("deploy-pipeline"), { creator: baselines({ network: null }) });
    expect(holds(partial)).toEqual(["offspring:creator_unknown", "origin:origin"]);
    const throwing: CreatorBaselines = {
      ...baselines(),
      creations: () => {
        throw new Error("store down");
      },
    };
    expect(holds(await decide(mintBy("deploy-pipeline"), { creator: throwing }))[0]).toBe("offspring:creator_unknown");
  });

  it("a person without MFA is unusual from the record alone when the history cannot answer, never over history", async () => {
    // A creator with history never triggers a freeze, so the record's signal decides only without it.
    const console = (extra: Raw = {}) =>
      createAccessKey({ ...user("alice", "ASIAEXAMPLE000000001"), ...extra }, "bob", {
        eventTime: at(0),
        eventID: uuid(),
      });
    const d = await decide(console(), { creator: null });
    expect(d.outcome).toBe("fire");
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(d.creator).toEqual({ unusual: true, signals: ["human_without_mfa"] });
    // The same person with history is held, MFA or not.
    expect(holds(await decide(console(), { creator: baselines() }))[0]).toBe("offspring:creator_usual");
    const withMfa = console({ sessionContext: { attributes: { mfaAuthenticated: "true", creationDate: at(-60) } } });
    expect(holds(await decide(withMfa, { creator: baselines() }))[0]).toBe("offspring:creator_usual");
  });

  it("a 02:00 rotation job running as an IAM user with an access key, with history, is held, not frozen", async () => {
    const job = createAccessKey(user("rotation-bot"), "bob", { eventTime: at(0), eventID: uuid() });
    expect(creatorOf(job).human).toBe(false);
    expect(holds(await decide(job, { creator: baselines() }))[0]).toBe("offspring:creator_usual");
    // Without readable history, an access-key call is not a person without MFA either: held as unknown.
    expect(holds(await decide(job, { creator: null }))[0]).toBe("offspring:creator_unknown");
  });
});

describe("automation never fires", () => {
  it("a rotation job on the order's automation list never freezes, unusual or not, and is held every time", async () => {
    const o = order({ automation: [ROTATOR] });
    for (const b of [baselines(), baselines({ creations: "new", network: "new", nightActivity: "new" }), null]) {
      const d = await decide(mintBy("key-rotation"), { creator: b }, o);
      expect(d.outcome).toBe("hold");
      if (d.outcome === "ignore") throw new Error(d.why);
      expect(d.fire).toEqual([]);
      expect(holds(d)).toEqual(["offspring:automation", "origin:origin"]);
    }
    expect(judgeCreator(mintBy("key-rotation"), o, baselines({ creations: "new" }), 0)).toEqual({
      unusual: false,
      why: "automation",
    });
  });

  it("matches the automation list by the role behind a session or by the caller's own ARN, nothing looser", () => {
    const byUser = order({ automation: [`arn:aws:iam::${ACCT}:user/alice`] });
    expect(judgeCreator(createAccessKey(user("alice"), "bob"), byUser, null, 0)).toMatchObject({ why: "automation" });
    const prefix = order({ automation: [`arn:aws:iam::${ACCT}:role/key`] });
    expect(judgeCreator(mintBy("key-rotation"), prefix, baselines({ creations: "new" }), 0).unusual).toBe(true);
  });
});

describe("the creator, from what AWS wrote", () => {
  it("is the role behind a session, the network only when it is an address, and SSO sessions are people", () => {
    expect(creatorOf(mintBy("deploy-pipeline"))).toEqual({
      principal: PIPELINE,
      network: "203.0.113.9",
      human: false,
      mfa: false,
    });
    const viaService = event({
      userIdentity: role("deploy-pipeline"),
      sourceIPAddress: "cloudformation.amazonaws.com",
    });
    expect(creatorOf(viaService).network).toBeNull();
    const sso = role("x");
    const issuer = (sso.sessionContext as Raw).sessionIssuer as Raw;
    issuer.arn = `arn:aws:iam::${ACCT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef`;
    expect(creatorOf(event({ userIdentity: sso })).human).toBe(true);
  });

  it("an always-on order has no night baseline to ask", () => {
    const asked: string[] = [];
    const spy: CreatorBaselines = {
      creations: () => {
        asked.push("creations");
        return "seen";
      },
      network: () => {
        asked.push("network");
        return "seen";
      },
      nightActivity: () => {
        asked.push("night");
        return "new";
      },
    };
    expect(judgeCreator(mintBy("p"), order({ window: { mode: "always" } }), spy, 0)).toEqual({
      unusual: false,
      why: "has_history",
    });
    expect(asked).toEqual(["creations", "network"]);
  });
});
