import { describe, expect, it, vi } from "vitest";
import { type FoldState, fold } from "../authority/kernel/fold.js";
import { a17ReadbackRecord } from "../authority/kernel/genesiscarry.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { R6 } from "../install/copy.js";
import { ACCOUNT, DAY, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { defendTestLicense } from "../testing/license-keys.js";
import {
  DEFEND_STACK_OWED,
  defendDecided,
  defendStackOwed,
  factsOf,
  ledgerUnread,
  READBACK_OWED,
  readbackOwed,
  SUPERSEDED_BY_DISABLE,
  SUPERSEDED_BY_ENABLE,
} from "./a17-walk.js";
import type { Act, ActId } from "./act.js";
import type { BoundCatalogue } from "./catalogue.js";
import {
  A17_SUBSCRIBES_PAGER,
  type BellStack,
  bellOwed,
  type DefendBellFacts,
  PAGER_WAITS_ON_A17,
} from "./defend-bell.js";
import type { Survey, VerifyVerdict } from "./verify.js";
import { type StackState, walkOf } from "./walk.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// genesis carried Defend, a wardensec-defend stack stood from an earlier walk, and R3 read A17 done,
// so the walk never asked the terminal readback and Defend could never take effect.

const K1 = keeperId(1);
const choice: Record<string, Json> = {
  classes: ["identity", "contain"],
  scope: { accounts: [ACCOUNT], clusters: [`arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/prod-main`] },
  hold: [{ account_id: ACCOUNT, mode: "account" }],
  release_keyset_sha256: "9".repeat(64),
  settings: { breakglass: [{ arn: `arn:aws:iam::${ACCOUNT}:role/Admin`, unique_id: "AROAEXAMPLEEXAMPLE01" }] },
};

function folded(over: Record<string, Json>, readback: boolean): FoldState {
  const L = new Ledger();
  const g = L.genesis([newKey(K1)], undefined, { license: defendTestLicense(ACCOUNT, L.t - DAY), ...over });
  const base = L.input();
  const tag = readback ? { a17_readback: a17ReadbackRecord(g.hash) as string } : {};
  return fold(L.input({ commitments: { ...base.commitments, ...tag } }), L.now(0));
}

describe("readbackOwed reads the fold", () => {
  it("is owed when genesis carried Defend and no readback is recorded", () => {
    expect(readbackOwed(folded({ defend: choice }, false))).toBe(true);
  });
  it("is not owed once the readback is recorded and the choice is in effect", () => {
    expect(readbackOwed(folded({ defend: choice }, true))).toBe(false);
  });
  it("is not owed when genesis carried no Defend choice, or no Defend licence", () => {
    expect(readbackOwed(folded({}, false))).toBe(false);
    expect(readbackOwed(folded({ defend: choice, license: null }, false))).toBe(false);
  });
  it("is not owed once a later defend.disable or defend.enable supersedes the genesis choice", () => {
    const owed = folded({ defend: choice }, false);
    const off = { ...owed, defend: { ...owed.defend, off_by: "e".repeat(64) } } as FoldState;
    expect(factsOf(off).superseded).toBe(SUPERSEDED_BY_DISABLE);
    expect(readbackOwed(off)).toBe(false);
    const read = folded({ defend: choice }, true);
    const on = read.defend.on;
    expect(on?.source).toBe("genesis");
    const enabled = { ...read, defend: { ...read.defend, on: { ...on, source: "record", by: "f".repeat(64) } } };
    expect(factsOf(enabled as FoldState).superseded).toBe(SUPERSEDED_BY_ENABLE);
    expect(readbackOwed(enabled as FoldState)).toBe(false);
  });
});

describe("defendDecided: whether the plan prices Defend with Watch", () => {
  it("counts Defend signed at genesis before its readback, and once in effect", () => {
    expect(defendDecided(folded({ defend: choice }, false))).toBe(true);
    expect(defendDecided(folded({ defend: choice }, true))).toBe(true);
  });
  it("counts a defend.enable waiting out its lock", () => {
    const none = folded({}, false);
    const signed = folded({ defend: choice }, true).genesis?.defend;
    if (signed === undefined || signed === null) throw new Error("the fixture carries Defend");
    const enable = { path: "enable" as const, body_sha256: "e".repeat(64), seq: 3, apply_at_ms: null, defend: signed };
    const waiting: FoldState = { ...none, defend: { ...none.defend, pending: [enable] } };
    expect(defendDecided(waiting)).toBe(true);
  });
  it("does not count no Defend choice, or a choice carried without a Defend licence", () => {
    expect(defendDecided(folded({}, false))).toBe(false);
    const unlicensed = folded({ defend: choice, license: null }, false);
    expect(unlicensed.defend.pending.map((p) => p.path)).toContain("licence");
    expect(defendDecided(unlicensed)).toBe(false);
  });
});

const DISCLOSURE = {
  creates: [],
  modifies: [],
  retains: [],
  changes: [],
  cost: [],
  irreversible: [],
  onFailure: [],
  actions: [],
  typicalMs: 1,
};
const act = (id: string, kind: "stack" | "local", needs: string[], verifiedBy: string): Act =>
  ({
    id,
    title: `act ${id}`,
    kind,
    ...(kind === "stack"
      ? {
          stack: {
            name: `wardensec-${id.toLowerCase()}`,
            templateFile: "t.yaml",
            region: "us-east-1",
            account: ACCOUNT,
            capabilities: [],
          },
        }
      : {}),
    needs,
    optional: kind === "stack" ? true : verifiedBy === "R3",
    verifiedBy,
    disclosure: DISCLOSURE,
  }) as unknown as Act;

const ACTS = [
  act("A13", "local", [], "R12"),
  act("A16", "local", [], "R13"),
  act("A17", "stack", ["A13"], "R3"),
  act("A17b", "local", ["A17"], "R3"),
  act("A17c", "local", ["A17b"], "R3"),
];
const verdict = (v: "verified" | "pending"): VerifyVerdict =>
  ({
    verdict: v,
    result: {
      id: "R3",
      status: v === "verified" ? "done" : "waiting",
      summary: "R3 read",
      evidence: [],
      observedAt: "",
    },
  }) as VerifyVerdict;
// The estate the finding read: A16 waits on a scheduled run, R3 reads done, the Defend stack is there.
const STATES: Record<string, "verified" | "pending"> = {
  A13: "verified",
  A16: "pending",
  A17: "verified",
  A17b: "verified",
  A17c: "verified",
};
const survey: Survey = {
  states: new Map(Object.entries(STATES) as [ActId, "verified" | "pending"][]),
  verdicts: new Map(Object.entries(STATES).map(([id, s]) => [id as ActId, verdict(s)])),
  cursor: { next: null, done: [], blocked: [] },
};
const catalogue = { release: "v0", sha256: "a".repeat(64), acts: ACTS } as unknown as BoundCatalogue;
const stacks = new Map<ActId, StackState>([["A17", { known: true, status: "UPDATE_COMPLETE", id: "arn:stack" }]]);

describe("the walk with a readback owed", () => {
  it("reads A17 NOW, ahead of a waiting A16, whether or not its stack is there, and says why", () => {
    const walk = walkOf({ catalogue, survey, stacks, skipped: new Set(), readbackOwed: READBACK_OWED });
    const line = (id: string) => walk.lines.find((l) => l.act.id === id);
    expect(walk.cursor).toBe("A17");
    expect(line("A17")?.state).toBe("now");
    expect(line("A17")?.why).toContain("has not read your signature back");
    expect(line("A17b")?.state).toBe("blocked");
    expect(line("A17c")?.state).toBe("blocked");
    expect(line("A16")?.state).toBe("later");
    const without = walkOf({ catalogue, survey, stacks: new Map(), skipped: new Set(), readbackOwed: READBACK_OWED });
    expect(without.cursor).toBe("A17");
  });

  it("leaves R3 to decide once nothing is owed, and respects a skipped A17", () => {
    const walk = walkOf({ catalogue, survey, stacks, skipped: new Set(), readbackOwed: null });
    expect(walk.cursor).toBe("A16");
    expect(walk.lines.find((l) => l.act.id === "A17")?.state).toBe("done");
    const skipped = walkOf({ catalogue, survey, stacks, skipped: new Set(["A17"]), readbackOwed: READBACK_OWED });
    expect(skipped.lines.find((l) => l.act.id === "A17")?.state).toBe("skipped");
    expect(skipped.cursor).toBe("A16");
  });

  it("leaves NOW on an earlier act still to do, and keeps A17 to do with its why", () => {
    const acts = [act("A11", "local", [], "R9"), ...ACTS];
    const states = new Map(survey.states).set("A11" as ActId, "pending");
    const earlier = { ...survey, states } as Survey;
    const cat = { ...catalogue, acts } as unknown as BoundCatalogue;
    const walk = walkOf({ catalogue: cat, survey: earlier, stacks, skipped: new Set(), readbackOwed: READBACK_OWED });
    expect(walk.cursor).toBe("A11");
    const a17 = walk.lines.find((l) => l.act.id === "A17");
    expect(a17?.state).not.toBe("done");
    expect(a17?.why).toBe(`A17 is not finished yet. ${READBACK_OWED} ${A17_SUBSCRIBES_PAGER}`);
  });

  it("keeps the Defend acts to do when the ledger could not be read, whatever R3 or the stack says", () => {
    const unread = ledgerUnread("The ledger bucket refused the read.");
    const walk = walkOf({ catalogue, survey, stacks, skipped: new Set(), readbackOwed: unread });
    expect(walk.cursor).toBe("A17");
    for (const id of ["A17", "A17b", "A17c"]) {
      expect(walk.lines.find((l) => l.act.id === id)?.state, id).not.toBe("done");
    }
    expect(walk.lines.find((l) => l.act.id === "A17")?.why).toContain("Your ledger could not be read");
  });
});

// LIVE-DIAGNOSIS fault 4: before A17 the pager has nobody on it, by design (the Defend deploy subscribes the first
// approver), so the A07 row says that A17 fills it and to run it next, never a fix whose mail cannot exist yet.
describe("the pager row while A17 is owed (fault 4)", () => {
  const acts = [act("A07", "stack", [], "R6"), ...ACTS];
  const pagerFailed = {
    verdict: "failed",
    result: {
      id: "R6",
      status: "needs_you",
      summary: R6.pagerUnconfirmed("wardensec-pager"),
      evidence: [],
      observedAt: "",
      fix: { text: R6.pagerUnconfirmedFix },
    },
  } as unknown as VerifyVerdict;
  const states = new Map(survey.states).set("A07" as ActId, "pending");
  const verdicts = new Map(survey.verdicts).set("A07" as ActId, pagerFailed);
  const cat = { ...catalogue, acts } as unknown as BoundCatalogue;

  it("directs the operator to A17 and explains how to check pager confirmation", () => {
    const walk = walkOf({
      catalogue: cat,
      survey: { ...survey, states, verdicts } as Survey,
      stacks,
      skipped: new Set(),
      readbackOwed: READBACK_OWED,
    });
    const a07 = walk.lines.find((l) => l.act.id === "A07")?.why ?? "";
    expect(a07).toBe(`A07 waits on A17 — R6: ${PAGER_WAITS_ON_A17}`);
    expect(a07).toContain("Run A17 next");
    expect(a07).not.toContain("NOT done");
    expect(walk.lines.find((l) => l.act.id === "A17")?.why).toContain(A17_SUBSCRIBES_PAGER);
  });

  it("keeps R6's own words once nothing is owed: the pager is then the person's to confirm", () => {
    const walk = walkOf({
      catalogue: cat,
      survey: { ...survey, states, verdicts } as Survey,
      stacks,
      skipped: new Set(),
      readbackOwed: null,
    });
    expect(walk.lines.find((l) => l.act.id === "A07")?.why).toContain(R6.pagerUnconfirmed("wardensec-pager"));
  });
});

// the readback recorded, Defend in effect, no wardensec-defend stack: R3 read every widening stack this release's
// (vacuously, none was Defend's) and the plan said A17, A17b and A17c done.
describe("the walk with Defend in effect and no Defend stack", () => {
  it("owes the stack only while Defend is in effect and wardensec-defend is absent", () => {
    const on = folded({ defend: choice }, true);
    expect(defendStackOwed(on, { known: false })).toBe(true);
    expect(defendStackOwed(on, undefined)).toBe(true);
    expect(defendStackOwed(on, { known: true, status: "CREATE_COMPLETE" })).toBe(false);
    expect(defendStackOwed(on, { known: true, status: "UPDATE_COMPLETE" })).toBe(false);
    for (const status of ["ROLLBACK_COMPLETE", "CREATE_IN_PROGRESS", "CREATE_FAILED"])
      expect(defendStackOwed(on, { known: true, status }), status).toBe(true);
    expect(defendStackOwed(folded({}, false), { known: false })).toBe(false);
  });

  it("reads A17 NOW, never done, though R3 reads every existing widening stack this release's", () => {
    // What CloudFormation shows, never what the signed record authorizes, is what the walk reports.
    expect(DEFEND_STACK_OWED).toBe(
      "Defend deployment is incomplete: CloudFormation has not confirmed wardensec-defend.",
    );
    const walk = walkOf({ catalogue, survey, stacks: new Map(), skipped: new Set(), readbackOwed: DEFEND_STACK_OWED });
    expect(walk.cursor).toBe("A17");
    for (const id of ["A17", "A17b", "A17c"]) {
      expect(walk.lines.find((l) => l.act.id === id)?.state, id).not.toBe("done");
    }
    expect(walk.lines.find((l) => l.act.id === "A17")?.why).toBe(
      `A17 is not finished yet. ${DEFEND_STACK_OWED} ${A17_SUBSCRIBES_PAGER}`,
    );
  });
});

// With wardensec-defend standing, R3 (which reads only the stacks that exist) would
// read A17b done while wardensec-member-defend is absent or its create rolled back.
describe("A17b and A17c held to their own stacks", () => {
  const CLUSTER = `arn:aws:eks:us-east-1:${ACCOUNT}:cluster/prod-main`;
  const EDGE = `arn:aws:eks:us-west-2:${ACCOUNT}:cluster/edge`;
  const FACTS: DefendBellFacts = {
    hub_account: ACCOUNT,
    home_region: "us-east-1",
    own_cluster_arn: CLUSTER,
    clusters: [CLUSTER, EDGE],
  };
  const SG = { VerifierSecurityGroupId: "sg-0123456789abcdef0", DefendEnabled: "yes" };
  const port =
    (stacks: Record<string, BellStack>) =>
    (name: string, region: string): Promise<BellStack | null> =>
      Promise.resolve(stacks[`${region}/${name}`] ?? null);
  const standing: Record<string, BellStack> = {
    "us-east-1/wardensec-member-defend": { status: "CREATE_COMPLETE", parameters: { DefendEnabled: "yes" } },
    "us-west-2/wardensec-defend-cluster-edge": { status: "CREATE_COMPLETE", parameters: {} },
    "us-east-1/wardensec-cluster": { status: "UPDATE_COMPLETE", parameters: SG },
  };

  it("is owed while wardensec-member-defend is absent, and done only CREATE/UPDATE_COMPLETE with DefendEnabled yes", async () => {
    expect(await bellOwed("A17b", FACTS, port({}))).toMatch(
      /^Defend deployment is incomplete\. .*wardensec-member-defend does not exist yet/,
    );
    expect(await bellOwed("A17b", FACTS, port(standing))).toBeNull();
    const off = { status: "UPDATE_COMPLETE", parameters: { DefendEnabled: "no" } };
    expect(await bellOwed("A17b", FACTS, port({ "us-east-1/wardensec-member-defend": off }))).toContain(
      "carries DefendEnabled no",
    );
    const busy = { status: "CREATE_IN_PROGRESS", parameters: { DefendEnabled: "yes" } };
    expect(await bellOwed("A17b", FACTS, port({ "us-east-1/wardensec-member-defend": busy }))).toContain(
      "is CREATE_IN_PROGRESS",
    );
  });

  it("names a failed create, and offers no delete the guard would refuse", async () => {
    for (const status of ["ROLLBACK_COMPLETE", "CREATE_FAILED", "ROLLBACK_FAILED"]) {
      const failed = { "us-east-1/wardensec-member-defend": { status, parameters: { DefendEnabled: "yes" } } };
      const why = await bellOwed("A17b", FACTS, port(failed));
      expect(why, status).toContain(
        "wardensec-member-defend failed to deploy. See its AWS stack events. Watch keeps running.",
      );
      expect(why, status).toContain("run `warden uninstall` and install Warden again");
      expect(why, status).not.toMatch(/delete-stack|aws cloudformation/);
    }
    const edge = {
      ...standing,
      "us-west-2/wardensec-defend-cluster-edge": { status: "ROLLBACK_COMPLETE", parameters: {} },
    };
    expect(await bellOwed("A17c", FACTS, port(edge))).toContain(
      "wardensec-defend-cluster-edge in us-west-2 failed to deploy. See its AWS stack events. Watch keeps running.",
    );
  });

  it("holds A17c to each cluster Defend stack in this account and to the resident cluster stack", async () => {
    expect(await bellOwed("A17c", FACTS, port(standing))).toBeNull();
    const noEdge = { ...standing };
    delete noEdge["us-west-2/wardensec-defend-cluster-edge"];
    expect(await bellOwed("A17c", FACTS, port(noEdge))).toContain("wardensec-defend-cluster-edge does not exist yet");
    const noSg = { ...standing, "us-east-1/wardensec-cluster": { status: "UPDATE_COMPLETE", parameters: {} } };
    expect(await bellOwed("A17c", FACTS, port(noSg))).toContain("wardensec-cluster carries DefendEnabled (none)");
  });

  it("reads A17b NOT done in the plan, though R3 read it verified, and A17c too when its stacks are not there", async () => {
    const owedB = (await bellOwed("A17b", FACTS, port({}))) as string;
    const walk = walkOf({
      catalogue,
      survey,
      stacks,
      skipped: new Set(),
      readbackOwed: null,
      defendOwed: new Map<ActId, string>([["A17b", owedB]]),
    });
    const line = (id: string) => walk.lines.find((l) => l.act.id === id);
    expect(line("A17")?.state).toBe("done");
    expect(line("A17b")?.state).not.toBe("done");
    expect(line("A17b")?.why).toBe(`A17b is NOT done. ${owedB}`);
    expect(line("A17b")?.why).not.toContain("verified by R3");
    expect(line("A17c")?.state).toBe("done");
    // Skipped stays skipped; with nothing owed the plan reads R3 as before.
    const skipped = walkOf({
      catalogue,
      survey,
      stacks,
      skipped: new Set<ActId>(["A17b"]),
      readbackOwed: null,
      defendOwed: new Map<ActId, string>([["A17b", owedB]]),
    });
    expect(skipped.lines.find((l) => l.act.id === "A17b")?.state).toBe("skipped");
    const clean = walkOf({ catalogue, survey, stacks, skipped: new Set(), readbackOwed: null, defendOwed: new Map() });
    expect(clean.lines.find((l) => l.act.id === "A17b")?.state).toBe("done");
  });
});
