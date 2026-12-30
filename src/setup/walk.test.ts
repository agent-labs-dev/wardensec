import { describe, expect, it } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import { outsideCommands, pinned } from "../../tools/pinned.js";
import { type Act, type ActId, PREFLIGHT_ROW } from "./act.js";
import { Answers } from "./answers.js";
import { renderCard } from "./card.js";
import { type BoundCatalogue, bindCatalogue, CatalogueFile } from "./catalogue.js";
import { catalogueFor } from "./hosting-view.js";
import { actPromptLines, actPromptQuestion } from "./interactive.js";
import type { JournalLine } from "./journal.js";
import { type PreflightFacts, preflightResult, preflightScreen } from "./preflight.js";
import { ORGANIZATION_DEFAULT, type Resolution } from "./resolve.js";
import { heldToHub } from "./setup-code.js";
import type { Survey, VerifyVerdict } from "./verify.js";
import {
  actWarnings,
  callerWarning,
  parameterProvenance,
  parametersFor,
  planLines,
  type StackState,
  skippedActs,
  stepsDone,
  trailSelfWatchNote,
  unreadBlocking,
  unreadRefusal,
  type Walk,
  walkOf,
  walkStep,
} from "./walk.js";

// The five words, and the one that matters: `executed` is never `done`. A stack AWS reports as settled has run; only
// the row that verifies the act can say it worked, and the walk keeps those two apart everywhere.

const ANSWERS = Answers.parse({
  v: 1,
  region: "eu-central-1",
  zone: "wardensec.example.com",
  cluster: "demo-cluster",
  whereDnsLives: "elsewhere",
  alertEmail: "you@example.com",
  releaseBucket: "wardensec-releases-123456789012",
  release: "v0.4.1",
  repositoryUrl: "https://github.com/example/warden",
  firstOperatorEmail: "you@example.com",
  trailLogGroupName: "/aws/cloudtrail/org",
  wardensecSourceAddressPrefix: "10.42.7.",
  stateRetentionDays: "30",
  watchScope: "this-account",
  consoleProvider: "alb-cognito",
  nodeGroupName: "wardensec",
});

function act(id: string, over: Partial<Act> = {}): Act {
  return {
    id,
    title: `act ${id}`,
    kind: "stack",
    stack: {
      name: `wardensec-${id.toLowerCase()}`,
      templateFile: "wardensec-hub.yaml",
      region: "eu-central-1",
      account: "123456789012",
      capabilities: [],
    },
    needs: [],
    optional: false,
    verifiedBy: "R6",
    disclosure: {
      creates: [],
      modifies: [],
      retains: [],
      changes: [],
      cost: [{ kind: "quoted", what: "a thing", usdPerMonth: 10, unit: "thing", count: 1 }],
      irreversible: [],
      onFailure: [],
      actions: [],
      typicalMs: 60_000,
    },
    ...over,
  } as Act;
}

const verdict = (v: VerifyVerdict["verdict"]): VerifyVerdict =>
  ({
    verdict: v,
    result: { id: "R6", status: "waiting", summary: "the row is still waiting", evidence: [], observedAt: "" },
  }) as VerifyVerdict;

function surveyOf(states: Record<string, "verified" | "pending" | "skipped">): Survey {
  return {
    states: new Map(Object.entries(states) as [ActId, "verified" | "pending" | "skipped"][]),
    verdicts: new Map(
      Object.entries(states).map(([id, s]) => [id as ActId, verdict(s === "verified" ? "verified" : "pending")]),
    ),
    cursor: { next: null, done: [], blocked: [] },
  };
}

function catalogueOf(acts: Act[]): BoundCatalogue {
  return {
    release: "v0.4.1",
    sha256: "a".repeat(64),
    acts,
    templates: new Map(acts.map((a) => [a.id, { file: "wardensec-hub.yaml", sha256: "b".repeat(64) }])),
    notes: new Map(acts.map((a) => [a.id, { purpose: `what ${a.id} is for`, because: [] }])),
    typed: new Map(),
    fixed: new Map(),
    defaults: new Map(),
    parameters: new Map([
      [
        "A01",
        [
          { name: "ClusterName", from: "cluster" as const },
          { name: "ReviewedCapabilities", from: "capabilitiesSha256" as const },
        ],
      ],
    ]),
  };
}

const settled = (status: string): StackState => ({ known: true, status, id: "arn:stack" });

it("progress keeps the owner column aligned across states and long names", () => {
  const states = [
    "done",
    "executed",
    "now",
    "later",
    "handoff",
    "skipped",
    "blocked",
    "adoption",
    "upgrade",
    "inactive",
  ] as const;
  const ids: ActId[] = ["A00", "A01", "A02", "A03", "A04", "A05", "A06b", "A06c", "A07", "A08"];
  const lines = states.map((state, index) => ({
    act: act(ids[index] as ActId, {
      title: "The install service records the entire network and restores its configuration",
    }),
    state,
    why: "Fixture readback",
    missing: [],
  }));
  const catalogue = catalogueOf(lines.map((line) => line.act));
  for (const columns of [80, 100]) {
    const text = planLines(
      { lines, cursor: "A02", unverified: ["A01"], handoffs: ["A04"], monthlyUsd: 0, defendUsd: 0 },
      catalogue,
      null,
      [],
      { columns },
    );
    const rows = text.filter((line) => /^ {2}A[0-9]/.test(line));
    const statuses = rows.map((line) => line.slice(40, 50).trim());
    expect([...new Set(statuses)].sort()).toEqual([
      "blocked",
      "done",
      "hand-off",
      "off",
      "queued",
      "running",
      "skipped",
      "to adopt",
      "to upgrade",
      "unverified",
    ]);
    expect(rows).toHaveLength(states.length);
    expect(rows.every((row) => row.slice(52).startsWith("stack wardensec-"))).toBe(true);
    expect(text.every((line) => outsideCommands(line).length <= columns)).toBe(true);
  }
});

describe("the caller a step needs", () => {
  it("warns when the session is not a role the step's own policies name", () => {
    // The hub writes resource policies that name Wardensec-Deploy and wardensec-operator and deny every other
    // principal. Secrets Manager refuses a resource policy that would leave the principal creating it unable to
    // manage the secret afterwards, so a hub launched by anyone else fails half built — after the bucket, the keys
    // and sixteen endpoints exist, which are then kept and block the next attempt. A real install did exactly that.
    const withRoles: BoundCatalogue = {
      ...catalogueOf([act("A01")]),
      parameters: new Map([
        [
          "A01",
          [
            // the deploy role arrives as the base stack's ARN.
            { name: "DeployRoleArn", from: "deployRoleArn" as const },
            { name: "OperatorRoleName", from: "operatorRoleName" as const },
          ],
        ],
      ]),
    };
    const resolution = {
      values: new Map([
        ["deployRoleArn" as const, "arn:aws:iam::111122223333:role/Wardensec-Deploy"],
        ["operatorRoleName" as const, "wardensec-operator"],
      ]),
      provenance: new Map(),
      unread: [],
    };

    const asUser = callerWarning(withRoles, act("A01"), "arn:aws:iam::111122223333:user/you", resolution);
    expect(asUser.join(" ")).toContain("Wardensec-Deploy and wardensec-operator");
    expect(asUser.join(" ")).toContain("Warden");
    expect(asUser.join(" ")).toContain("holds no sts:AssumeRole");

    // A session that HAS assumed one of them is what the act wants, and says nothing.
    expect(
      callerWarning(
        withRoles,
        act("A01"),
        "arn:aws:sts::111122223333:assumed-role/Wardensec-Deploy/you@example.com",
        resolution,
      ),
    ).toEqual([]);

    // An act whose policies name no role is nobody's business.
    expect(
      callerWarning(catalogueOf([act("A01")]), act("A01"), "arn:aws:iam::111122223333:user/you", resolution),
    ).toEqual([]);
  });
});

describe("whether this install watches Warden itself", () => {
  const takesTrail: BoundCatalogue = {
    ...catalogueOf([act("A09")]),
    parameters: new Map([["A09", [{ name: "TrailLogGroupInAccount", from: "trailLogGroupInAccount" as const }]]]),
  };
  const resolutionOf = (value: string, why: string): Resolution => ({
    values: new Map([["trailLogGroupInAccount" as const, value]]),
    provenance: new Map([["trailLogGroupInAccount" as const, why]]),
    unread: [],
  });

  it("names both alarms and their runbook when the step creates them", () => {
    const note = trailSelfWatchNote(
      takesTrail,
      act("A09"),
      resolutionOf("true", "read from CloudTrail: the trail org-trail is configured to deliver to /aws/cloudtrail/org"),
    ).join("\n");
    expect(note).toContain("this step creates the two alarms that watch Warden's own sessions");
    expect(note).toContain("wardensec-unexpected-write");
    expect(note).toContain("wardensec-error-burst");
    expect(note).toContain("runbooks/SELF-revoke.md");
    expect(note).toContain("the trail org-trail is configured to deliver to /aws/cloudtrail/org");
  });

  // The install that was measured: every act green, the walk finished, and no alarm anywhere on Warden's own
  // credentials being used against the estate. The card had said nothing, because the only thing that knew was a
  // CloudFormation condition nobody printed. "TrailLogGroupInAccount = false" is not a sentence an operator can act
  // on; this is.
  it("says plainly that nothing watches Warden's own sessions when the step creates neither", () => {
    const note = trailSelfWatchNote(
      takesTrail,
      act("A09"),
      resolutionOf("false", "CloudTrail lists no CloudWatch Logs destination for any of its trails."),
    ).join("\n");
    expect(note).toContain("this step creates NO alarm on what Warden's own sessions do");
    expect(note).toContain("no CloudWatch Logs destination");
    expect(note).toContain("runbooks/SELF-revoke.md is written for alarms this install does not have");
    // A statement, not a refusal: an estate whose trail delivers only to S3 is ordinary, and the note says how to
    // change the answer rather than standing in the way of the install.
    expect(note).toContain("before installing");
  });

  it("says nothing for a step that does not take the parameter", () => {
    expect(trailSelfWatchNote(catalogueOf([act("A01")]), act("A01"), resolutionOf("true", "read"))).toEqual([]);
  });

  it("falls back to the template's own default, out loud, when nothing resolved it", () => {
    const note = trailSelfWatchNote(takesTrail, act("A09"), {
      values: new Map(),
      provenance: new Map(),
      unread: [],
    }).join("\n");
    expect(note).toContain("this step creates NO alarm");
    expect(note).toContain("the template's own default of false");
  });
});

// "Whether this act reopens the setup plane" is retired with the setup plane: the edge template has no SetupOpen
// condition left to reopen, so the card has nothing to say about it. tools/edge-template.test.ts holds that the
// template carries no setup plane at all.

// This release's own catalogue, bound as setup binds it.
// Generate the release fixture before timing the rendering assertions.
const catalogueFixture = buildCatalogue({ release: "v0.4.1" }) as unknown as CatalogueFile;

function releaseCatalogue(region = "eu-central-1"): BoundCatalogue {
  const bound = bindCatalogue(catalogueFixture, {
    account: "123456789012",
    region,
  });
  if (!bound.ok) throw new Error(bound.lines.join("\n"));
  return bound.catalogue;
}

it("uses short actor labels in both the plan table and the hand-off request for every release hand-off", () => {
  const catalogue = releaseCatalogue();
  const states = Object.fromEntries(catalogue.acts.map((a) => [a.id, "pending"] as const));
  const walk = walkOf({ catalogue, survey: surveyOf(states), stacks: new Map(), skipped: new Set() });
  const actors = {
    A07b: "an administrator in each account",
    A09: "the parent domain’s DNS administrator",
    A11b: "a Slack webhook creator and an approver",
    A13: "the first approver",
    A15: "an organization administrator",
  };
  expect([...walk.handoffs].sort()).toEqual(Object.keys(actors));
  const lines = planLines(walk, catalogue, null, [], { columns: 100 });
  const text = lines.join(" ").replace(/\s+/g, " ");
  for (const [id, actor] of Object.entries(actors)) {
    const who = catalogue.notes.get(id)?.who;
    if (!who) throw new Error(`missing hand-off instructions for ${id}`);
    expect(text).not.toContain(who);
    expect(
      lines.some((line) => line.trimStart().startsWith(`${id} `) && line.endsWith(actor)),
      id,
    ).toBe(true);
    expect(text).toContain(`Ask ${actor} to complete this step.`);
    expect(text).toMatch(pinned("setup show", ` --step ${id}`));
  }
});

describe("the plan list at a narrow terminal", () => {
  it.each([56, 60])("prints every stack name, Region and id whole at %i columns", (columns) => {
    const catalogue = releaseCatalogue("ap-southeast-2");
    const states = Object.fromEntries(catalogue.acts.map((a) => [a.id, "pending"] as const));
    const walk = walkOf({ catalogue, survey: surveyOf(states), stacks: new Map(), skipped: new Set() });
    const words = planLines(walk, catalogue, null, [], { columns }).flatMap((line) => line.trim().split(/\s+/));
    const stacks = catalogue.acts.flatMap((a) => (a.stack === undefined ? [] : [a.stack]));
    expect(stacks.length).toBeGreaterThan(5);
    for (const stack of stacks) {
      expect(words).toContain(stack.name);
      expect(words).toContain(stack.region);
    }
    // No piece of a cut value is left on a row of its own.
    const pieces = stacks.flatMap((s) => [s.name, s.region]);
    // A cut falls inside a hyphen-separated part: "wardensec-hu" and "b-global", or "ap-southeast" and "-2".
    const cut = (w: string) =>
      w !== "" &&
      !pieces.includes(w) &&
      pieces.some(
        (p) =>
          (p.startsWith(w) && w.length > 6 && p[w.length] !== "-") ||
          (p.endsWith(w) && p !== w && p[p.length - w.length - 1] !== "-") ||
          (p.startsWith(w) && p[w.length] === "-" && w.includes("-")) ||
          (p.endsWith(w) && w.startsWith("-")),
      );
    expect(words.filter(cut)).toEqual([]);
    for (const a of catalogue.acts) expect(words.join(" ")).toContain(a.id);
  });
});

describe("the approval card of a step with many parameters", () => {
  it.each(["A06", "A10"])("lists every parameter %s submits on the default card", (id) => {
    const catalogue = releaseCatalogue();
    const step = catalogue.acts.find((a) => a.id === id);
    if (step === undefined) throw new Error(`no ${id}`);
    const parameters = parametersFor({ catalogue, act: step, answers: ANSWERS, capabilitiesSha256: "c".repeat(64) });
    expect(Object.keys(parameters).length).toBeGreaterThan(6);
    const card = renderCard({
      act: step,
      total: catalogue.acts.length,
      actor: "arn:aws:sts::123456789012:assumed-role/Admin/you",
      sessionNote: "expiring in 3 h",
      release: "v0.4.1",
      capabilitiesSha256: "c".repeat(64),
      actsSha256: "a".repeat(64),
      parameters,
    });
    const flat = card.replace(/\s+/g, " ");
    for (const [name, value] of Object.entries(parameters)) expect(flat).toContain(`${name} ${value}`);
    expect(card).not.toMatch(/more, listed in full with --long; the plan/);
    expect(card).not.toContain("hash covers");
  });
});

// A04 is read through the front door: R3, like every checklist row, reads through the edge stack A10 makes. On a fresh
// install after A03 it has nothing to do and nothing to read, so NEXT is the first act that can run.
describe("setup on a fresh install after A03", () => {
  const FRONT_DOOR_WAITING: VerifyVerdict = {
    verdict: "pending",
    result: {
      id: "R3",
      status: "waiting",
      summary: "there is no stack named wardensec-edge in eu-central-1 yet.",
      evidence: [],
      observedAt: "",
    },
  };
  const surveyAfterA03 = (catalogue: BoundCatalogue, verified: readonly string[]): Survey => {
    const states = Object.fromEntries(
      catalogue.acts.map((a) => [a.id, verified.includes(a.id) ? "verified" : "pending"] as const),
    );
    const survey = surveyOf(states);
    return {
      ...survey,
      verdicts: new Map([...survey.verdicts].map(([id, v]) => [id, v.verdict === "pending" ? FRONT_DOOR_WAITING : v])),
    };
  };

  it("names A05 next, not A04, and says A04 is read after A10", () => {
    const catalogue = releaseCatalogue();
    const walk = walkOf({
      catalogue,
      survey: surveyAfterA03(catalogue, ["A00", "A01", "A02", "A03"]),
      stacks: new Map(),
      skipped: new Set(),
    });
    expect(walk.cursor).toBe("A05");
    const a04 = walk.lines.find((l) => l.act.id === "A04");
    expect(a04?.state).toBe("later");
    expect(a04?.readAfter).toBe("A10");
    const printed = planLines(walk, catalogue, null).join("\n");
    expect(printed).toContain("NEXT: A05");
    expect(printed).not.toContain("NEXT: A04");
    expect(printed).toContain("read after A10: R3 reads it once that step has run.");
  });

  it("keeps a performed step as NEXT while its own row waits", () => {
    const catalogue = releaseCatalogue();
    const walk = walkOf({
      catalogue,
      survey: surveyAfterA03(catalogue, ["A00", "A01", "A02"]),
      stacks: new Map(),
      skipped: new Set(),
    });
    expect(walk.cursor).toBe("A03");
  });

  it("comes back to A04 once the console endpoint's stack has settled", () => {
    const catalogue = releaseCatalogue();
    const stacks = new Map<ActId, StackState>(
      catalogue.acts.filter((a) => a.kind === "stack").map((a) => [a.id, settled("CREATE_COMPLETE")]),
    );
    const walk = walkOf({
      catalogue,
      survey: surveyAfterA03(catalogue, ["A00", "A01", "A02", "A03"]),
      stacks,
      skipped: new Set(),
    });
    expect(walk.cursor).toBe("A04");
    expect(walk.lines.find((l) => l.act.id === "A04")?.readAfter).toBeUndefined();
  });

  it("holds A11 on A10 while the console endpoint stack has not settled, and A10 cannot be skipped", () => {
    const catalogue = releaseCatalogue();
    const order = catalogue.acts.map((a) => a.id);
    const before = order.slice(0, order.indexOf("A11")).filter((id) => id !== "A10" && id !== "A10b");
    const stacks = new Map<ActId, StackState>([["A10", settled("REVIEW_IN_PROGRESS")]]);
    const walk = walkOf({ catalogue, survey: surveyAfterA03(catalogue, before), stacks, skipped: new Set() });
    const a11 = walk.lines.find((l) => l.act.id === "A11");
    expect(walk.lines.find((l) => l.act.id === "A10b")?.missing).toContain("A10");
    expect(a11?.state).not.toBe("done");
    expect(a11?.act.needs).toContain("A10b");
    expect(walk.cursor).toBe("A10");
    expect(catalogue.acts.find((a) => a.id === "A10")?.optional).toBe(false);
  });
});

describe("setup", () => {
  it("puts the cursor on the first step nobody has done and nothing is waiting on", () => {
    const acts = [act("A01"), act("A02", { needs: ["A01"] }), act("A03", { needs: ["A02"] })];
    const walk = walkOf({
      catalogue: catalogueOf(acts),
      survey: surveyOf({ A01: "pending", A02: "pending", A03: "pending" }),
      stacks: new Map(),
      skipped: new Set(),
    });
    expect(walk.cursor).toBe("A01");
    expect(walk.lines.map((l) => l.state)).toEqual(["now", "blocked", "blocked"]);
  });

  // The thing an empty account found. Every stack act submits a template URL in the operator's own release bucket,
  // so an act list that offered one before the release was published offered an approval that could not be planned —
  // and the operator met that as a ValidationError for an S3 URL they had never seen, after typing an act id. R0 is
  // read on its own, from the bucket, and answers even when the checklist cannot be read at all.
  it("says the release is missing, at the top, before anything is typed", () => {
    const acts = [
      act("A01", { kind: "local", stack: undefined, verifiedBy: "R0", title: "The release" }),
      act("A02", { needs: ["A01"] }),
      act("A03", { needs: ["A01", "A02"] }),
    ];
    const missing: VerifyVerdict = {
      verdict: "failed",
      result: {
        id: "R0",
        status: "needs_you",
        summary: "s3://bucket/releases/v0.4.1/release.json is not there. No release is published there yet.",
        evidence: [],
        observedAt: "",
        fix: { text: "Publish this release into that bucket with `npm run up`." },
      },
    };
    const survey = surveyOf({ A01: "pending", A02: "pending", A03: "pending" });
    const walk = walkOf({
      catalogue: catalogueOf(acts),
      survey: { ...survey, verdicts: new Map([...survey.verdicts, ["A01" as ActId, missing]]) },
      stacks: new Map(),
      skipped: new Set(),
    });
    expect(walk.cursor).toBe("A01");
    expect(walk.lines.map((l) => l.state)).toEqual(["now", "blocked", "blocked"]);
    // Printed with the reason the release-bucket read gave, not with the checklist's "could not be read" — that
    // sentence is the whole point of the act, and it survives the walk having nothing else to say.
    const printed = planLines(walk, catalogueOf(acts), {
      reason: "no console endpoint stack exists yet",
      firstRun: false,
    }).join("\n");
    expect(printed).toContain("A01 is NOT done — R0: s3://bucket/releases/v0.4.1/release.json is not there.");
    expect(printed).toContain("npm run up");
    expect(printed).toContain("it needs A01 first.");
    expect(printed).toContain("NEXT: A01");
  });

  it("calls a settled stack EXECUTED and never done, and still moves the cursor past it", () => {
    const acts = [act("A01"), act("A02", { needs: ["A01"] })];
    const walk = walkOf({
      catalogue: catalogueOf(acts),
      survey: surveyOf({ A01: "pending", A02: "pending" }),
      stacks: new Map<ActId, StackState>([["A01", settled("CREATE_COMPLETE")]]),
      skipped: new Set(),
    });
    expect(walk.lines[0]?.state).toBe("executed");
    expect(walk.unverified).toEqual(["A01"]);
    expect(walk.cursor).toBe("A02");
    const printed = planLines(walk, catalogueOf(acts), null).join("\n");
    expect(printed).toContain("0 of 2 steps are done");
    expect(printed).toContain("The corresponding readiness checks have yet to confirm them.");
    expect(printed).not.toContain("EXECUTED BUT NOT VERIFIED");
  });

  it("keeps every row's status column aligned when a title holds a word wider than its column", () => {
    const acts = [
      act("A01", { title: "Short" }),
      act("A02", { title: "wardensec-unused-access-analyzer-and-findings-export", needs: ["A01"] }),
    ];
    const walk = walkOf({
      catalogue: catalogueOf(acts),
      survey: surveyOf({ A01: "pending", A02: "pending" }),
      stacks: new Map(),
      skipped: new Set(),
    });
    const rows = planLines(walk, catalogueOf(acts), null, [], { columns: 100 }).filter((l) => /^ {2}A0[12] /.test(l));
    const columns = rows.map((row) => row.search(/> NOW|queued/));
    expect(columns).toHaveLength(2);
    expect(new Set(columns).size).toBe(1);
  });

  it("does not call a stack that failed executed", () => {
    const walk = walkOf({
      catalogue: catalogueOf([act("A01")]),
      survey: surveyOf({ A01: "pending" }),
      stacks: new Map<ActId, StackState>([["A01", settled("ROLLBACK_COMPLETE")]]),
      skipped: new Set(),
    });
    expect(walk.lines[0]?.state).toBe("now");
    expect(walk.unverified).toEqual([]);
  });

  it("keeps the cursor off a step that is somebody else's, and lists those on their own", () => {
    const acts = [act("A01", { kind: "handoff", stack: undefined }), act("A02", { needs: ["A01"] })];
    const walk = walkOf({
      catalogue: catalogueOf(acts),
      survey: surveyOf({ A01: "pending", A02: "pending" }),
      stacks: new Map(),
      skipped: new Set(),
    });
    expect(walk.lines[0]?.state).toBe("handoff");
    expect(walk.handoffs).toEqual(["A01"]);
    expect(walk.cursor).toBe("A02");
    expect(planLines(walk, catalogueOf(acts), null).join("\n")).toContain("Hand-off A01");
  });

  it("counts a verified step as done and only then", () => {
    const walk = walkOf({
      catalogue: catalogueOf([act("A01")]),
      survey: surveyOf({ A01: "verified" }),
      stacks: new Map(),
      skipped: new Set(),
    });
    expect(walk.lines[0]?.state).toBe("done");
    expect(walk.cursor).toBeNull();
    expect(planLines(walk, catalogueOf([act("A01")]), null).join("\n")).toContain("1 of 1 step is done");
  });

  it("prints no tally on a running install, where a release moves the steps it would call undone", () => {
    const walk = walkOf({
      catalogue: catalogueOf([act("A01"), act("A02")]),
      survey: surveyOf({ A01: "verified", A02: "verified" }),
      stacks: new Map(),
      skipped: new Set(),
    });
    const running = { ...walk, lines: walk.lines.map((l, i) => (i === 1 ? { ...l, state: "upgrade" as const } : l)) };
    const printed = planLines(running, catalogueOf([act("A01"), act("A02")]), null).join("\n");
    expect(printed).not.toMatch(/of 2 steps/);
    expect(printed).toMatch(pinned("upgrade"));
  });

  it("gives a verified optional step its own display state", () => {
    const catalogue = catalogueOf([act("A11b", { optional: true })]);
    const base = surveyOf({ A11b: "verified" });
    const survey = { ...base, verdicts: new Map<ActId, VerifyVerdict>([["A11b", verdict("not_needed")]]) };
    const walk = walkOf({ catalogue, survey, stacks: new Map(), skipped: new Set() });
    expect(walk.lines[0]?.state).toBe("skipped");
    expect(walk.lines[0]?.why).toContain("is not needed here");
    expect(walk.cursor).toBeNull();
  });

  it("reads the newest skip decision from the journal and drops a skipped step from the bill", () => {
    const line = (act_id: string, event: JournalLine["event"]): JournalLine => ({ act_id, event }) as JournalLine;
    expect([...skippedActs([line("A01", "skipped")])]).toEqual(["A01"]);
    expect([...skippedActs([line("A01", "skipped"), line("A01", "unskipped")])]).toEqual([]);
    expect([...skippedActs([line("A01", "skipped"), line("A01", "unskipped"), line("A01", "skipped")])]).toEqual([
      "A01",
    ]);
    const walk = walkOf({
      catalogue: catalogueOf([act("A01"), act("A02")]),
      survey: surveyOf({ A02: "pending" }),
      stacks: new Map(),
      skipped: new Set(["A01"] as ActId[]),
    });
    expect(walk.lines[0]?.state).toBe("skipped");
    expect(walk.monthlyUsd).toBe(10);
  });

  it("prices a stack once however many steps can apply it, at the highest step summary", () => {
    const hub = act("A06").stack;
    const again = (id: string, usd: number): Act => ({
      ...act(id),
      ...(hub === undefined ? {} : { stack: hub }),
      disclosure: {
        ...act(id).disclosure,
        cost: [{ kind: "quoted", what: "a thing", usdPerMonth: usd, unit: "thing", count: 1 }],
      },
    });
    const walk = walkOf({
      catalogue: catalogueOf([act("A01"), act("A06"), again("A06b", 10), again("A18", 12)]),
      survey: surveyOf({ A01: "pending", A06: "pending", A06b: "pending", A18: "pending" }),
      stacks: new Map(),
      skipped: new Set(),
    });
    expect(walk.monthlyUsd).toBe(22);
  });

  describe("the Defend figure, which the first signature decides", () => {
    const priced = (id: string, usdPerMonth: number): Act => ({
      ...act(id),
      optional: true,
      disclosure: {
        ...act(id).disclosure,
        cost: [{ kind: "quoted", what: "a thing", usdPerMonth, unit: "thing", count: 1 }],
      },
    });
    const acts = [act("A01"), priced("A17", 40.5), priced("A17b", 3)];
    const input = {
      catalogue: catalogueOf(acts),
      survey: surveyOf({ A01: "pending", A17: "pending", A17b: "pending" }),
      stacks: new Map<ActId, StackState>(),
      skipped: new Set<ActId>(),
    };
    const page = (walk: Walk) => planLines(walk, catalogueOf(acts), null).join("\n");

    it("prices Watch alone before Defend is on, and says what Defend would add on its own line", () => {
      const walk = walkOf(input);
      expect(walk.monthlyUsd).toBe(10);
      expect(walk.defendUsd).toBe(43.5);
      expect(page(walk)).toContain("About $10.00 a month for Watch. Defend adds about $43.50 a month when on.");
      expect(page(walk)).not.toContain("still to build");
    });

    it("prices Defend in the total once the ledger says Defend is on", () => {
      const walk = walkOf({ ...input, defendOn: true });
      expect(walk.monthlyUsd).toBe(53.5);
      expect(walk.defendUsd).toBe(0);
      expect(page(walk)).toContain("About $53.50 a month including Defend.");
      expect(page(walk)).not.toContain("only if you turn it on");
    });

    it("prices a Defend stack that already stands, because it bills whatever the ledger says", () => {
      const walk = walkOf({ ...input, stacks: new Map<ActId, StackState>([["A17", settled("CREATE_COMPLETE")]]) });
      expect(walk.monthlyUsd).toBe(53.5);
      expect(walk.defendUsd).toBe(0);
      expect(page(walk)).toContain("About $53.50 a month including Defend");
    });

    // This test's subject changed: R3 reads the Defend steps verified when no Defend stack stands, and the plan
    // called them done; they do not apply yet. The price it held is the same.
    it("prices Watch alone when R3 reads the Defend steps done but no Defend stack stands and Defend is off", () => {
      const all = [...acts, priced("A17c", 2)];
      const read = {
        ...input,
        catalogue: catalogueOf(all),
        survey: surveyOf({ A01: "verified", A17: "verified", A17b: "verified", A17c: "verified" }),
      };
      for (const walk of [walkOf(read), walkOf({ ...read, defendOn: false })]) {
        expect(walk.lines.filter((l) => l.act.id.startsWith("A17")).map((l) => l.state)).toEqual([
          "inactive",
          "inactive",
          "inactive",
        ]);
        expect(walk.monthlyUsd).toBe(10);
        expect(walk.defendUsd).toBe(45.5);
        const text = planLines(walk, catalogueOf(all), null).join("\n");
        expect(text).toContain("About $10.00 a month for Watch. Defend adds about $45.50 a month when on.");
        expect(text).not.toContain("including Defend");
      }
    });

    // the plan after the first live install's A11, before any first signature, read "A17 Verifier and containment done,
    // stack wardensec-defend in us-east-1", and A17b, A17c and A18 done, while no wardensec-defend stack existed: R3 reads
    // only the widening stacks that exist, and R5 answers for the hub's endpoints. Done is what the account shows.
    it("names the verifier and containment in the A17 walk", () => {
      expect(walkStep({ id: "A17", title: "Verifier and containment" })[0]).toBe("Set up the verifier and containment");
    });

    it("never reads a Defend step or A18 done from a row while nothing in the account shows it", () => {
      const defendStack = {
        name: "wardensec-defend",
        templateFile: "wardensec-defend.yaml",
        region: "us-east-1",
        account: "123456789012",
        capabilities: [],
      };
      const all = [
        act("A11"),
        act("A13", { kind: "handoff", optional: true }),
        act("A16", { kind: "local" }),
        act("A17", { title: "Verifier and containment", optional: true, stack: defendStack, verifiedBy: "R3" }),
        act("A17b", { title: "Defend's executor", kind: "local", optional: true, verifiedBy: "R3" }),
        act("A17c", { title: "Defend in each cluster", kind: "local", optional: true, verifiedBy: "R3" }),
        act("A18", { title: "A new approver set", optional: true, verifiedBy: "R5" }),
      ];
      const live = {
        catalogue: catalogueOf(all),
        // As the live plan read them: R3 and R5 answered done; no first signature; A16 waits on its first run.
        survey: surveyOf({
          A11: "verified",
          A13: "pending",
          A16: "pending",
          A17: "verified",
          A17b: "verified",
          A17c: "verified",
          A18: "verified",
        }),
        stacks: new Map<ActId, StackState>([
          ["A11", settled("CREATE_COMPLETE")],
          ["A18", settled("UPDATE_COMPLETE")],
        ]),
        skipped: new Set<ActId>(),
      };
      const walk = walkOf(live);
      const state = (id: string) => walk.lines.find((l) => l.act.id === id)?.state;
      for (const id of ["A17", "A17b", "A17c", "A18"]) expect(state(id), id).toBe("inactive");
      const text = planLines(walk, catalogueOf(all), null).join("\n");
      expect(text).not.toMatch(/A17 +Verifier and containment +done/);
      expect(text).toMatch(/A17 +Verifier and containment +off +stack wardensec-defend in us-east-1/);
      expect(text.replace(/\n +/g, " ")).toContain(
        "A17 does not apply yet: Defend is turned on in the first signature (A13), or later with a signed defend.enable (Settings > Defend), and no wardensec-defend stack stands in this account.",
      );
      expect(text).toContain("A18 starts a new approver set, for when every passkey is lost.");
      expect(text).toContain("1 of 7 steps is done");
      // Once wardensec-defend stands, R3's reading counts again for A17; A17b and A17c wait for their own stacks' read.
      const standing = walkOf({
        ...live,
        defendOn: true,
        stacks: new Map<ActId, StackState>([...live.stacks, ["A17", settled("CREATE_COMPLETE")]]),
      });
      expect(standing.lines.find((l) => l.act.id === "A17")?.state).toBe("done");
      expect(standing.lines.find((l) => l.act.id === "A17b")?.state).toBe("inactive");
      const read = walkOf({
        ...live,
        defendOn: true,
        defendOwed: new Map(),
        stacks: new Map<ActId, StackState>([...live.stacks, ["A17", settled("CREATE_COMPLETE")]]),
      });
      expect(read.lines.filter((l) => l.act.id.startsWith("A17")).map((l) => l.state)).toEqual([
        "done",
        "done",
        "done",
      ]);
    });

    // After a signed defend.disable and before the Defend stack is torn down, the stack still stands. The
    // sentence is chosen from whether it stands: a settled status is never called "not standing".
    it("says a Defend stack that still stands with Defend off stands, and one that does not, does not", () => {
      const all = [
        act("A13", { kind: "handoff", optional: true }),
        act("A17", { title: "Verifier and containment", optional: true, verifiedBy: "R3" }),
        act("A17b", { title: "Defend's executor", kind: "local", optional: true, verifiedBy: "R3" }),
        act("A17c", { title: "Defend in each cluster", kind: "local", optional: true, verifiedBy: "R3" }),
      ];
      const off = (stack: StackState | undefined, signed = true) =>
        walkOf({
          catalogue: catalogueOf(all),
          survey: surveyOf({
            A13: signed ? "verified" : "pending",
            A17: "verified",
            A17b: "verified",
            A17c: "verified",
          }),
          stacks: new Map<ActId, StackState>(stack === undefined ? [] : [["A17", stack]]),
          skipped: new Set<ActId>(),
          defendOn: false,
        });
      const why = (walk: Walk, id: string) => walk.lines.find((l) => l.act.id === id)?.why;
      const standing = off(settled("UPDATE_COMPLETE"));
      expect(standing.lines.find((l) => l.act.id === "A17b")?.state).toBe("inactive");
      expect(why(standing, "A17b")).toBe(
        "A17b does not apply yet: Defend is off in your ledger, though the wardensec-defend stack still stands (UPDATE_COMPLETE). It applies once Defend is turned on with a signed defend.enable (Settings > Defend).",
      );
      for (const id of ["A17b", "A17c"]) expect(why(standing, id)).not.toContain("not standing");
      expect(why(off(settled("UPDATE_ROLLBACK_FAILED")), "A17")).toBe(
        "A17 does not apply yet: Defend is off in your ledger and the wardensec-defend stack is UPDATE_ROLLBACK_FAILED, not standing. It applies once Defend is turned on with a signed defend.enable (Settings > Defend).",
      );
      expect(why(off(undefined), "A17")).toContain("and no wardensec-defend stack stands in this account.");
      const unsigned = off(settled("UPDATE_COMPLETE"), false);
      for (const id of ["A17b", "A17c"]) {
        expect(why(unsigned, id)).toBe(
          `${id} does not apply yet. You can turn on Defend in the first signature (A13) or sign to turn it on later in Settings > Defend. A wardensec-defend stack already stands (UPDATE_COMPLETE). Setup reads this step from that stack once Defend is on.`,
        );
      }
    });

    it("names no Defend figure when every Defend step is skipped", () => {
      const walk = walkOf({ ...input, skipped: new Set<ActId>(["A17", "A17b"]) });
      expect(walk.monthlyUsd).toBe(10);
      expect(walk.defendUsd).toBe(0);
      expect(page(walk)).toContain("About $10.00 a month.");
      expect(page(walk)).not.toContain("Defend");
    });
  });

  it("says the reason once when no row could be read, rather than sixteen times", () => {
    const acts = [act("A01"), act("A02")];
    const walk: Walk = walkOf({
      catalogue: catalogueOf(acts),
      survey: surveyOf({ A01: "pending", A02: "pending" }),
      stacks: new Map(),
      skipped: new Set(),
    });
    const reason = "there is no stack named wardensec-edge in eu-central-1 yet";
    const withReason: Walk = { ...walk, lines: walk.lines.map((l) => ({ ...l, why: `x ${reason} y` })) };
    const text = planLines(withReason, catalogueOf(acts), { reason, firstRun: false }).join("\n");
    expect(text.split(reason)).toHaveLength(2);
    expect(text).toContain("None of the 12 checklist rows could be read:");
    expect(text).toContain("R6 could not be read yet, for the reason above.");
  });

  // A first install has no console yet, which is not an error: one line says when the rows fill in, and no step
  // repeats a reason.
  it("says in one line, on a first run, that the checklist rows fill in after A10", () => {
    const acts = [act("A01"), act("A02")];
    const walk: Walk = walkOf({
      catalogue: catalogueOf(acts),
      survey: surveyOf({ A01: "verified", A02: "pending" }),
      stacks: new Map(),
      skipped: new Set(),
    });
    const reason = "there is no stack named wardensec-edge in eu-central-1 yet";
    const withReason: Walk = { ...walk, lines: walk.lines.map((l) => ({ ...l, why: `x ${reason} y` })) };
    const text = planLines(withReason, catalogueOf(acts), { reason, firstRun: true }).join("\n");
    expect(text).toContain("1 of 2 steps is done");
    expect(text).toContain("The 12 checklist rows read the console; they fill in after A10.");
    expect(text).not.toContain(reason);
    expect(text).not.toContain("could not be read");
    expect(text.match(/fills? in after/g)).toHaveLength(1);
    expect(text).toMatch(/^ {2}A02 .*\n\n/m);
  });

  it("counts steps with the singular where one is done or one is listed", () => {
    expect(stepsDone(1, 23)).toBe("1 of 23 steps is done");
    expect(stepsDone(0, 2)).toBe("0 of 2 steps are done");
    expect(stepsDone(1, 1)).toBe("1 of 1 step is done");
  });

  it("prints an A00 refusal's sentence once and its command once, on its own line under the step", () => {
    const a00 = act("A00", { kind: "local", stack: undefined, verifiedBy: PREFLIGHT_ROW, title: "Preflight" });
    const f: PreflightFacts = {
      region: "eu-central-1",
      caller: { account: "111122223333", arn: "arn:aws:sts::111122223333:assumed-role/Admin/me", partition: "aws" },
      clockSkewMs: 0,
      installPresent: false,
      organisation: { member: false },
      lambda: { concurrencyLimit: 1000, unreserved: 1000 },
      imageStore: { engine: "docker", version: "27.1.1" },
      launcher: { version: "1.0.0", min: "1.0.0" },
      licence: "valid",
      cluster: {
        found: true,
        name: "prod",
        version: "1.32",
        podIdentityAgent: true,
        networkPolicy: true,
        authMode: "CONFIG_MAP",
        endpointPrivate: true,
        auditLogging: true,
      },
      parentZoneHere: true,
    };
    const screen = preflightScreen(f);
    const row = screen.rows.find((r) => r.status === "refuse");
    const refused: VerifyVerdict = { verdict: "failed", result: preflightResult(screen, new Date(0)) };
    const survey = surveyOf({ A00: "pending" });
    const walk = walkOf({
      catalogue: catalogueOf([a00]),
      survey: { ...survey, verdicts: new Map([["A00" as ActId, refused]]) },
      stacks: new Map(),
      skipped: new Set(),
    });
    const text = planLines(walk, catalogueOf([a00]), null).join("\n");
    expect(row?.id).toBe("ACCESS_MODE_CONFIG_MAP");
    expect(text.replace(/\n +/g, " ").split(row?.sentence ?? "")).toHaveLength(2);
    expect(text.replace(/\\\n */g, "").split(row?.command ?? "")).toHaveLength(2);
    expect(text.split("\n").some((line) => line.trimStart().startsWith(row?.command?.slice(0, 32) ?? ""))).toBe(true);
  });

  it("fills a parameter from the answer it names, and the capability hash from the image", () => {
    const catalogue = catalogueOf([act("A01")]);
    const p = parametersFor({
      catalogue,
      act: act("A01"),
      answers: ANSWERS,
      capabilitiesSha256: "c".repeat(64),
      extra: { ExternalId: "typed-once" },
    });
    expect(p).toEqual({
      ClusterName: "demo-cluster",
      ReviewedCapabilities: "c".repeat(64),
      ExternalId: "typed-once",
    });
    // With no capability manifest in the image the parameter is left out rather than invented: AWS then names it.
    expect(parametersFor({ catalogue, act: act("A01"), answers: ANSWERS, capabilitiesSha256: null })).toEqual({
      ClusterName: "demo-cluster",
    });
    const provenance = parameterProvenance(catalogue, act("A01"), { extra: { ExternalId: "typed-once" } }).join("\n");
    expect(provenance).toContain('← your answer "cluster"');
    expect(provenance).toContain("← the capability manifest this image carries, hashed");
    expect(provenance).toContain("← you typed it for this step only");
  });

  it("names the release as the source of the two versions, because nobody answered them", () => {
    // The provenance block is the one place a reader can check a pre-filled value. Saying "your answer" about a
    // value that came out of the release manifest is the kind of claim this product refuses everywhere else — and
    // these two are the ones a reader is least able to sanity-check by eye.
    const base = catalogueOf([act("A01")]);
    const withVersions: BoundCatalogue = {
      ...base,
      parameters: new Map([
        [
          "A01",
          [
            { name: "HelperCodeVersion", from: "helperCodeVersion" as const },
            { name: "ResponderCodeVersion", from: "responderCodeVersion" as const },
            { name: "SignerCodeVersion", from: "signerCodeVersion" as const },
          ],
        ],
      ]),
    };
    const versions = {
      helperCodeVersion: "Ice88sebB71Mok",
      responderCodeVersion: "fGPfPqph_ixez4",
      signerCodeVersion: "Sg5qWm2_signer",
    };
    expect(
      parametersFor({ catalogue: withVersions, act: act("A01"), answers: ANSWERS, capabilitiesSha256: null, versions }),
    ).toEqual({
      HelperCodeVersion: "Ice88sebB71Mok",
      ResponderCodeVersion: "fGPfPqph_ixez4",
      SignerCodeVersion: "Sg5qWm2_signer",
    });
    // Absent rather than invented when the manifest records neither: AWS names the missing parameter before the
    // stack exists, which is a better failure than a stack that rolls back after making a hosted zone.
    expect(
      parametersFor({
        catalogue: withVersions,
        act: act("A01"),
        answers: ANSWERS,
        capabilitiesSha256: null,
        versions: null,
      }),
    ).toEqual({});

    const provenance = parameterProvenance(withVersions, act("A01")).join("\n");
    expect(provenance).not.toContain('← your answer "helperCodeVersion"');
    expect(provenance).not.toContain('← your answer "responderCodeVersion"');
    expect(provenance).toContain("A03's code record — the S3 object version of wardensec-helper.zip");
    expect(provenance).toContain("A03's code record — the S3 object version of wardensec-install.zip");
  });

  it("warns about an unmet dependency and an expiring session, and refuses neither", () => {
    const line = { act: act("A02", { needs: ["A01"] }), state: "now" as const, why: "", missing: ["A01"] as ActId[] };
    const warnings = actWarnings(line, "your session expires in 6 minutes");
    expect(warnings.join("\n")).toContain("needs A01");
    expect(warnings.join("\n")).toContain("a warning and not a refusal");
    expect(warnings.join("\n")).toContain("expires in 6 minutes");
    expect(actWarnings({ ...line, missing: [] }, null)).toEqual([]);
  });
});

// OrgId has a template default ("" pins every endpoint to this account). A refused or throttled read of the
// organization must not let that default apply silently: the act is refused until the operator types the value.
describe("an organization nobody could read", () => {
  const hub = {
    ...catalogueOf([act("A09")]),
    parameters: new Map([["A09", [{ name: "OrgId", from: "organizationId" as const }]]]),
  };
  const refused: Resolution = {
    values: new Map(),
    provenance: new Map(),
    unread: [
      {
        source: "organizationId",
        why: "reading this account's organization: AccessDeniedException",
        defaultApplies: ORGANIZATION_DEFAULT,
        refuseDefault: true,
      },
    ],
  };

  it("blocks the submit until OrgId is typed, and a typed value (even empty) lifts it", () => {
    expect(unreadBlocking(hub, act("A09"), {}, refused).map((b) => b.name)).toEqual(["OrgId"]);
    expect(unreadBlocking(hub, act("A09"), { OrgId: "" }, refused)).toEqual([]);
    expect(unreadBlocking(hub, act("A09"), { OrgId: "o-abcdefghij" }, refused)).toEqual([]);
  });

  it("does not block on an organization that was read, or on 'not in use'", () => {
    const read: Resolution = { values: new Map([["organizationId", ""]]), provenance: new Map(), unread: [] };
    expect(unreadBlocking(hub, act("A09"), {}, read)).toEqual([]);
  });

  it("names the read that failed, the flag that lifts it, and that nothing was done", () => {
    const text = unreadRefusal(act("A09"), unreadBlocking(hub, act("A09"), {}, refused)).join("\n");
    expect(text).toContain("AccessDeniedException");
    expect(text).toContain("--parameter OrgId=<value>");
    expect(text).toMatch(/default/);
    expect(text).toContain("This step submitted nothing.");
    // The prerequisite comes first and is the card's own, before the override.
    const fix = text.indexOf("Before this step can run, fix what stopped each read above and run it again");
    expect(fix).toBeGreaterThan(-1);
    expect(fix).toBeLessThan(text.indexOf("If you know the value, type it instead:"));
  });
});

// A02 is in the walk, after A01, verified by R0b and nothing else. Once the release is read it is the cursor, and
// nothing behind it (every stack act needs the release) is reached past a base and gate that do not exist.
describe("A02 in setup", () => {
  it("is the real catalog's step after A01, local, verified by R0b", async () => {
    const { ACT_SPECS } = await import("../../tools/acts/index.js");
    const ids = ACT_SPECS.map((a) => a.id);
    expect(ids.slice(0, 5)).toEqual(["A00", "A01", "A02", "A03", "A04"]);
    expect(ACT_SPECS.find((a) => a.id === "A03")).toMatchObject({ kind: "local", verifiedBy: "R0c", needs: ["A02"] });
    const a02 = ACT_SPECS.find((a) => a.id === "A02");
    expect(a02).toMatchObject({ kind: "local", verifiedBy: "R0b", needs: ["A01"], optional: false });
  });

  it("puts the cursor on A02 once the release is read, and on what follows once R0b answers done", () => {
    const acts = [
      act("A01", { kind: "local", stack: undefined, verifiedBy: "R0", title: "The release" }),
      act("A02", { kind: "local", stack: undefined, verifiedBy: "R0b", title: "Base and gate", needs: ["A01"] }),
      act("A04", { kind: "local", stack: undefined, verifiedBy: "R3", needs: ["A02"] }),
    ];
    const before = walkOf({
      catalogue: catalogueOf(acts),
      survey: surveyOf({ A01: "verified", A02: "pending", A04: "pending" }),
      stacks: new Map(),
      skipped: new Set(),
    });
    expect(before.cursor).toBe("A02");
    const after = walkOf({
      catalogue: catalogueOf(acts),
      survey: surveyOf({ A01: "verified", A02: "verified", A04: "pending" }),
      stacks: new Map(),
      skipped: new Set(),
    });
    expect(after.cursor).toBe("A04");
    expect(after.lines.map((l) => l.state)).toEqual(["done", "done", "now"]);
  });
});

describe("A06b held to the hub's commitment, through the walk", () => {
  const HUB = "9f".repeat(32);
  const DRAWN = "3b".repeat(32);
  const acts = [act("A06"), act("A06b"), act("A07")];
  const read = (): Survey => surveyOf({ A06: "verified", A06b: "verified", A07: "pending" });
  const stacks = new Map<ActId, StackState>([
    ["A06" as ActId, { known: true, status: "UPDATE_COMPLETE", id: "hub" }],
    ["A06b" as ActId, { known: true, status: "UPDATE_COMPLETE", id: "hub" }],
  ]);
  const walk = (drawn: string | undefined, hub: string | undefined) =>
    walkOf({ catalogue: catalogueOf(acts), survey: heldToHub(read(), drawn, hub), stacks, skipped: new Set() });

  it("shows A06b executed, not done, and moves on, when the words drawn here are not the hub's", () => {
    const w = walk(DRAWN, HUB);
    const line = w.lines.find((l) => l.act.id === "A06b");
    expect(line?.state).toBe("executed");
    expect(line?.why).toContain("A06b is NOT done");
    expect(line?.why).toContain("the setup words on this machine are not the hub's");
    expect(w.cursor).not.toBe("A06b");
    expect(w.unverified).toContain("A06b");
  });

  it("shows A06b done when the words drawn here are the hub's", () => {
    const w = walk(HUB, HUB);
    expect(w.lines.find((l) => l.act.id === "A06b")?.state).toBe("done");
    expect(w.cursor).toBe("A07");
  });
});

it("shows one short, hosting-specific decision for every ECS walk step", () => {
  const raw = buildCatalogue({ release: "v1.4.2" });
  const bound = bindCatalogue(CatalogueFile.parse(raw), { account: "123456789012", region: "eu-central-1" });
  if (!bound.ok) throw new Error(bound.lines.join("\n"));
  const ecs = catalogueFor(bound.catalogue, "ecs");
  const walked = walkOf({ catalogue: ecs, survey: surveyOf({}), stacks: new Map(), skipped: new Set() });
  expect(walked.lines.length).toBeGreaterThan(15);
  for (const { act } of walked.lines) {
    const options = { optional: act.optional, local: act.stack === undefined, columns: 80 };
    const screen = [...actPromptLines(act, options), actPromptQuestion(act, options)];
    expect(screen.length, act.id).toBeLessThanOrEqual(30);
    expect(
      screen.every((line) => line.length <= 80),
      act.id,
    ).toBe(true);
    expect(screen.join("\n"), act.id).not.toMatch(/\b(?:EKS|cluster|kubectl|[AR]\d{1,2}[bce]?)\b/i);
    expect(screen.join("\n"), act.id).toContain("d for details");
    expect(actPromptLines(act, { ...options, verbose: true })[0]).toContain(act.id);
  }
});
