import { describe, expect, it } from "vitest";
import { hubAct } from "./__fixtures__/acts.js";
import { Act, type ActId, type ActState, actIssues, costPerMonth, cursorFor, progressSentence, usd } from "./act.js";

describe("a step's disclosure has to agree with its own change list", () => {
  it("passes a disclosure whose sentences and rows are the same set", () => {
    expect(actIssues(hubAct())).toEqual([]);
  });

  it("refuses a resource the template adds and nobody described", () => {
    const act = hubAct();
    const issues = actIssues({
      ...act,
      disclosure: {
        ...act.disclosure,
        changes: [...act.disclosure.changes, { logicalId: "PagerTopic", type: "AWS::SNS::Topic", action: "Add" }],
      },
    });
    expect(issues).toEqual(["A11: PagerTopic (Add) has no sentence the operator can read"]);
  });

  it("holds a removal to its change row in both directions", () => {
    // A Remove row with no sentence is an operator approving a deletion nobody described, and a removes sentence
    // with no Remove row is a card promising to take something away that nothing will hold it to. Closing setup is
    // the act that produces both shapes, so both are refused before a card can be rendered.
    const act = hubAct();
    const secret = { logicalId: "BootstrapSecret", type: "AWS::SecretsManager::Secret" };
    expect(
      actIssues({
        ...act,
        disclosure: { ...act.disclosure, changes: [...act.disclosure.changes, { ...secret, action: "Remove" }] },
      }),
    ).toEqual(["A11: BootstrapSecret (Remove) has no sentence the operator can read"]);
    expect(
      actIssues({
        ...act,
        disclosure: {
          ...act.disclosure,
          removes: [{ ...secret, name: "", sentence: "the first operator's one-time code" }],
        },
      }),
    ).toEqual(["A11: removes BootstrapSecret, which no change row removes"]);
    expect(
      actIssues({
        ...act,
        disclosure: {
          ...act.disclosure,
          removes: [{ ...secret, name: "", sentence: "the first operator's one-time code" }],
          changes: [...act.disclosure.changes, { ...secret, action: "Add" }],
        },
      }),
    ).toEqual(["A11: removes BootstrapSecret, which AWS would Add"]);
    expect(
      actIssues({
        ...act,
        disclosure: {
          ...act.disclosure,
          removes: [{ ...secret, name: "", sentence: "the first operator's one-time code" }],
          changes: [...act.disclosure.changes, { ...secret, action: "Remove" }],
        },
      }),
    ).toEqual([]);
  });

  it("refuses a sentence about a resource no change row touches", () => {
    const act = hubAct();
    const issues = actIssues({
      ...act,
      disclosure: {
        ...act.disclosure,
        creates: [
          ...act.disclosure.creates,
          { logicalId: "Ghost", type: "AWS::SNS::Topic", name: "", sentence: "a topic this step never makes" },
        ],
      },
    });
    expect(issues).toEqual(["A11: creates Ghost, which no change row adds"]);
  });

  it("refuses a replacement on a step summary that names nothing as irreversible", () => {
    const act = hubAct();
    const issues = actIssues({
      ...act,
      disclosure: {
        ...act.disclosure,
        irreversible: [],
        changes: act.disclosure.changes.map((c) =>
          c.logicalId === "StateBucket" ? { ...c, replacement: true as const } : c,
        ),
      },
    });
    expect(issues).toContain("A11: StateBucket is replaced and the step summary names nothing as irreversible");
  });

  it("refuses a retained resource this step does not touch, and a described type that is not the template's", () => {
    const act = hubAct();
    expect(
      actIssues({
        ...act,
        disclosure: {
          ...act.disclosure,
          retains: [
            ...act.disclosure.retains,
            { logicalId: "Elsewhere", type: "AWS::S3::Bucket", name: "", why: "DeletionPolicy" as const },
          ],
        },
      }),
    ).toEqual(["A11: retains Elsewhere, which this step does not touch"]);
    expect(
      actIssues({
        ...act,
        disclosure: {
          ...act.disclosure,
          creates: act.disclosure.creates.map((c) =>
            c.logicalId === "StateKey" ? { ...c, type: "AWS::KMS::Alias" } : c,
          ),
        },
      }),
    ).toEqual(["A11: StateKey is AWS::KMS::Key, not AWS::KMS::Alias"]);
  });

  it("refuses a hand-off that carries a stack, and a stack step that carries none", () => {
    const act = hubAct();
    expect(actIssues({ ...act, kind: "handoff" })).toContain("A11: a handoff step names a stack");
    const { stack: _dropped, ...withoutStack } = act;
    expect(actIssues(withoutStack as typeof act)).toContain("A11: a stack step names no stack");
  });

  it("parses as acts.json and refuses an unknown checklist row", () => {
    expect(Act.safeParse(hubAct()).success).toBe(true);
    expect(Act.safeParse({ ...hubAct(), verifiedBy: "R99" }).success).toBe(false);
    expect(Act.safeParse({ ...hubAct(), id: "eleven" }).success).toBe(false);
  });
});

describe("what one step costs a month", () => {
  it("sums every line, measured ones included, to the cent", () => {
    expect(costPerMonth(hubAct().disclosure)).toBe(3.1);
    expect(usd(3.1)).toBe("$3.10");
    expect(usd(-0.5)).toBe("-$0.50");
  });
});

describe("the cursor, computed rather than stored", () => {
  const acts = [
    hubAct({ id: "A09", needs: [], title: "The four operator roles" }),
    hubAct({ id: "A10", needs: [], title: "VPC endpoints" }),
    hubAct({ id: "A11", needs: ["A09", "A10"], title: "The hub" }),
    hubAct({ id: "A12", needs: ["A11"], title: "The hub-global" }),
  ];
  const state = (entries: Record<string, ActState>): ReadonlyMap<ActId, ActState> => new Map(Object.entries(entries));

  it("points at the first step whose needs are settled and whose own reading is not", () => {
    const cursor = cursorFor(acts, state({ A09: "verified", A10: "verified", A11: "pending", A12: "pending" }));
    expect(cursor.next).toBe("A11");
    expect(cursor.done).toEqual(["A09", "A10"]);
    expect(cursor.blocked).toEqual([{ id: "A12", missing: ["A11"] }]);
  });

  it("treats a step the operator skipped as settled for what depends on it, and not as done", () => {
    const cursor = cursorFor(acts, state({ A09: "verified", A10: "skipped", A11: "pending", A12: "pending" }));
    expect(cursor.next).toBe("A11");
    expect(cursor.done).toEqual(["A09"]);
  });

  it("says what is already done and what has not started", () => {
    const cursor = cursorFor(acts, state({ A09: "verified", A10: "verified", A11: "pending", A12: "pending" }));
    expect(progressSentence(cursor, acts)).toBe("A09, A10 finished and verified; A11 (The hub) has not started.");
  });

  it("says so when nothing is finished, and when everything is", () => {
    expect(progressSentence(cursorFor(acts, state({})), acts)).toContain("Nothing is finished yet");
    const all = state({ A09: "verified", A10: "verified", A11: "verified", A12: "verified" });
    expect(progressSentence(cursorFor(acts, all), acts)).toContain("Every step is done.");
  });
});
