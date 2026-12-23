import { describe, expect, it } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import { fixOf } from "../install/context.js";
import { R3 } from "../install/copy.js";
import { ACCOUNT, awsError, checkResult, fakeAws, hubAct, REGION, rowSaying, STACK_ID } from "./__fixtures__/acts.js";
import type { Act, Verifier } from "./act.js";
import { MASKED_PARAMETER, planFor, planSha256 } from "./plan.js";
import { type ActRunner, rederiveFromEstate, stateOf, surveyActs, verifyAct, verifySentence } from "./verify.js";

const act = hubAct();
const TEMPLATE_SHA = "a".repeat(64);
const TEMPLATE = {
  url: "https://wardensec-release.s3.eu-central-1.amazonaws.com/releases/v0.4.1/wardensec-hub.yaml",
  sha256: TEMPLATE_SHA,
};
const PARAMETERS = { ClusterName: "wardensec-dev", OrgId: "o-abcdefghij" };

describe("an act is verified by reading the estate, never by the call's own answer", () => {
  it("is verified when its checklist row says done", async () => {
    const verdict = await verifyAct(act, rowSaying("done"));
    expect(verdict.verdict).toBe("verified");
    expect(stateOf(verdict)).toBe("verified");
    expect(verifySentence(act, verdict)).toContain("A11 verified by R6");
  });

  it("is not done when the row says the operator still has something to do", async () => {
    for (const status of ["needs_you", "problem"] as const) {
      const verdict = await verifyAct(act, rowSaying(status));
      expect(verdict.verdict).toBe("failed");
      expect(stateOf(verdict)).toBe("pending");
    }
  });

  // Three answers that are not `done` and are not failures either. Calling any of them done is the failure this
  // enumeration exists to prevent.
  it("is still settling, not failed, when the row is waiting", async () => {
    const verdict = await verifyAct(act, rowSaying("waiting"));
    expect(verdict.verdict).toBe("pending");
    expect(verifySentence(act, verdict)).toContain("is not finished yet");
  });

  it("never treats a waiver as a reading", async () => {
    const verdict = await verifyAct(act, rowSaying("waived"));
    expect(verdict.verdict).toBe("waived");
    expect(stateOf(verdict)).toBe("pending");
    expect(verifySentence(act, verdict)).toContain("A waiver is someone's promise");
  });

  it("accepts not_needed for an optional act and refuses it for a required one", async () => {
    expect((await verifyAct({ ...act, optional: true }, rowSaying("not_needed"))).verdict).toBe("not_needed");
    expect((await verifyAct(act, rowSaying("not_needed"))).verdict).toBe("failed");
  });

  it("is unverifiable — not done, not failed — when the row could not be run", async () => {
    const denied = await verifyAct(act, () =>
      Promise.reject(new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403)),
    );
    expect(denied.verdict).toBe("unverifiable");
    expect(verifySentence(act, denied)).toContain("may not cloudformation:DescribeStacks");
    expect(verifySentence(act, denied)).toContain("nothing here says which");

    const broken = await verifyAct(act, () => Promise.reject(new Error("no context yet")));
    expect(broken.verdict).toBe("unverifiable");
    expect(verifySentence(act, broken)).toContain("R6 could not be run");
  });

  it("refuses an answer from a row the act did not name", async () => {
    const verdict = await verifyAct(act, () => Promise.resolve(checkResult("R4", "done")));
    expect(verdict.verdict).toBe("unverifiable");
    expect(verifySentence(act, verdict)).toBe("A11 names R6 and the checklist answered for R4");
  });

  it("prints a failed row's fix once and each line of its command on a line of its own", () => {
    const failed = (summary: string, text: string, copy?: string) =>
      verifySentence(act, {
        verdict: "failed",
        result: { ...checkResult("R6", "problem", summary), fix: fixOf(text, undefined, copy) },
      });
    expect(failed("The hub is missing.", "Run A06.")).toBe("A11 is NOT done — R6: The hub is missing. — Run A06.");
    expect(failed("The hub is missing. Run A06.", "Run A06.")).toBe(
      "A11 is NOT done — R6: The hub is missing. Run A06.",
    );
    expect(failed("The hub is missing.", "Run these.", "aws one\naws two").split("\n")).toEqual([
      "A11 is NOT done — R6: The hub is missing. — Run these.",
      "    aws one",
      "    aws two",
    ]);
  });
});

describe("a resumed install reads the estate for its cursor", () => {
  const acts = [
    hubAct({ id: "A09", needs: [], verifiedBy: "R4" }),
    hubAct({ id: "A10", needs: [], verifiedBy: "R5" }),
    hubAct({ id: "A11", needs: ["A09", "A10"], verifiedBy: "R6" }),
  ];

  it("points at the first act the estate does not already show as done", async () => {
    const green: ReadonlySet<Verifier> = new Set<Verifier>(["R4", "R5"]);
    const survey = await surveyActs(acts, (row) =>
      Promise.resolve(checkResult(row, green.has(row) ? "done" : "needs_you")),
    );
    expect(survey.cursor.done).toEqual(["A09", "A10"]);
    expect(survey.cursor.next).toBe("A11");
    expect(survey.verdicts.get("A11")?.verdict).toBe("failed");
  });

  it("asks each checklist row once however many acts name it", async () => {
    const asked: Verifier[] = [];
    await surveyActs([...acts, hubAct({ id: "A12", needs: ["A11"], verifiedBy: "R6" })], (row) => {
      asked.push(row);
      return Promise.resolve(checkResult(row, "done"));
    });
    expect(asked.filter((r) => r === "R6")).toHaveLength(1);
  });

  it("carries a skipped act as settled without calling it done", async () => {
    const survey = await surveyActs(acts, rowSaying("done"), new Set(["A10"]));
    expect(survey.states.get("A10")).toBe("skipped");
    expect(survey.verdicts.has("A10")).toBe(false);
    expect(survey.cursor.done).toEqual(["A09", "A11"]);
  });
});

// The act that closed setup (A17, verified by R14) is retired with the setup plane; so are its tests.

describe("the plan, re-derived from the stack that was just touched", () => {
  const plan = planFor(act, PARAMETERS, TEMPLATE);
  const described = (map: Record<string, string>) => ({
    Stacks: [
      {
        StackId: STACK_ID,
        StackName: "wardensec-hub",
        StackStatus: "CREATE_COMPLETE",
        Parameters: Object.entries(map).map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue })),
      },
    ],
  });

  it("agrees when AWS reports what was approved", async () => {
    const { aws } = fakeAws(() => described(PARAMETERS));
    const r = await rederiveFromEstate(aws, plan);
    expect(r.ok).toBe(true);
    expect(r.reported).toBe(planSha256(plan));
  });

  it("disagrees when the stack carries a parameter nobody approved", async () => {
    const { aws } = fakeAws(() => described({ ...PARAMETERS, OrgId: "o-somethingelse" }));
    const r = await rederiveFromEstate(aws, plan);
    expect(r.ok).toBe(false);
    expect(r.differences).toEqual([{ name: "OrgId", planned: "o-abcdefghij", reported: "o-somethingelse" }]);
  });

  // Both values come from the plan and neither is the caller's to supply. The caller is built once, from the
  // SESSION's region, so a call that passes no region reads whatever stack of that name exists at home; and a second
  // reading that reads whatever identifier it was handed is not a second reading of what was approved.
  it("describes the stack the plan names, in the region the plan names", async () => {
    const { aws, calls } = fakeAws(() => described(PARAMETERS));
    await rederiveFromEstate(aws, { ...plan, region: "eu-west-2" });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.input.StackName).toBe(plan.stack_name);
    expect(calls[0]?.region).toBe("eu-west-2");
  });

  // A template parameter with a DefaultValue that the act supplied no value for never enters the plan, and
  // CloudFormation reports it all the same. Counting it as one AWS reports and no one approved calls a successful
  // act DIVERGED. The exclusion is by name: anything the template does not default is still a divergence.
  it("does not call a template-defaulted parameter one nobody approved", async () => {
    const estate = () => described({ ...PARAMETERS, GlobalRegion: "us-east-1" });
    const excluded = await rederiveFromEstate(fakeAws(estate).aws, plan, new Set(["GlobalRegion"]));
    expect(excluded.ok).toBe(true);
    expect(excluded.extra).toEqual([]);
    expect(excluded.defaulted).toEqual(["GlobalRegion"]);

    const counted = await rederiveFromEstate(fakeAws(estate).aws, plan, new Set(["SomeOtherParameter"]));
    expect(counted.ok).toBe(false);
    expect(counted.extra).toEqual(["GlobalRegion"]);
    expect(counted.defaulted).toEqual([]);
  });

  it("reports a stack AWS will not describe as the error it is", async () => {
    const { aws } = fakeAws(() => awsError("ValidationError", 400));
    await expect(rederiveFromEstate(aws, plan)).rejects.toBeInstanceOf(AwsCallError);
  });

  it("says it could not compare a NoEcho parameter rather than calling it equal", async () => {
    const secret = planFor(act, { ...PARAMETERS, ExternalId: "s3cr3t" }, TEMPLATE);
    const { aws } = fakeAws(() => described({ ...PARAMETERS, ExternalId: MASKED_PARAMETER }));
    const r = await rederiveFromEstate(aws, secret);
    expect(r.masked).toEqual(["ExternalId"]);
    expect(r.reported).toBeNull();
  });
});

describe("the fixture estate is the one this product actually runs in", () => {
  it("names an account and region the plan carries", () => {
    expect(planFor(act, PARAMETERS, TEMPLATE).account).toBe(ACCOUNT);
    expect(planFor(act, PARAMETERS, TEMPLATE).region).toBe(REGION);
  });
});

// An R3 line carries its command in the sentence, and a copy line already in it never prints a second time.
describe("an R3 line in the plan", () => {
  const r3Changed = (): ActRunner => () =>
    Promise.resolve({
      ...checkResult("R3", "problem", "This release's capability manifest changed (930a... -> 1b87...)."),
      fix: fixOf(R3.reviewFix(R3.edgeAct, "wardensec-edge"), undefined, R3.reviewCommand),
    });

  it("names the review command on A04's NOT-done line and points at nothing below", async () => {
    const a04 = { ...act, id: "A04", verifiedBy: "R3" } as Act;
    const line = verifySentence(a04, await verifyAct(a04, r3Changed()));
    expect(line).toContain("A04 is NOT done — R3:");
    expect(line.split("warden --root-sha256=<root-sha256> setup show --to <release> --step A04")).toHaveLength(2);
    expect(line).not.toContain("below");
    expect(line).not.toContain("Defend");
  });

  it("adds the Defend sentence only on the Defend acts R3 holds", async () => {
    for (const id of ["A17", "A17b", "A17c"]) {
      const a = { ...act, id, verifiedBy: "R3" } as Act;
      expect(verifySentence(a, await verifyAct(a, r3Changed())), id).toContain(R3.defendWaits);
    }
  });
});
