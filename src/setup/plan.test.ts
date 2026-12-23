import { describe, expect, it } from "vitest";
import { sha256Hex } from "../model/primitives.js";
import { hubAct } from "./__fixtures__/acts.js";
import {
  changeSetNameFor,
  clientTokenFor,
  divergenceLines,
  journalParameters,
  MASKED_PARAMETER,
  planFor,
  planSha256,
  rederivePlan,
} from "./plan.js";

const TEMPLATE_SHA = "a".repeat(64);
const TEMPLATE_URL = "https://wardensec-release.s3.eu-central-1.amazonaws.com/releases/v0.4.1/wardensec-hub.yaml";
const TEMPLATE = { url: TEMPLATE_URL, sha256: TEMPLATE_SHA };
const PARAMETERS = { ClusterName: "wardensec-dev", OrgId: "o-abcdefghij", StateRetentionDays: "400" };
const plan = () => planFor(hubAct(), PARAMETERS, TEMPLATE);

describe("the plan and its hash", () => {
  it("hashes the same however the parameters were written down", () => {
    const one = planSha256(planFor(hubAct(), PARAMETERS, TEMPLATE));
    const other = planSha256(
      planFor(hubAct(), { StateRetentionDays: "400", OrgId: "o-abcdefghij", ClusterName: "wardensec-dev" }, TEMPLATE),
    );
    expect(one).toBe(other);
    expect(one).toMatch(/^[0-9a-f]{64}$/);
  });

  it("moves when any one thing the operator approved moves", () => {
    const base = planSha256(plan());
    expect(planSha256(planFor(hubAct(), { ...PARAMETERS, StateRetentionDays: "30" }, TEMPLATE))).not.toBe(base);
    expect(planSha256(planFor(hubAct(), PARAMETERS, { ...TEMPLATE, sha256: "b".repeat(64) }))).not.toBe(base);
    const elsewhere = hubAct();
    expect(
      planSha256(
        planFor(
          { ...elsewhere, stack: { ...elsewhere.stack, region: "ap-northeast-1" } as typeof elsewhere.stack },
          PARAMETERS,
          TEMPLATE,
        ),
      ),
    ).not.toBe(base);
  });

  it("sorts the capabilities it acknowledges, so two equal plans are one hash", () => {
    const act = hubAct();
    const one = planFor(
      { ...act, stack: { ...act.stack, capabilities: ["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"] } as typeof act.stack },
      PARAMETERS,
      TEMPLATE,
    );
    const other = planFor(
      { ...act, stack: { ...act.stack, capabilities: ["CAPABILITY_NAMED_IAM", "CAPABILITY_IAM"] } as typeof act.stack },
      PARAMETERS,
      TEMPLATE,
    );
    expect(planSha256(one)).toBe(planSha256(other));
  });

  it("refuses to plan an act with no stack", () => {
    expect(() => planFor(hubAct({ kind: "handoff", stack: undefined }), PARAMETERS, TEMPLATE)).toThrow(
      /no stack to plan/,
    );
  });
});

describe("the idempotency token and the change set's name", () => {
  it("gives one plan one token per attempt, and AWS accepts the shape", () => {
    const sha = planSha256(plan());
    const first = clientTokenFor(sha, 1);
    expect(first).toBe(clientTokenFor(sha, 1));
    expect(first).not.toBe(clientTokenFor(sha, 2));
    expect(first).toMatch(/^[a-zA-Z0-9][-a-zA-Z0-9]{0,127}$/);
    expect(() => clientTokenFor(sha, 0)).toThrow();
  });

  it("names the change set after the act and the plan, within CloudFormation's pattern", () => {
    const name = changeSetNameFor(planSha256(plan()), hubAct(), 1);
    expect(name).toMatch(/^[a-zA-Z][-a-zA-Z0-9]{0,127}$/);
    expect(name).toContain("a11");
  });
});

describe("what the journal is allowed to hold about a parameter", () => {
  it("keeps a plain value and replaces a NoEcho one with its digest", () => {
    const stored = journalParameters(
      { OrgId: "o-abcdefghij", ExternalId: "s3cr3t-external-id" },
      new Set(["ExternalId"]),
    );
    expect(stored.OrgId).toBe("o-abcdefghij");
    expect(stored.ExternalId).toEqual({ noEcho: true, sha256: sha256Hex("s3cr3t-external-id") });
    expect(JSON.stringify(stored)).not.toContain("s3cr3t-external-id");
  });

  it("lets a reader prove which value was used without the value being there", () => {
    const stored = journalParameters({ ExternalId: "the-one-we-used" }, new Set(["ExternalId"]));
    const held = stored.ExternalId;
    expect(typeof held === "object" && held.sha256).toBe(sha256Hex("the-one-we-used"));
    expect(typeof held === "object" && held.sha256).not.toBe(sha256Hex("some-other-value"));
  });
});

describe("re-deriving the plan from what AWS reports", () => {
  const reported = (map: Record<string, string>) =>
    Object.entries(map).map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }));

  it("agrees when the stack carries exactly what was approved", () => {
    const r = rederivePlan(plan(), reported(PARAMETERS));
    expect(r.ok).toBe(true);
    expect(r.reported).toBe(r.planned);
    expect(r.masked).toEqual([]);
  });

  it("names the parameter that differs, with both values", () => {
    const r = rederivePlan(plan(), reported({ ...PARAMETERS, StateRetentionDays: "30" }));
    expect(r.ok).toBe(false);
    expect(r.differences).toEqual([{ name: "StateRetentionDays", planned: "400", reported: "30" }]);
    expect(r.reported).not.toBe(r.planned);
    expect(divergenceLines(r).join("\n")).toContain("StateRetentionDays: approved 400 — AWS reports 30");
  });

  it("names a parameter AWS reports that nobody approved, and one approved that AWS does not have", () => {
    const { StateRetentionDays: _dropped, ...fewer } = PARAMETERS;
    const r = rederivePlan(plan(), reported({ ...fewer, SomethingElse: "x" }));
    expect(r.ok).toBe(false);
    expect(r.missing).toEqual(["StateRetentionDays"]);
    expect(r.extra).toEqual(["SomethingElse"]);
    expect(divergenceLines(r).join("\n")).toContain("SomethingElse: AWS reports it and no one approved it");
  });

  // The trap this exists for: DescribeStacks answers **** for every NoEcho parameter, so a plain hash comparison would
  // call every install with a NoEcho parameter diverged. Warden says what it could not compare instead of guessing.
  it("does not call a masked NoEcho parameter a difference, and does not call it a match either", () => {
    const secret = planFor(hubAct(), { ...PARAMETERS, ExternalId: "s3cr3t" }, TEMPLATE);
    const r = rederivePlan(secret, reported({ ...PARAMETERS, ExternalId: MASKED_PARAMETER }));
    expect(r.ok).toBe(true);
    expect(r.differences).toEqual([]);
    expect(r.masked).toEqual(["ExternalId"]);
    expect(r.reported).toBeNull();
    const said = divergenceLines(r).join("\n");
    expect(said).toContain("not compared: ExternalId");
    expect(said).toContain("plan as AWS reports not reproducible");
  });

  it("still fails on a comparable parameter when another one is masked", () => {
    const secret = planFor(hubAct(), { ...PARAMETERS, ExternalId: "s3cr3t" }, TEMPLATE);
    const r = rederivePlan(secret, reported({ ...PARAMETERS, StateRetentionDays: "30", ExternalId: MASKED_PARAMETER }));
    expect(r.ok).toBe(false);
    expect(r.masked).toEqual(["ExternalId"]);
    expect(r.differences).toEqual([{ name: "StateRetentionDays", planned: "400", reported: "30" }]);
  });
});
