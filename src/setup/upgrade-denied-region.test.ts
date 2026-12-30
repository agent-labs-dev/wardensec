// `warden upgrade` looks for Warden stacks in every enabled Region before it builds the deployment plan.
import { describe, expect, it } from "vitest";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { closedRegions, discoverRegionalDeployments } from "./deployment-review.js";
import { publishWithCause } from "./dispatch.js";

const ACCOUNT = "111122223333";
const HOME = "us-east-1";
const REGIONS = ["eu-central-1", "eu-north-1", HOME];
const AUDIT = "wardensec-member-audit-eu-central-1";

/** One audit stack in eu-central-1, no other Warden stack to find, and one Region that answers with `failure`. */
const account = (failed: string, failure: AwsCallError) =>
  ({
    call: (
      _service: string,
      _action: string,
      _input: unknown,
      schema: { parse(value: unknown): unknown },
      options: { region?: string },
    ) => {
      if (options.region === failed) return Promise.reject(failure);
      const stacks = options.region === "eu-central-1" ? [AUDIT] : [];
      return Promise.resolve(
        schema.parse({ StackSummaries: stacks.map((name) => ({ StackName: name, StackStatus: "CREATE_COMPLETE" })) }),
      );
    },
  }) as unknown as AwsCaller;
/** The answer of an account whose organization closes the Regions it does not use. */
const closed = new AwsCallError(
  "cloudformation",
  "ListStacks",
  "AccessDenied",
  403,
  undefined,
  "service control policy",
);

/** The last argument gets the name of every Region that the plan leaves out. */
const discover: (
  aws: AwsCaller,
  account: string,
  home: string,
  regions: readonly string[],
  closed?: (region: string) => void,
) => ReturnType<typeof discoverRegionalDeployments> = discoverRegionalDeployments;

/** The plan step of `warden upgrade`, with the project's own wording of a failure. */
async function plan(aws: AwsCaller) {
  const left: string[] = [];
  let found: string[] = [];
  const answer = await publishWithCause({}, async () => {
    found = (await discover(aws, ACCOUNT, HOME, REGIONS, (region) => left.push(region))).map(
      ({ target }) => (target as { name: string }).name,
    );
    return { ok: true };
  })();
  return { answer, found, left };
}

describe("the deployment plan of an upgrade", () => {
  it("does not stop at a Region that an organization policy closes", async () => {
    const { answer, found, left } = await plan(account("eu-north-1", closed));
    expect(answer).toEqual({ ok: true });
    expect(found).toEqual([AUDIT]);
    expect(left).toEqual(["eu-north-1"]);
  });

  it.each([
    ["the home Region is closed", HOME, closed],
    ["a Region does not answer", "eu-north-1", new AwsCallError("cloudformation", "ListStacks", "Throttling", 400)],
    [
      "the session lacks the action",
      "eu-north-1",
      new AwsCallError("cloudformation", "ListStacks", "AccessDenied", 403),
    ],
  ])("control: stops when %s", async (_what, region, failure) => {
    expect((await plan(account(region, failure))).answer).toMatchObject({ ok: false });
  });
});

describe("the Regions that a plan leaves out", () => {
  const hub = { RegionalAuditRegions: "eu-central-1,eu-west-3" };

  it("are named when the hub holds no audit stack there", () => {
    expect(closedRegions(["eu-north-1"], hub)).toEqual({ note: expect.stringContaining("in eu-north-1.") });
    expect(closedRegions(["eu-north-1"], {})).toEqual({ note: expect.stringContaining("in eu-north-1.") });
  });

  // The Region could not be read, so the note must not say that nothing is there.
  it("are described by what the hub lists, and by nothing that was not read", () => {
    const answer = closedRegions(["eu-north-1"], hub);
    const note = answer !== null && "note" in answer ? answer.note : "";
    expect(note).toContain("The hub lists no audit stack there");
    expect(note).toContain("If a stack of this install is still there, this upgrade does not change it.");
    expect(note).not.toMatch(/this install has no/i);
  });

  it("stop the plan when the hub lists an audit stack there, or was not read", () => {
    expect(closedRegions(["eu-north-1", "eu-west-3"], hub)).toEqual({ stop: expect.stringContaining("in eu-west-3,") });
    expect(closedRegions(["eu-north-1"], null)).toEqual({ stop: expect.stringContaining("the hub was not read") });
  });

  it("change nothing when no Region is closed", () => {
    expect(closedRegions([], null)).toBeNull();
  });
});
