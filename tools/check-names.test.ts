import { describe, expect, it } from "vitest";
import {
  CHECKED_TEMPLATES,
  checkNames,
  EXIT,
  main,
  type NameProbes,
  type Presence,
  parametersOf,
  report,
  USAGE,
  verdictOf,
} from "./check-names.js";
import { DEFAULT_STACK_ID, type EstateIdentity } from "./estate-names.js";
import { TEMPLATES } from "./policy-docs.js";

// The pre-flight is only worth having if it is specific: the resource, whose it is, and what can be done about it,
// before a stack is created rather than after one half-built itself. These hold that sentence to its shape.

const ID: EstateIdentity = {
  installId: "abcdefgh",
  account: "000000000000",
  region: "us-west-1",
  stackId: DEFAULT_STACK_ID,
};

// `taken` is what a read that only established existence returns; `mine` is reserved for a read that saw the owner
// tag. The fixture takes a `true` as "exists, ownership unknown" so the default case in these tests is the honest one.
function probes(
  taken: Readonly<Record<string, string | true>>,
  refuse: readonly string[] = [],
  owned: readonly string[] = [],
): NameProbes {
  const answer = (name: string): Promise<Presence> => {
    if (refuse.includes(name)) {
      return Promise.resolve({ state: "unchecked", reason: "this session may not read it (AccessDenied)" });
    }
    const found = taken[name];
    if (found === undefined) return Promise.resolve({ state: "free" });
    const detail = found === true ? {} : { detail: found };
    return Promise.resolve(owned.includes(name) ? { state: "mine", ...detail } : { state: "taken", ...detail });
  };
  const kinds: (keyof NameProbes)[] = [
    "bucket",
    "role",
    "managedPolicy",
    "kmsAlias",
    "logGroup",
    "metricFilter",
    "alarm",
    "dashboard",
    "topic",
    "secret",
    "eventRule",
    "eventBus",
    "queue",
    "analyzer",
    "securityGroup",
    "resolverConfig",
    "lambdaFunction",
  ];
  return Object.fromEntries(kinds.map((k) => [k, answer])) as unknown as NameProbes;
}

describe("what the two hub stacks are about to call things", () => {
  it("checks the stacks that leave something behind, and says so in the usage", () => {
    expect([...CHECKED_TEMPLATES]).toEqual(["hub", "hub-global"]);
    expect(USAGE).toContain("--install-id");
    expect(USAGE).not.toContain("--env");
    expect(USAGE).toContain("--set");
  });

  it("refuses to run without the hub's InstallId, before any AWS call", async () => {
    const write = process.stderr.write;
    process.stderr.write = (() => true) as typeof process.stderr.write;
    try {
      expect(await main(["--region", "us-west-1"])).toBe(2);
      expect(await main(["--install-id", "wardensec"])).toBe(2);
      expect(await main(["--install-id", "ABCDEFGH"])).toBe(2);
    } finally {
      process.stderr.write = write;
    }
  });

  it("reads every name once and reports a clean account as free", async () => {
    const checks = await checkNames(ID, probes({}));
    expect(checks.length).toBeGreaterThan(35);
    expect(checks.every((c) => c.presence.state === "free")).toBe(true);
    const lines = report(ID, checks).join("\n");
    expect(lines).toContain("Nothing to decide: every name this launch creates is free.");
    expect(lines).not.toContain("Your choices");
    expect(verdictOf(checks)).toBe("clean");
    expect(EXIT[verdictOf(checks)]).toBe(0);
  });

  it("names the surviving state bucket, says whose it is, and gives the two answers", async () => {
    const bucket = `wardensec-state-${ID.account}-${ID.installId}`;
    const checks = await checkNames(
      ID,
      probes(
        { [bucket]: "in us-west-1, Object Lock COMPLIANCE, default retention 30, tagged product=wardensec" },
        [],
        [bucket],
      ),
    );
    const text = report(ID, checks).join("\n");
    expect(text).toContain(`${bucket} (AWS::S3::Bucket) exists`);
    expect(text).toContain("left by an earlier run of this same install");
    expect(text).toContain("Object Lock COMPLIANCE, default retention 30");
    // The one sentence an operator most needs before they start deleting things.
    expect(text).toContain("not by root, not by AWS Support");
    expect(text).toContain("1. Launch with a new InstallId.");
    expect(text).toContain("2. Delete the leftovers and launch again");
    expect(text).not.toContain("3. ");
    expect(verdictOf(checks)).toBe("collision");
    expect(EXIT[verdictOf(checks)]).toBe(1);
  });

  it("says a bucket another account owns is not the operator's to take", async () => {
    const bucket = `wardensec-state-${ID.account}-${ID.installId}`;
    const foreign: NameProbes = {
      ...probes({}),
      bucket: () => Promise.resolve<Presence>({ state: "foreign", detail: "owned by another AWS account" }),
    };
    const text = report(ID, await checkNames(ID, foreign)).join("\n");
    expect(text).toContain(`${bucket} (AWS::S3::Bucket) exists, and it is not yours`);
    // And the summary says the same thing the line says. A foreign bucket counted under "already in this account"
    // is the one place this tool could contradict itself in the sentence an operator reads first.
    expect(text).toMatch(/: \d+ free, 0 already in this account, \d+ held by another AWS account, \d+ not checked\./);
  });

  it("a read that was refused is never reported as free", async () => {
    const alarm = "wardensec-deadman";
    const checks = await checkNames(ID, probes({}, [alarm]));
    const found = checks.find((c) => c.name.name === alarm);
    expect(found?.presence.state).toBe("unchecked");
    expect(report(ID, checks).join("\n")).toContain(`${alarm} (AWS::CloudWatch::Alarm) was not checked`);
  });

  it("tells a fixed name's leftover from this install's own survivor", async () => {
    const pager = "wardensec-notice";
    const ledger = `/wardensec/ledger/${ID.installId}`;
    const checks = await checkNames(ID, probes({ [pager]: true, [ledger]: true }, [], [pager, ledger]));
    const text = report(ID, checks).join("\n");
    expect(text).toContain(`Install ${ID.installId}, account ${ID.account}`);
    expect(text).toContain(`${pager} (AWS::SNS::Topic) exists, left by the install this account already had`);
    expect(text).toContain(`${ledger} (AWS::Logs::LogGroup) exists, left by an earlier run of this same install`);
    expect(text).toContain("outlived its stack and can be deleted");
  });
});

// A name is not a title deed. Every read here but two answers "there is something of that name in this account" and
// nothing else — GetRole carries the role's tags, and a bucket can be asked for its tag set, and that is the whole
// list. Calling the rest "yours, left by a previous run" and then printing "delete the leftovers and launch again"
// is how an operator deletes a resource that was never Warden's, on this tool's word.
describe("a name in this account is not evidence that it is this install's", () => {
  const role = "Wardensec-Hub-ReadOnly";

  it("does not call a resource the operator's own without the owner tag behind it", async () => {
    const checks = await checkNames(ID, probes({ [role]: "created 2026-01-01T00:00:00.000Z" }));
    expect(checks.find((c) => c.name.name === role)?.presence.state).toBe("taken");
    const text = report(ID, checks).join("\n");
    expect(text).toContain(`${role} (AWS::IAM::Role) exists, and this check did not establish whose it is`);
    expect(text).not.toContain("left by");
    // It is still a collision — the create call will fail on it either way — so the exit status is unchanged.
    expect(verdictOf(checks)).toBe("collision");
  });

  it("gates the delete advice on the ownership the lines above actually established", async () => {
    const text = report(ID, await checkNames(ID, probes({ [role]: true }))).join("\n");
    expect(text).toContain("only the lines above that say the resource is Warden's own");
    expect(text).toContain("find out before you delete it");
  });

  it("calls it the operator's own where the read did establish it", async () => {
    const checks = await checkNames(ID, probes({ [role]: "created 2026-01-01T00:00:00.000Z" }, [], [role]));
    expect(checks.find((c) => c.name.name === role)?.presence.state).toBe("mine");
    expect(report(ID, checks).join("\n")).toContain("left by the install this account already had");
  });
});

// The templates' conditions decide which of these names a launch creates. Probing all of them is right — an operator
// who later passes the parameter needs to have seen what is there — but failing the pre-flight on a name that this
// launch will not create sends somebody deleting an analyzer to get past a check that was never about them.
describe("a name this launch will not create is not a collision", () => {
  const analyzer = "wardensec-unused-access";

  it("marks the names behind a false condition, and keeps them out of the count and the exit status", async () => {
    const off: EstateIdentity = { ...ID, parameters: { CreateUnusedAccessAnalyzer: "false" } };
    const checks = await checkNames(off, probes({ [analyzer]: true }));
    const found = checks.find((c) => c.name.name === analyzer);
    expect(found?.name.condition).toBe("UnusedAccessAnalyzer");
    expect(found?.name.enabled).toBe(false);
    expect(verdictOf(checks)).toBe("clean");
    expect(EXIT[verdictOf(checks)]).toBe(0);
    const text = report(off, checks).join("\n");
    // Printed anyway, with the parameter that would make it matter.
    expect(text).toContain("but this launch does not create it: its resource is behind UnusedAccessAnalyzer");
    expect(text).toContain("sit behind a condition these parameters make false");
  });

  it("is a collision again the moment the launch says it will create it", async () => {
    const on: EstateIdentity = { ...ID, parameters: { CreateUnusedAccessAnalyzer: "true" } };
    const checks = await checkNames(on, probes({ [analyzer]: true }));
    expect(checks.find((c) => c.name.name === analyzer)?.name.enabled).toBe(true);
    expect(verdictOf(checks)).toBe("collision");
  });

  it("takes those parameters off the command line", () => {
    expect(
      parametersOf(["--set", "ConsoleEnabled=true", "--region", "us-west-1", "--set", "DnsAlarmsPage=false"]),
    ).toEqual({
      ConsoleEnabled: "true",
      DnsAlarmsPage: "false",
    });
    expect(parametersOf([])).toEqual({});
    expect(() => parametersOf(["--set", "ConsoleEnabled"])).toThrow(/--set takes Name=value/);
  });
});

// "Silence is treated as an incident" is the product's own rule, and its pre-flight does not get an exception. An
// account where every probe was refused has exactly the same output as one that was read and found clean, and the
// same exit code — so a deployment gate that trusts this tool learns nothing and lets the launch through.
describe("an unread name is not a free one", () => {
  it("refuses to call a run clean when a name this launch creates was never read", async () => {
    const alarm = "wardensec-deadman";
    const checks = await checkNames(ID, probes({}, [alarm]));
    expect(checks.some((c) => c.presence.state === "unchecked")).toBe(true);
    expect(checks.every((c) => c.presence.state !== "taken" && c.presence.state !== "mine")).toBe(true);
    expect(verdictOf(checks)).toBe("inconclusive");
    // Its own exit code: 0 would let a gate through, and 1 would say a name is taken when none was found to be.
    expect(EXIT[verdictOf(checks)]).toBe(3);
    expect(EXIT.clean).toBe(0);
    expect(EXIT.collision).toBe(1);
    const text = report(ID, checks).join("\n");
    expect(text).toContain("Not a clean result: 1 of the names this launch creates were not read at all");
    expect(text).not.toContain("Nothing to decide");
  });

  // A name behind a false condition that could not be read is not this launch's problem either way.
  it("does not turn an unread name the launch will not create into a verdict", async () => {
    const off: EstateIdentity = { ...ID, parameters: { CreateUnusedAccessAnalyzer: "false" } };
    const checks = await checkNames(off, probes({}, ["wardensec-unused-access"]));
    expect(verdictOf(checks)).toBe("clean");
  });

  it("says it plainly rather than through the absence of a complaint", async () => {
    const everything = await checkNames(
      ID,
      probes(
        {},
        (await checkNames(ID, probes({}))).map((c) => c.name.name),
      ),
    );
    expect(verdictOf(everything)).toBe("inconclusive");
    const text = report(ID, everything).join("\n");
    expect(text).not.toContain("every name this launch creates is free");
    expect(text).toContain("nothing here says whether they are free");
  });
});

describe("the model-invoke role's spelling", () => {
  it("is checked before the hub is created, as Wardensec-Agent-Invoke under a Wardensec-Boundary- ceiling", async () => {
    const r = await checkNames(ID, probes({}));
    const names = r.map((c) => `${c.name.type} ${c.name.name}`);
    expect(names).toContain("AWS::IAM::Role Wardensec-Agent-Invoke");
    expect(names).not.toContain("AWS::IAM::ManagedPolicy Wardensec-Boundary-AgentInvoke");
    const owner = TEMPLATES.find((t) => t.name === "boundaries");
    if (!owner) throw new Error("missing administrator boundaries");
    const admin = await checkNames(ID, probes({}), [owner]);
    expect(admin.map((c) => `${c.name.type} ${c.name.name}`)).toContain(
      "AWS::IAM::ManagedPolicy Wardensec-Boundary-AgentInvoke",
    );
  });
});
