import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { pinned } from "../../tools/pinned.js";
import { codeRecordKey, codeRecordText } from "../release/stock.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { clientShaped } from "./__fixtures__/client-shaped.js";
import { verifiedWith } from "./__fixtures__/verified.js";
import type { ReleaseDirPort } from "./a03.js";
import { catalogueSha256 } from "./catalogue.js";
import { CREDENTIALS_PKG } from "./credentials.js";
import { type SetupDeps, setupDispatch } from "./dispatch.js";
import type { SetupPrompt } from "./interactive.js";
import { openJournal } from "./journal.js";
import { isCodeZip } from "./stock.js";

// The walk, driven (setup). `warden setup` at a terminal is one command from the session card to the last act, and
// the only thing a test cannot have is the terminal — so the terminal is a dependency and a scripted sequence of
// answers goes in where a person's typing would. What comes out is the transcript, which is the product.
//
// Every AWS call is a fake, and there is no path in this file that reaches a real account: the loader answers for
// sts and cloudformation and rejects every other package by name, so a call this walk was not supposed to make
// fails loudly rather than being attempted.

const ARN = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin/you@example.com";
const ACCOUNT = "123456789012";
const ZONE = "wardensec.example.com";
const STACK = "wardensec-address";
const STACK_ID = `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:stack/${STACK}/1111`;
const CHANGE_SET_ID = `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:changeSet/wardensec-a01-1-abcd/2222`;

const ANSWERS = {
  v: 1,
  region: "eu-central-1",
  zone: ZONE,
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
};

const DECLARED = {
  Type: "Resource",
  ResourceChange: {
    Action: "Add",
    LogicalResourceId: "Zone",
    ResourceType: "AWS::Route53::HostedZone",
    Scope: [],
    Details: [],
  },
};
// A resource the card never named. Any row AWS reports that the disclosure did not predict stops the act.
const UNDECLARED = {
  Type: "Resource",
  ResourceChange: {
    Action: "Add",
    LogicalResourceId: "Bucket",
    ResourceType: "AWS::S3::Bucket",
    Scope: [],
    Details: [],
  },
};

function validationError(name = STACK): never {
  throw Object.assign(new Error(`Stack with id ${name} does not exist`), {
    name: "ValidationError",
    $metadata: { httpStatusCode: 400 },
  });
}

interface Fake {
  calls: string[];
  changes: readonly unknown[];
  // What CreateChangeSet was actually sent. `calls` says a change set was made; this says what was in it, which is
  // the only way a parameter the walk failed to compose is visible to a test.
  changeSets: Record<string, unknown>[];
  /** the install gate applied the plan (before genesis the gate, not this session, executes it). */
  executed?: boolean;
}

// This suite's subject changed: the installer's session holds no stack write, so after the typed id the walk asks the
// install gate, in its bootstrap window, to plan (AWS's own change list) and, on a plain confirmation, to apply. This
// gate answers from the fake: `gate:plan` and `gate:apply` in its calls, the plan's values in `changeSets`. The gate's
// own side is proven over its real handler in src/setup/walk.bootstrap.test.ts.
function fakeGate(fake: Fake) {
  return clientShaped({
    executor: "gate" as const,
    send(request: unknown) {
      const r = request as Record<string, unknown>;
      fake.calls.push(`gate:${String(r.op)}`);
      if (r.op === "plan") {
        fake.changeSets.push({ ...(r.keeper_params as Record<string, unknown>) });
        const changes = (fake.changes as { ResourceChange: Record<string, string> }[]).map((c) => ({
          action: c.ResourceChange.Action ?? "",
          logical_id: c.ResourceChange.LogicalResourceId ?? "",
          resource_type: c.ResourceChange.ResourceType ?? "",
          replacement: c.ResourceChange.Replacement ?? "",
        }));
        return Promise.resolve({
          ok: true as const,
          op: "plan" as const,
          plan: {
            v: 1 as const,
            executor: "gate" as const,
            plan_sha256: "e".repeat(64),
            stack: STACK,
            change_set_arn: CHANGE_SET_ID,
            release_sha256: String(r.release_sha256),
            template: { file: `${STACK}.yaml`, raw_sha256: ADDRESS_SHA256, matched: "raw" as const },
            params: Object.entries(r.keeper_params as Record<string, string>).map(([name, value]) => ({
              name,
              class: "keeper" as const,
              value_sha256: createHash("sha256").update(value).digest("hex"),
              shown: value,
              source: "proposed" as const,
              record_ref: null,
            })),
            changes_sha256: "d".repeat(64),
            changes,
            refusals: [],
          },
        });
      }
      fake.executed = true;
      return Promise.resolve({ ok: true as const, op: "apply" as const, change_set_arn: CHANGE_SET_ID, stack: STACK });
    },
  });
}

// One CloudFormation, with the one piece of state that matters: whether the change set has been executed. Before it
// the stack does not exist (a first install), after it the stack exists, carries the parameter the plan carried, and
// reports CREATE_COMPLETE — which is what makes re-derivation and the next estate read agree.
function cloudformation(fake: Fake): Record<string, unknown> {
  let executed = false;
  const reply = (action: string, input: Record<string, unknown>): unknown => {
    fake.calls.push(action);
    switch (action) {
      case "GetTemplateSummary":
        return { Parameters: [{ ParameterKey: "ZoneName" }, { ParameterKey: "HelperCodeVersion" }], Capabilities: [] };
      case "DescribeStacks": {
        const name = String(input.StackName ?? "");
        // the release bucket is the base stack's output, read once when the ground stands.
        if (name === "wardensec-base")
          return {
            Stacks: [
              {
                StackId: `arn:aws:cloudformation:eu-central-1:123456789012:stack/${name}/fixture`,
                StackName: name,
                StackStatus: "CREATE_COMPLETE",
                CreationTime: new Date(0),
                Outputs: [{ OutputKey: "ReleaseBucketName", OutputValue: "wardensec-releases-123456789012" }],
              },
            ],
          };
        if (!name.includes("address") || !(executed || fake.executed === true)) return validationError(name);
        return {
          Stacks: [
            {
              StackId: STACK_ID,
              StackName: STACK,
              StackStatus: "CREATE_COMPLETE",
              Parameters: [
                { ParameterKey: "ZoneName", ParameterValue: ZONE },
                { ParameterKey: "HelperCodeVersion", ParameterValue: "vHelper" },
              ],
            },
          ],
        };
      }
      case "CreateChangeSet":
        fake.changeSets.push(input);
        return { Id: CHANGE_SET_ID, StackId: STACK_ID };
      case "DescribeChangeSet":
        return { Status: "CREATE_COMPLETE", ChangeSetId: CHANGE_SET_ID, Changes: fake.changes };
      case "ExecuteChangeSet":
        executed = true;
        return {};
      case "DescribeStackEvents":
        return {
          StackEvents: executed
            ? [
                {
                  EventId: "e1",
                  Timestamp: "2026-09-12T11:11:30.000Z",
                  LogicalResourceId: "Zone",
                  ResourceType: "AWS::Route53::HostedZone",
                  ResourceStatus: "CREATE_COMPLETE",
                  ResourceStatusReason: "",
                },
              ]
            : [],
        };
      default:
        return {};
    }
  };
  const mod: Record<string, unknown> = {
    CloudFormationClient: class {
      send(command: { action: string; input: Record<string, unknown> }): Promise<unknown> {
        try {
          return Promise.resolve(reply(command.action, command.input));
        } catch (e) {
          return Promise.reject(e);
        }
      }
    },
  };
  for (const action of [
    "GetTemplateSummary",
    "DescribeStacks",
    "DescribeStackEvents",
    "DescribeChangeSet",
    "CreateChangeSet",
    "ExecuteChangeSet",
    "DescribeStackResources",
    "ListChangeSets",
  ]) {
    mod[`${action}Command`] = class {
      readonly action = action;
      constructor(readonly input: Record<string, unknown>) {}
    };
  }
  return mod;
}

// The release the launcher verified (here shipping a helper zip), named as the catalogue names it, and the release
// bucket holding A03's record of its zips' object versions: the record the walk reads HelperCodeVersion from.
// The address template declares the one resource the install service's change list adds.
const ADDRESS_TEMPLATE = new TextEncoder().encode(
  "AWSTemplateFormatVersion: '2010-09-09'\nParameters:\n  ZoneName:\n    Type: String\n  HelperCodeVersion:\n    Type: String\nResources:\n  Zone:\n    Type: AWS::Route53::HostedZone\n",
);
const ADDRESS_SHA256 = createHash("sha256").update(ADDRESS_TEMPLATE).digest("hex");
const VERIFIED = (() => {
  const v = verifiedWith({
    "wardensec-helper.zip": { bytes: new TextEncoder().encode("PK helper") },
    "wardensec-address.yaml": { bytes: ADDRESS_TEMPLATE },
  });
  return { ...v, text: { ...v.text, release: "v0.4.1" } };
})();
const CODE_KEY = codeRecordKey(VERIFIED.release_sha256);
const CODE_RECORD = new TextEncoder().encode(
  codeRecordText(
    Object.entries(VERIFIED.manifest.files)
      .filter(([name]) => isCodeZip(VERIFIED, name))
      .map(([zip, f]) => ({ zip, sha256: f.sha256, version: zip === "wardensec-helper.zip" ? "vHelper" : "vOther" })),
  ),
);
const RELEASE_DIR = {
  release: {
    verified: VERIFIED,
    read: (name: string) => (name === "wardensec-address.yaml" ? ADDRESS_TEMPLATE : null),
  },
  bytes: { text: new Uint8Array(), json: new Uint8Array(), sigs: [], roots: [], indexes: [] },
} as unknown as ReleaseDirPort;

function releaseBucket(fake: Fake): Record<string, unknown> {
  return {
    S3Client: class {
      send(command: { constructor: { name: string }; input: Record<string, unknown> }): Promise<unknown> {
        const action = command.constructor.name === "HeadObjectCommand" ? "HeadObject" : "GetObject";
        fake.calls.push(`${action} ${String(command.input.Key)}`);
        if (command.input.Key !== CODE_KEY || command.input.ExpectedBucketOwner !== ACCOUNT)
          return Promise.reject(
            Object.assign(new Error("NoSuchKey"), { name: "NoSuchKey", $metadata: { httpStatusCode: 404 } }),
          );
        return Promise.resolve({
          Body: { transformToByteArray: () => Promise.resolve(CODE_RECORD) },
          $metadata: { httpStatusCode: 200 },
        });
      }
    },
    GetObjectCommand: class {
      constructor(readonly input: Record<string, unknown>) {}
    },
    // setup's alpha.2 check: no alpha.2 stock in this bucket.
    HeadObjectCommand: class {
      constructor(readonly input: Record<string, unknown>) {}
    },
  };
}

function loaderFor(fake: Fake) {
  return (pkg: string): Promise<unknown> => {
    if (pkg === CREDENTIALS_PKG) {
      return Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve({}) });
    }
    if (pkg === "@aws-sdk/client-sts") {
      return Promise.resolve({
        STSClient: class {
          send() {
            return Promise.resolve({ Arn: ARN, Account: ACCOUNT });
          }
        },
        GetCallerIdentityCommand: class {
          constructor(readonly input: unknown) {}
        },
      });
    }
    if (pkg === "@aws-sdk/client-s3") return Promise.resolve(releaseBucket(fake));
    if (pkg === "@aws-sdk/client-cloudformation") return Promise.resolve(cloudformation(fake));
    return Promise.reject(new Error(`setup mode asked for ${pkg}`));
  };
}

// The terminal. It answers in order and refuses to invent one: a walk that asked a question this script did not
// anticipate is a walk that changed, and it fails here rather than hanging or looping.
function scripted(answers: readonly string[]): SetupPrompt & { asked: string[]; left: () => number } {
  const asked: string[] = [];
  let at = 0;
  return {
    asked,
    left: () => answers.length - at,
    ask(question: string): Promise<string> {
      asked.push(question);
      const answer = answers[at];
      at += 1;
      if (answer === undefined) return Promise.reject(new Error(`setup asked "${question}" and the script ended`));
      return Promise.resolve(answer);
    },
    close(): void {
      /* a scripted terminal has nothing to close */
    },
  };
}

function disclosure(over: Record<string, unknown> = {}) {
  return {
    creates: [],
    modifies: [],
    retains: [],
    changes: [],
    cost: [],
    irreversible: [],
    onFailure: ["nothing is left behind"],
    willNot: ["delete anything"],
    actions: [],
    typicalMs: 60_000,
    ...over,
  };
}

function catalogueBody(extraParameters: readonly { name: string; from: string }[] = []) {
  return {
    v: 1 as const,
    release: "v0.4.1",
    acts: [
      {
        id: "A01",
        title: "Your address",
        kind: "stack",
        purpose: "the zone Warden's names live in",
        stack: {
          nameKey: "address",
          templateFile: "wardensec-address.yaml",
          templateSha256: ADDRESS_SHA256,
          region: "session",
          capabilities: [],
          parameters: [
            { name: "ZoneName", from: "zone" },
            { name: "HelperCodeVersion", from: "helperCodeVersion" },
            ...extraParameters,
          ],
        },
        needs: [],
        because: [],
        optional: true,
        verifiedBy: "R1",
        disclosure: disclosure({
          creates: [{ logicalId: "Zone", type: "AWS::Route53::HostedZone", name: "", sentence: "the zone" }],
          changes: [{ logicalId: "Zone", type: "AWS::Route53::HostedZone", action: "Add" }],
          actions: [["cloudformation", "CreateChangeSet"]],
        }),
      },
      {
        id: "A02",
        title: "Delegate your domain",
        kind: "handoff",
        purpose: "four NS records at whatever provider serves the parent domain",
        who: "whoever administers DNS for the parent domain",
        needs: ["A01"],
        because: ["the four name servers do not exist until the zone does"],
        optional: true,
        verifiedBy: "R3",
        disclosure: disclosure(),
      },
    ],
  };
}

function walkHarness(
  answers: readonly string[],
  over: Partial<SetupDeps> = {},
  extraParameters: readonly { name: string; from: string }[] = [],
) {
  const dir = makeTempDir("warden-interactive-");
  writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
  const body = catalogueBody(extraParameters);
  const acts = join(dir, "acts.json");
  writeFileSync(acts, JSON.stringify({ ...body, sha256: catalogueSha256(body as never) }), "utf8");
  // The release the gate is asked to plan, as an earlier run recorded it (the launcher's verified directory is
  // otherwise its source).
  const seeded = openJournal(dir, {
    install_id: "01JA0B00TSTRAPWA1K00000000",
    actor: ARN,
    account: ACCOUNT,
    sessionExpires: null,
    release: "v0.4.1",
    capabilitiesSha256: null,
    actsSha256: null,
  });
  if (!seeded.ok) throw new Error(seeded.reason);
  seeded.journal.append(
    { act_id: "-", event: "shown", status: "release", release: { release_sha256: "a".repeat(64) } },
    new Date("2026-09-12T11:00:00.000Z"),
  );
  const out: string[] = [];
  const err: string[] = [];
  const fake: Fake = { calls: [], changes: [DECLARED], changeSets: [] };
  const prompt = scripted(answers);
  const deps: SetupDeps = {
    env: { AWS_REGION: "eu-central-1", AWS_PROFILE: "example-mfa" },
    stdout: (s) => void out.push(s),
    stderr: (s) => void err.push(s),
    exists: () => false,
    isTTY: true,
    now: () => Date.parse("2026-09-12T11:11:00.000Z"),
    sleep: () => Promise.resolve(),
    loader: loaderFor(fake),
    prompt: () => prompt,
    gate: () => fakeGate(fake),
    releaseDir: () => RELEASE_DIR,
    ...over,
  };
  return {
    deps,
    fake,
    prompt,
    dir,
    text: () => out.join(""),
    errors: () => err.join(""),
    journal: () => readFileSync(join(dir, "journal.ndjson"), "utf8"),
    run: () => setupDispatch(["setup", "--journal", dir, "--steps", acts], deps),
    cmd: (...rest: string[]) => setupDispatch(["setup", ...rest, "--journal", dir, "--steps", acts], deps),
  };
}

describe("warden setup, at a terminal, is setup", () => {
  it("shows one compact decision for the step, with details on demand", async () => {
    const h = walkHarness(["q"]);
    expect(await h.run()).toBe(0);
    const text = h.text();
    expect(text).toContain("this uses YOUR AWS session. Warden never stores it.");
    expect(text).toContain(ARN);
    expect(text).toContain("Type d for details, skip to leave this step out, or q to stop.");
    expect(text).toContain("Ctrl-C here stops before the step is executed.");
    expect(text).not.toContain("A01 of 2:  Your address");
    expect(h.prompt.asked).toEqual(["approve / d / skip / q > "]);
    // and `q` stops, with nothing submitted
    expect(text).toContain("Setup stopped.");
    expect(h.fake.calls).not.toContain("CreateChangeSet");
    expect(h.fake.calls).not.toContain("ExecuteChangeSet");
  });

  it("refuses a wrong step id and a one-keystroke yes, and asks the same question again", async () => {
    const h = walkHarness(["A99", "y", "", "q"]);
    expect(await h.run()).toBe(0);
    const text = h.text();
    expect(text).not.toContain("A99");
    expect(text).toContain("Choose one of the options in the prompt.");
    // Four questions asked, one per answer: every refusal came back to the same prompt.
    expect(h.prompt.asked).toHaveLength(4);
    expect(new Set(h.prompt.asked).size).toBe(1);
    expect(h.fake.calls).not.toContain("CreateChangeSet");
  });

  it("prints the full step summary for d without touching AWS again", async () => {
    const h = walkHarness(["d", "q"]);
    expect(await h.run()).toBe(0);
    const summaries = h.fake.calls.filter((c) => c === "GetTemplateSummary");
    expect(summaries).toHaveLength(1);
    expect(h.text().split("A01 of 2:  Your address")).toHaveLength(2);
  });

  it("run the step with a single change list and readable quantities", async () => {
    const h = walkHarness(["approve", ""]);
    expect(await h.run()).toBe(0);
    const text = h.text();
    // The change set (the gate's plan) is made only after the id is typed, and AWS's list is printed beside the card's
    // words.
    expect(h.fake.calls.indexOf("gate:plan")).toBeGreaterThan(-1);
    expect(h.fake.calls).not.toContain("CreateChangeSet");
    expect(text.match(/Changes \(1, sha256:/g)).toHaveLength(1);
    expect(text).not.toMatch(/\babout about\b|\b1 ways\b/);
    expect(text).not.toContain("The step summary was a prediction");
    expect(h.prompt.asked[1]).toBe("Execute this CloudFormation change set? (Enter to run it, or `no` to stop) > ");
    // Enter runs it, and the walk says what Ctrl-C means from here on.
    expect(text).toContain("From here Ctrl-C stops the watching and nothing else");
    expect(h.fake.calls).toContain("gate:apply");
    expect(h.fake.calls).not.toContain("ExecuteChangeSet");
    expect(text).toContain("A01: the install service applied plan eeeeeeeeeeeeeeee to wardensec-address.");
    // The walk waits for the stack, then goes on. R1 cannot answer before A03 exists, so this is EXECUTED, not
    // verified — which is not a failure and does not stop the walk.
    expect(text).toContain("A01 ran through the install service and is NOT yet verified");
    // ...and the walk moves on by itself: the hand-off says what to ask for and who, and then it is done.
    expect(text).toContain("HAND-OFF  A02 — Delegate your domain");
    expect(text).toContain("what to ask for   four NS records");
    expect(text).toContain("who must do it    whoever administers DNS");
    expect(text).toContain("Setup moves on.");
    expect(text).toContain("This step is completed separately.");
    expect(text).toContain("Setup is waiting for a hand-off");
    // Nobody typed a plan hash, and the journal still records the one the approval bound to.
    const journal = h.journal();
    expect(journal).toContain('"event":"approved"');
    expect(journal).toContain('"event":"executed"');
    expect(journal).toContain('"event":"handoff"');
    expect(h.prompt.left()).toBe(0);
  });

  it("gives the step the release's own facts, which only `show` and `do` used to do", async () => {
    // The walk is the path almost every install takes, and it alone built the parameter map without reading the
    // release's code versions — so an act mapping a version id submitted a change set without it, and the two commands
    // written down for a script were the only ones that worked. What is asserted is the wire: the value AWS was
    // sent, and that it is the one in A03's code record rather than anything Warden could have invented.
    const h = walkHarness(["A01", ""]);
    expect(await h.run()).toBe(0);
    expect(h.fake.calls).toContain(`GetObject ${CODE_KEY}`);
    expect(h.fake.calls).not.toContain("GetObject releases/v0.4.1/release.json");
    expect(h.fake.changeSets).toHaveLength(1);
    expect(h.fake.changeSets[0]).toEqual({ HelperCodeVersion: "vHelper", ZoneName: ZONE });
  });

  it("stops when the change set carries a resource the step summary did not declare, and executes nothing", async () => {
    const h = walkHarness(["A01"]);
    h.fake.changes = [DECLARED, UNDECLARED];
    expect(await h.run()).toBe(1);
    const text = h.text();
    expect(text).toContain(
      "Bucket differs from the approved step. Run warden setup show --step A01 to review it again. Nothing was applied.",
    );
    // The gate runs BEFORE the confirmation, so the operator is never asked to confirm a list it already stopped on.
    expect(h.prompt.asked).toHaveLength(1);
    expect(h.fake.calls).not.toContain("ExecuteChangeSet");
  });

  it("executes nothing when the change set is read and refused", async () => {
    const h = walkHarness(["A01", "maybe", "no"]);
    expect(await h.run()).toBe(0);
    const text = h.text();
    expect(text).toContain("That is neither. Enter runs it; `no` stops.");
    expect(text).toContain("was not approved. Nothing was applied.");
    expect(h.fake.calls).toContain("gate:plan");
    expect(h.fake.calls).not.toContain("gate:apply");
  });

  it("skips an optional step into the journal and moves to the next one", async () => {
    const h = walkHarness(["skip"]);
    expect(await h.run()).toBe(0);
    const text = h.text();
    expect(text).toContain("A01 — Your address is skipped.");
    expect(text).toContain("Nothing was created, changed or deleted in your account.");
    expect(h.journal()).toContain('"event":"skipped"');
    expect(h.fake.calls).not.toContain("CreateChangeSet");
  });

  it("says the release object is missing rather than throwing, which is a first install's own state", async () => {
    // This is what the live first-install account actually answers: the act's template is the RELEASE's object, in
    // the operator's own bucket, and on an account where no release has been published yet CloudFormation refuses to
    // read it. preparePlan must not rethrow the AwsCallError, which would reach an operator who had asked to read a card
    // as an unhandled rejection.
    const h = walkHarness([], {
      loader: (pkg: string) => {
        if (pkg === "@aws-sdk/client-cloudformation") {
          const mod = cloudformation({ calls: [], changes: [], changeSets: [] });
          const Client = mod.CloudFormationClient as new () => { send(c: { action: string }): Promise<unknown> };
          mod.CloudFormationClient = class extends Client {
            override send(command: { action: string }): Promise<unknown> {
              if (command.action !== "GetTemplateSummary") return super.send(command);
              return Promise.reject(
                Object.assign(new Error("S3 error: Access Denied"), {
                  name: "ValidationError",
                  $metadata: { httpStatusCode: 400 },
                }),
              );
            }
          } as unknown as typeof Client;
          return Promise.resolve(mod);
        }
        return loaderFor({ calls: [], changes: [], changeSets: [] })(pkg);
      },
    });
    expect(await h.run()).toBe(65);
    const said = `${h.text()}${h.errors()}`;
    expect(said).toContain("Warden cannot read the template A01 would submit");
    expect(said).toContain("AWS answered ValidationError");
    expect(said).toContain("wardensec-releases-123456789012.s3.eu-central-1.amazonaws.com");
    expect(said).toContain("Nothing has been changed.");
    // It never got as far as a prompt, and it never made a change set.
    expect(h.prompt.asked).toEqual([]);
  });

  it("prints the plan and the non-interactive command, and exits 0, when there is no terminal", async () => {
    const h = walkHarness([], { isTTY: false });
    expect(await h.run()).toBe(0);
    const text = h.text();
    expect(text).toContain("0 of 2 steps are done");
    expect(text).toContain("with you, one step at a time");
    expect(text).toMatch(pinned("setup show", " --step A01"));
    expect(text).toMatch(pinned("setup do", " --step A01 --plan-sha <hash> --yes"));
    // Nothing was asked and nothing was submitted.
    expect(h.prompt.asked).toEqual([]);
    expect(h.fake.calls).not.toContain("CreateChangeSet");
  });
});

// `setup do` before genesis binds the card `setup show` printed, then the gate plans and applies.
describe("setup do before the first signature", () => {
  it("approves the step summary's hash, sends the install service its values, and applies nothing on any other hash", async () => {
    const h = walkHarness([]);
    expect(await h.cmd("show", "--step", "A01")).toBe(0);
    const sha = /--plan-sha ([0-9a-f]{64})/.exec(h.text().replace(/\\\n */g, ""))?.[1] ?? "";
    expect(sha).toMatch(/^[0-9a-f]{64}$/);
    expect(h.fake.calls.filter((c) => c.startsWith("gate:"))).toEqual([]);
    expect(await h.cmd("do", "--step", "A01", "--plan-sha", "f".repeat(64), "--yes")).not.toBe(0);
    expect(h.fake.calls.filter((c) => c.startsWith("gate:"))).toEqual([]);
    expect(await h.cmd("do", "--step", "A01", "--plan-sha", sha, "--yes")).toBe(0);
    expect(h.fake.calls.filter((c) => c.startsWith("gate:"))).toEqual(["gate:plan", "gate:apply"]);
    expect(h.fake.changeSets[0]).toEqual({ HelperCodeVersion: "vHelper", ZoneName: ZONE });
    expect(h.fake.calls).not.toContain("CreateChangeSet");
  });
});

describe("setup, when the organization cannot be read", () => {
  it("withholds the interactive approval prompt and submits nothing for organization scope", async () => {
    const org = { pkg: "@aws-sdk/client-organizations", asked: 0 };
    const h = walkHarness(
      ["A01", ""],
      {
        loader: (pkg: string) => {
          if (pkg !== org.pkg) return loaderFor(h.fake)(pkg);
          return Promise.resolve({
            OrganizationsClient: class {
              send() {
                org.asked += 1;
                return Promise.reject(
                  Object.assign(new Error("refused"), {
                    name: "AccessDeniedException",
                    $metadata: { httpStatusCode: 400 },
                  }),
                );
              }
            },
            DescribeOrganizationCommand: class {
              constructor(readonly input: unknown) {}
            },
          });
        },
      },
      [{ name: "OrgId", from: "organizationId" }],
    );
    writeFileSync(join(h.dir, "answers.json"), JSON.stringify({ ...ANSWERS, watchScope: "organization" }));
    expect(await h.run()).toBe(65);
    expect(org.asked).toBe(1);
    expect(h.prompt.asked).toEqual([]);
    expect(h.fake.calls).not.toContain("CreateChangeSet");
    expect(h.fake.calls).not.toContain("ExecuteChangeSet");
    expect(h.errors()).toContain("AccessDeniedException");
    expect(h.errors()).toContain("Warden could not read your organization.");
    expect(h.errors()).toContain("Nothing was changed in AWS.");
  });
});
