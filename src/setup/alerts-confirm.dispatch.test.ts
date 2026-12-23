import { chmodSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DEFEND_CONFIRM_WORDS } from "../cli/words.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { CONFIRMED_FILE } from "./defend.js";
import { setupDispatch } from "./dispatch.js";
import { ALERT_LINK_ARGUMENT } from "./dispatch-surface.js";

// Alerts checkpoint: `warden alerts confirm` without a terminal, bound to this install's topics and addresses.

const REGION = "eu-west-1";
const ACCOUNT = "123456789012";
const OWNER = "you@example.com";
const PAGER = "pager@example.com";
const ID = "6a1b2c3d-1111-4222-8333-444455556666";
const TOKENS = ["1", "2", "3"].map((n) => n.repeat(64));
const topicArn = (name: string) => `arn:aws:sns:${name.endsWith("-global") ? "us-east-1" : REGION}:${ACCOUNT}:${name}`;
const link = (name: string, token: string, endpoint: string | null) => {
  const host = name.endsWith("-global") ? "us-east-1" : REGION;
  const tail = endpoint === null ? "" : `&Endpoint=${encodeURIComponent(endpoint)}`;
  return `https://sns.${host}.amazonaws.com/confirmation.html?TopicArn=${encodeURIComponent(topicArn(name))}&Token=${token}${tail}`;
};
const LINKS = [
  link("wardensec-pager", TOKENS[0] as string, PAGER),
  link("wardensec-notice", TOKENS[1] as string, OWNER),
  link("wardensec-pager-global", TOKENS[2] as string, PAGER),
].join("\n");

const ANSWERS = {
  v: 3,
  hosting: "ecs",
  region: REGION,
  zone: "wardensec.example.com",
  whereDnsLives: "elsewhere",
  firstOperatorEmail: OWNER,
  alertEmail: PAGER,
  stateRetentionDays: "30",
  watchScope: "this-account",
};

type Subs = Record<string, { Endpoint: string; state: "pending" | "confirmed" }[]>;

/** SNS for one install: ConfirmSubscription confirms the pending subscription and later listings show it. */
type Params = Record<string, Record<string, string>>;

function account(
  over: {
    confirm?: (input: Record<string, unknown>) => unknown;
    subs?: Subs;
    // Each stack's parameters as CloudFormation reads them; a stack left out does not exist yet; "denied" refuses the read.
    stacks?: Params | "denied";
  } = {},
) {
  const subs: Subs = over.subs ?? {
    "wardensec-pager": [{ Endpoint: PAGER, state: "pending" }],
    "wardensec-notice": [{ Endpoint: OWNER, state: "pending" }],
    "wardensec-pager-global": [{ Endpoint: PAGER, state: "pending" }],
    "wardensec-defend-confirm": [],
  };
  const aws = sdkLoader({
    "sns:ConfirmSubscription": (input) => {
      if (over.confirm) return over.confirm(input);
      const name = String(input.TopicArn).split(":").pop() as string;
      for (const sub of subs[name] ?? []) sub.state = "confirmed";
      return { SubscriptionArn: `${String(input.TopicArn)}:${ID}` };
    },
    "cloudformation:DescribeStacks": (input) => {
      if (over.stacks === "denied") throw new SdkError("AccessDenied", 403);
      const params = over.stacks?.[String(input.StackName)];
      if (params === undefined)
        throw Object.assign(new SdkError("ValidationError", 400), {
          message: `Stack with id ${String(input.StackName)} does not exist`,
        });
      return {
        Stacks: [
          {
            StackName: String(input.StackName),
            StackStatus: "UPDATE_COMPLETE",
            Parameters: Object.entries(params).map(([ParameterKey, ParameterValue]) => ({
              ParameterKey,
              ParameterValue,
            })),
          },
        ],
      };
    },
    "sns:GetSubscriptionAttributes": (input) => ({
      Attributes: {
        TopicArn: String(input.SubscriptionArn).replace(`:${ID}`, ""),
        Protocol: "email",
        ConfirmationWasAuthenticated: "true",
      },
    }),
    "sns:ListSubscriptionsByTopic": (input) => {
      const name = String(input.TopicArn).split(":").pop() as string;
      if (subs[name] === undefined) throw new SdkError("NotFound", 404);
      return {
        Subscriptions: (subs[name] ?? []).map((sub) => ({
          Endpoint: sub.Endpoint,
          Protocol: "email",
          SubscriptionArn: sub.state === "pending" ? "PendingConfirmation" : `${String(input.TopicArn)}:${ID}`,
        })),
      };
    },
  });
  return { aws, subs, confirms: () => aws.calls.filter((c) => c.action === "ConfirmSubscription") };
}

function install() {
  const dir = makeTempDir("warden-alerts-confirm-");
  writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS));
  return dir;
}

async function run(
  dir: string,
  aws: ReturnType<typeof account>["aws"],
  args: readonly string[] = [],
  stdin: string | undefined = undefined,
) {
  const out: string[] = [];
  const err: string[] = [];
  const code = await setupDispatch(["setup", "alerts", "confirm", ...args, "--journal", dir], {
    env: { AWS_REGION: REGION, AWS_PROFILE: "example" },
    stdout: (text) => out.push(text),
    stderr: (text) => err.push(text),
    exists: () => false,
    isTTY: false,
    loader: aws.loader,
    sleep: () => Promise.resolve(),
    ...(stdin === undefined ? {} : { readAlertLinks: async () => stdin }),
  });
  return { code, out: out.join(""), err: err.join("") };
}

function privateFile(dir: string, text: string, mode = 0o600, name = "links.txt") {
  const path = join(dir, name);
  writeFileSync(path, text, { mode });
  chmodSync(path, mode);
  return path;
}

const leaks = (text: string) => [
  ...TOKENS.filter((token) => text.includes(token)),
  ...(text.includes("Token=") ? ["Token="] : []),
];

describe("alerts confirm without a terminal", () => {
  it("--url-file (mode 600) and a stdin pipe each confirm all three routes, print no prompt and no link", async () => {
    for (const form of ["file", "stdin"] as const) {
      const dir = install();
      const sns = account();
      const r =
        form === "file"
          ? await run(dir, sns.aws, ["--url-file", privateFile(dir, LINKS)])
          : await run(dir, sns.aws, [], LINKS);
      expect(r.code, r.err).toBe(0);
      expect(r.out).not.toContain("Paste");
      expect(r.out).toContain("Confirmed on wardensec-pager (");
      expect(r.out).toContain("Confirmed on wardensec-notice (");
      expect(r.out).toContain("Confirmed on wardensec-pager-global (");
      expect(sns.confirms().map((c) => [c.input.TopicArn, c.input.AuthenticateOnUnsubscribe])).toEqual(
        ["wardensec-pager", "wardensec-notice", "wardensec-pager-global"].map((n) => [topicArn(n), "true"]),
      );
      expect(leaks(r.out + r.err)).toEqual([]);
    }
  });

  it("refuses a link on the command line, as --url or as an argument, echoing none of it", async () => {
    const dir = install();
    const sns = account();
    for (const args of [
      ["--url", LINKS.split("\n")[0] as string],
      [`--url=${LINKS.split("\n")[0]}`],
      [LINKS.split("\n")[0] as string],
    ]) {
      const r = await run(dir, sns.aws, args);
      expect(r.code).toBe(64);
      expect(r.err.replace(/\s+/g, " ")).toContain(ALERT_LINK_ARGUMENT);
      expect(leaks(r.out + r.err)).toEqual([]);
      expect(r.out + r.err).not.toContain("amazonaws.com");
    }
    expect(sns.confirms()).toEqual([]);
  });
});

describe("repeated confirms and the pre-console wording", () => {
  it("three confirms of one install print the same thing, record each subscription once, and name no pre-console test", async () => {
    const dir = install();
    const sns = account();
    const file = privateFile(dir, LINKS);
    const runs = [];
    for (let i = 0; i < 3; i++) runs.push(await run(dir, sns.aws, ["--url-file", file]));
    expect(runs.map((r) => r.code)).toEqual([0, 0, 0]);
    expect(runs[1]?.out).toBe(runs[0]?.out);
    expect(runs[2]?.out).toBe(runs[0]?.out);
    const out = runs[0]?.out ?? "";
    expect(out).toContain("Alert routes now:\n");
    for (const name of ["wardensec-pager", "wardensec-notice", "wardensec-pager-global"])
      expect(out).toContain(`  ${name}: 1 confirmed email subscription, 0 awaiting confirmation.`);
    expect(out).toContain(DEFEND_CONFIRM_WORDS.testLater);
    expect(out).not.toMatch(/receiving a test message|Test it from|reconcile|journalling|act page/);
    const record = readFileSync(join(dir, CONFIRMED_FILE), "utf8").trim().split("\n");
    expect(record).toHaveLength(3);
    expect(new Set(record.map((line) => line.split(" ").slice(2).join(" "))).size).toBe(3);
  });
});

describe("binding and one failure at every step", () => {
  it.each([
    ["another topic", link("someone-elses-topic", TOKENS[0] as string, PAGER), "outside this install"],
    [
      "another account",
      link("wardensec-pager", TOKENS[0] as string, PAGER).replace(ACCOUNT, "111122223333"),
      "outside this install",
    ],
    [
      "an unapproved address",
      link("wardensec-pager", TOKENS[0] as string, "stranger@example.com"),
      "names stranger@example.com",
    ],
    ["no link at all", "hello", "did not contain complete confirmation links"],
  ])("refuses %s before any confirmation", async (_name, text, said) => {
    const dir = install();
    const sns = account();
    const r = await run(dir, sns.aws, ["--url-file", privateFile(dir, text)]);
    expect(r.code).toBe(64);
    expect(r.err.replace(/\s+/g, " ")).toContain(said);
    expect(r.err).toContain("Next:\n  warden alerts confirm --url-file <file>\n");
    expect(sns.confirms()).toEqual([]);
    expect(leaks(r.out + r.err)).toEqual([]);
  });

  it("binds a link that names no address by its topic's listing: an unapproved pending address refuses it", async () => {
    const dir = install();
    const sns = account({
      subs: { "wardensec-pager": [{ Endpoint: "stranger@example.com", state: "pending" }] },
    });
    const query = `https://sns.${REGION}.amazonaws.com/?Action=ConfirmSubscription&TopicArn=${encodeURIComponent(topicArn("wardensec-pager"))}&Token=${TOKENS[0]}`;
    const refused = await run(dir, sns.aws, [], query);
    expect(refused.code).toBe(64);
    expect(refused.err.replace(/\s+/g, " ")).toContain("awaits confirmation for stranger@example.com");
    expect(sns.confirms()).toEqual([]);
    sns.subs["wardensec-pager"] = [{ Endpoint: PAGER, state: "pending" }];
    expect((await run(dir, sns.aws, [], query)).code).toBe(0);
    expect(sns.confirms()).toHaveLength(1);
  });

  it("binds a link that names an approved address by its topic's listing too: the Endpoint field alone proves nothing", async () => {
    const dir = install();
    const sns = account({
      subs: {
        "wardensec-pager": [
          { Endpoint: PAGER, state: "pending" },
          { Endpoint: "stranger@example.com", state: "pending" },
        ],
      },
    });
    const r = await run(dir, sns.aws, [
      "--url-file",
      privateFile(dir, link("wardensec-pager", TOKENS[0] as string, PAGER)),
    ]);
    expect(r.code).toBe(64);
    expect(r.err.replace(/\s+/g, " ")).toContain(
      "wardensec-pager awaits confirmation for stranger@example.com, an address neither the approved setup nor the install's stacks name",
    );
    expect(sns.confirms()).toEqual([]);
  });

  it("binds a link for Defend's topic by setup's routes too: SNS confirms a token on whichever topic it belongs to", async () => {
    const dir = install();
    const sns = account({
      subs: {
        "wardensec-pager": [{ Endpoint: "stranger@example.com", state: "pending" }],
        "wardensec-notice": [],
        "wardensec-pager-global": [],
        "wardensec-defend-confirm": [{ Endpoint: OWNER, state: "pending" }],
      },
    });
    const defendLink = link("wardensec-defend-confirm", TOKENS[0] as string, OWNER);
    const r = await run(dir, sns.aws, ["--url-file", privateFile(dir, defendLink)]);
    expect(r.code).toBe(64);
    expect(r.err.replace(/\s+/g, " ")).toContain("wardensec-pager awaits confirmation for stranger@example.com");
    expect(sns.confirms()).toEqual([]);
    sns.subs["wardensec-pager"] = [];
    expect((await run(dir, sns.aws, ["--url-file", privateFile(dir, defendLink, 0o600, "again.txt")])).code).toBe(0);
    expect(sns.confirms()).toHaveLength(1);
  });

  it("approves the addresses the install's stacks subscribe since setup, and refuses when they cannot be read", async () => {
    const dir = install();
    const sns = account({
      subs: {
        "wardensec-pager": [
          { Endpoint: PAGER, state: "pending" },
          { Endpoint: "team@example.com", state: "pending" },
        ],
        "wardensec-notice": [{ Endpoint: "keeper@example.com", state: "pending" }],
      },
      stacks: {
        "wardensec-hub": {
          AlertTopicSubscriptions: "team@example.com,,",
          NoticeTopicSubscriptions: "keeper@example.com",
        },
      },
    });
    const team = link("wardensec-pager", TOKENS[0] as string, "team@example.com");
    const r = await run(dir, sns.aws, [
      "--url-file",
      privateFile(dir, `${team}\n${link("wardensec-pager", TOKENS[1] as string, PAGER)}`),
    ]);
    expect(r.code, r.err).toBe(0);
    expect(sns.confirms()).toHaveLength(2);
    const denied = account({ stacks: "denied" });
    const refused = await run(dir, denied.aws, ["--url-file", privateFile(dir, team, 0o600, "again.txt")]);
    expect(refused.code).toBe(64);
    expect(refused.err.replace(/\s+/g, " ")).toContain("The install's stacks could not be read (AccessDenied)");
    expect(denied.confirms()).toEqual([]);
  });

  it("counts Defend's confirmation topic without judging its keepers' addresses against the setup answers", async () => {
    const dir = install();
    const sns = account({
      subs: {
        "wardensec-pager": [{ Endpoint: PAGER, state: "pending" }],
        "wardensec-notice": [{ Endpoint: OWNER, state: "confirmed" }],
        "wardensec-pager-global": [{ Endpoint: PAGER, state: "confirmed" }],
        "wardensec-defend-confirm": [{ Endpoint: "keeper2@example.com", state: "confirmed" }],
      },
    });
    const r = await run(dir, sns.aws, [
      "--url-file",
      privateFile(dir, link("wardensec-pager", TOKENS[0] as string, PAGER)),
    ]);
    expect(r.code, r.err).toBe(0);
    expect(r.out).toContain("  wardensec-defend-confirm: 1 confirmed email subscription, 0 awaiting confirmation.\n");
    expect(r.out).not.toContain("mismatch");
  });

  it.each([
    [
      "readable by others",
      (dir: string) => privateFile(dir, LINKS, 0o644),
      "can be read or changed by others (mode 644)",
    ],
    [
      "readable by its group alone",
      (dir: string) => privateFile(dir, LINKS, 0o640),
      "can be read or changed by others (mode 640)",
    ],
    ["missing", (dir: string) => join(dir, "absent.txt"), "could not be opened (ENOENT)"],
    [
      "a symbolic link",
      (dir: string) => {
        const target = privateFile(dir, LINKS);
        symlinkSync(target, join(dir, "link.txt"));
        return join(dir, "link.txt");
      },
      "could not be opened (ELOOP)",
    ],
    [
      "a directory",
      (dir: string) => {
        mkdirSync(join(dir, "folder"), { mode: 0o700 });
        return join(dir, "folder");
      },
      "is not a regular file",
    ],
    ["larger than 64 KiB", (dir: string) => privateFile(dir, "x".repeat(70_000)), "larger than 64 KiB"],
  ])("refuses a --url-file that is %s, confirming nothing", async (_name, make, said) => {
    const dir = install();
    const sns = account();
    const r = await run(dir, sns.aws, ["--url-file", make(dir)]);
    expect(r.code).toBe(64);
    expect(r.err.replace(/\s+/g, " ")).toContain(said);
    expect(sns.confirms()).toEqual([]);
  });

  it("says SNS's refusal of ConfirmSubscription by its code, records nothing, and echoes no token", async () => {
    const dir = install();
    const sns = account({
      confirm: () => {
        throw new SdkError("InvalidParameter", 400, `Invalid token ${TOKENS[0]}`);
      },
    });
    const r = await run(dir, sns.aws, [
      "--url-file",
      privateFile(dir, link("wardensec-pager", TOKENS[0] as string, PAGER)),
    ]);
    expect(r.code).toBe(1);
    expect(r.err).toContain("InvalidParameter");
    expect(leaks(r.out + r.err)).toEqual([]);
    expect(() => readFileSync(join(dir, CONFIRMED_FILE), "utf8")).toThrow();
  });
});
