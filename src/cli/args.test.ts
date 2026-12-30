import { describe, expect, it } from "vitest";
import { UsageError } from "../model/errors.js";
import { parseArgv, USAGE, unknownCommand } from "./args.js";
import { HELP_TOPICS } from "./help.js";
import { CONSOLE_PAGE_OF, LAUNCHER_ONLY_WORDS, READ_COMMAND_SOURCES, RELOCATED_COMMAND_HELP } from "./words.js";

const FID = "f/6Yt3Bn9Kq2";

/** What the parser refuses these words with; a test that expects a refusal fails when there is none. */
function refusal(...argv: string[]): string {
  try {
    parseArgv(argv);
  } catch (e) {
    if (e instanceof UsageError) return e.message;
    throw e;
  }
  throw new Error(`accepted: ${JSON.stringify(argv)}`);
}

describe("parseArgv", () => {
  it("defaults to run and parses each command", () => {
    expect(parseArgv([])).toEqual({ name: "run" });
    expect(parseArgv(["run"])).toEqual({ name: "run" });
    expect(parseArgv(["preflight"])).toEqual({ name: "preflight" });
    // This subject changed: the values file and the overlay are retired, so preflight takes neither.
    for (const flag of ["--values", "--overlay"]) expect(() => parseArgv(["preflight", flag, "x"]), flag).toThrow();
    expect(parseArgv(["cluster", "preflight", "web"])).toEqual({
      name: "cluster",
      action: "preflight",
      cluster: "web",
    });
    // Two clusters may share a name across accounts and regions, so both narrowings parse.
    expect(
      parseArgv(["cluster", "preflight", "reports", "--account", "123456789012", "--region", "us-west-2"]),
    ).toEqual({
      name: "cluster",
      action: "preflight",
      cluster: "reports",
      account: "123456789012",
      region: "us-west-2",
    });
    expect(parseArgv(["show", "V-052"])).toEqual({ name: "show", id: "V-052" });
    expect(parseArgv(["show", FID])).toEqual({ name: "show", id: FID });
    expect(parseArgv(["show", "S-0012"])).toEqual({ name: "show", id: "S-0012" });
    expect(parseArgv(["show", "e/9Qa2Ttz7Wx1Y"])).toEqual({ name: "show", id: "e/9Qa2Ttz7Wx1Y" });
    expect(parseArgv(["show", "t/4b1c9e0a-1234-4abc-8def-0123456789ab"])).toEqual({
      name: "show",
      id: "t/4b1c9e0a-1234-4abc-8def-0123456789ab",
    });
    expect(parseArgv(["show", "g-01"])).toEqual({ name: "show", id: "g-01" });
    expect(parseArgv(["show", "01J9Q3ZK2M7HX8ABCDEFGHJKMN"])).toEqual({
      name: "show",
      id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
    });
    expect(parseArgv(["--help"])).toEqual({ name: "help" });
    expect(parseArgv(["-h"])).toEqual({ name: "help" });
    expect(parseArgv(["--version"])).toEqual({ name: "version" });
  });

  it("requires explicit regions and a local output for the post-quantum report", () => {
    expect(parseArgv(["post-quantum", "--regions", "us-east-1,us-west-2", "--out=watch.json", "--json"])).toEqual({
      name: "post-quantum",
      regions: ["us-east-1", "us-west-2"],
      out: "watch.json",
      json: true,
    });
    expect(() => parseArgv(["post-quantum", "--regions", "us-east-1", "--out"])).toThrow(UsageError);
    expect(() => parseArgv(["post-quantum", "--regions", "invalid", "--out", "watch.html"])).toThrow(UsageError);
  });

  it.each([
    [["bogus"]],
    [["run", "now"]],
    [["run", "--profile", "tamper"]],
    // selftest, replay, disposition and witness have no engine and are not commands.
    [["selftest", "--matrix"]],
    [["replay", "fixtures/replay/prod-volume"]],
    [["disposition", FID, "fp"]],
    [["witness", "verify-mail", "mail.txt"]],
    [["preflight", "dev"]],
    [["preflight", "--values"]],
    [["preflight", "--values="]],
    [["preflight", "--overlay", "rendered"]],
    [["preflight", "--values", "estate.yaml", "--overlay="]],
    [["show"]],
    [["show", "nope"]],
    [["show", FID, "extra"]],
    // `suppress` and `--renew` are retired; a suppression is signed on the finding's page in the console.
    [["suppress"]],
    [["suppress", FID, "--reason", "false_positive", "--owner", "me"]],
    [["suppress", "--renew", "S-0012"]],
    [["cluster"]],
    [["cluster", "list"]],
    [["cluster", "preflight"]],
    [["cluster", "preflight", "a", "b"]],
    [["cluster", "preflight", "not a cluster name"]],
    [["cluster", "preflight", "reports", "--account", "12"]],
    [["cluster", "preflight", "reports", "--region", "nowhere"]],
    [["cluster", "preflight", "reports", "--namespace", "x"]],
  ])("rejects %j with a usage error", (argv) => {
    expect(() => parseArgv(argv)).toThrow(UsageError);
  });

  it("takes a fingerprint and a head to compare with authority verify", () => {
    const h = "ab".repeat(32);
    const verify = (...rest: string[]) => parseArgv(["authority", "verify", ...rest]);
    expect(verify("--from", "e.json")).toEqual({ name: "authority", action: "verify", from: "e.json" });
    expect(verify("--expect-fingerprint", "Kindle-quiet-basalt-lantern-spark-morrow")).toEqual({
      name: "authority",
      action: "verify",
      expect_fingerprint: "kindle-quiet-basalt-lantern-spark-morrow",
    });
    expect(verify("--from=e.json", `--expect-fingerprint=${h}`, "--expect-head", `0:${h}`)).toEqual({
      name: "authority",
      action: "verify",
      from: "e.json",
      expect_fingerprint: h,
      expect_head: { seq: 0, hash: h },
    });
    for (const rest of [
      ["--expect-fingerprint"],
      ["--expect-fingerprint", "kindle quiet basalt lantern spark morrow"],
      ["--expect-fingerprint", "kindle-quiet-basalt"],
      ["--expect-fingerprint", h.slice(1)],
      ["--expect-head", h],
      ["--expect-head", `01:${h}`],
      ["--expect-head", `-1:${h}`],
      ["--expect-head", `1:${h.slice(1)}`],
      ["--expect-head", `99999999999999999999:${h}`],
      ["--from", "e.json", "--share", h, "--expect-head", `1:${h}`],
      ["--from", "e.json", "--share", h, "--expect-fingerprint", h],
    ])
      expect(() => verify(...rest), rest.join(" ")).toThrow(UsageError);
    expect(() => parseArgv(["authority", "show", "--expect-head", `1:${h}`])).toThrow(UsageError);
  });

  it("refuses a second fingerprint or head to compare, in any spelling, even the same one", () => {
    const h = "ab".repeat(32);
    const other = "cd".repeat(32);
    for (const [flag, first, second] of [
      ["expect-fingerprint", h, other],
      ["expect-fingerprint", h, h],
      ["expect-head", `1:${h}`, `2:${other}`],
      ["expect-head", `1:${h}`, `1:${h}`],
    ] as const) {
      for (const rest of [
        [`--${flag}`, first, `--${flag}`, second],
        [`--${flag}=${first}`, `--${flag}`, second],
        [`--${flag}`, first, "--from", "e.json", `--${flag}=${second}`],
        [`--${flag}`, first, `--${flag}`],
      ])
        expect(() => parseArgv(["authority", "verify", ...rest]), rest.join(" ")).toThrow(
          new UsageError(`--${flag} was given twice; give it once`),
        );
    }
  });

  it("refuses a second seal or receipt digest to compare, in any spelling, even the same one", () => {
    const seal = (count: number) => `${count}:kindle quiet basalt lantern spark morrow`;
    const [h, other] = ["ab".repeat(32), "cd".repeat(32)];
    for (const [command, flag, first, second] of [
      [["verify", "--ledger"], "expect-seal", seal(412), seal(413)],
      [["verify", "--ledger"], "expect-seal", seal(412), seal(412)],
      [["authority", "verify", "--from", "receipt"], "share", h, other],
      [["authority", "verify", "--from", "receipt"], "share", h, h],
      [["authority", "export"], "share", "one", "two"],
    ] as const) {
      expect(() => parseArgv([...command, `--${flag}`, first])).not.toThrow();
      for (const rest of [
        [`--${flag}`, first, `--${flag}`, second],
        [`--${flag}=${first}`, `--${flag}`, second],
        [`--${flag}`, first, `--${flag}=${second}`],
        [`--${flag}`, first, `--${flag}`],
      ])
        expect(() => parseArgv([...command, ...rest]), rest.join(" ")).toThrow(
          new UsageError(`--${flag} was given twice; give it once`),
        );
    }
  });

  it("uses the executable lane command in help and usage errors", () => {
    expect(USAGE).toMatch(/^ {2}lane +Reads live security events/m);
    expect(parseArgv(["lane"])).toEqual({ name: "lane" });
    expect(() => parseArgv(["lane", "extra"])).toThrow("lane takes no arguments");
  });

  it("documents every command in the usage text", () => {
    for (const name of [
      "run",
      "preflight",
      "show",
      "cluster preflight",
      "selfplay",
      "authority",
      "verify",
      "lane",
      "preview [--watch]",
      "egress",
    ]) {
      expect(USAGE).toContain(`\n  ${name} `);
    }
    // Proof is out of the product: no verb of it in the help, and the word is a usage error.
    expect(USAGE).not.toMatch(/\bproof\b/i);
    expect(USAGE).not.toMatch(/--(?:publication|withdrawal)\b/);
    expect(() => parseArgv(["proof", "verify", "run.wdproof"])).toThrow(UsageError);
    // Nothing in the help is a command that is not here.
    expect(USAGE).not.toMatch(/not in this build|not implemented|\bselftest\b|\breplay <|\bdisposition\b|witness/);
    // preflight's values file went with the kustomize tree.
    expect(USAGE).not.toContain("--values");
    expect(USAGE).not.toMatch(/\bsuppress\b|--approved-pr|--renew/);
    expect(USAGE).toContain("--plain says where everything lives and who");
    expect(USAGE).not.toContain("who else can change Warden");
  });

  it("names lane and its usage when extra arguments are supplied", () => {
    expect(parseArgv(["lane"])).toEqual({ name: "lane" });
    expect(() => parseArgv(["lane", "extra"])).toThrow("lane takes no arguments");
    expect(parseArgv(["preview", "--watch"])).toEqual({ name: "preview", watch: true });
  });
});

describe("help", () => {
  it("answers help for every command a person runs, in either order", () => {
    for (const topic of HELP_TOPICS) {
      expect(parseArgv(["help", topic]), topic).toEqual({ name: "help", topic });
      for (const flag of ["--help", "-h"]) expect(parseArgv([topic, flag]), topic).toEqual({ name: "help", topic });
    }
    for (const topic of ["setup", "try", "version"])
      expect(parseArgv(["help", topic]), topic).toEqual({ name: "help", topic });
    expect(parseArgv(["help", "help"])).toEqual({ name: "help" });
  });

  it("answers help wherever the flag stands, before any other word is read", () => {
    expect(parseArgv(["verify", "--ledger", "-h"])).toEqual({ name: "help", topic: "verify" });
    expect(parseArgv(["show", "nope", "--help"])).toEqual({ name: "help", topic: "show" });
    expect(parseArgv(["authority", "show", "--from", "--help"])).toEqual({ name: "help", topic: "authority" });
    expect(parseArgv(["license", "--unknown", "--help"])).toEqual({ name: "help", topic: "license" });
    // Words after a known topic name one of its forms, which the topic already lists.
    expect(parseArgv(["help", "authority", "verify"])).toEqual({ name: "help", topic: "authority" });
  });

  it("gives the full usage with no topic, with --all, and after a worker", () => {
    for (const argv of [["help"], ["help", "--all"], ["help", "--help"], ["run", "--help"], ["lane", "-h"]])
      expect(parseArgv(argv), argv.join(" ")).toEqual({ name: "help" });
  });

  it("refuses a topic it does not have", () => {
    expect(refusal("help", "nonsense")).toBe('Unknown command "nonsense".');
    expect(refusal("help", "verfiy")).toBe('Unknown command "verfiy". Did you mean "verify"?');
    expect(refusal("help", "constructor")).toBe('Unknown command "constructor".');
    expect(refusal("help", "run")).toBe("The run command is in the full help only.");
    expect(refusal("help", "findings")).toBe(CONSOLE_PAGE_OF.findings);
  });
});

it("refuses words after version, so no option looks honoured", () => {
  for (const head of ["version", "--version"]) {
    expect(parseArgv([head])).toEqual({ name: "version" });
    expect(refusal(head, "--trust")).toBe("version takes no arguments");
  }
});

describe("a mistyped command", () => {
  it.each([
    ["verfiy", "verify"],
    ["lisence", "license"],
    ["autority", "authority"],
    ["footprnt", "footprint"],
    ["shw", "show"],
    // Two letters that changed places are one mistake, as the launcher counts them.
    ["tyr", "try"],
    ["finding", "findings"],
  ])("suggests the closest command for %s", (typed, meant) => {
    expect(refusal(typed)).toBe(`Unknown command "${typed}". Did you mean "${meant}"?`);
  });

  it("never suggests the word that was typed", () => {
    const names = [
      ...HELP_TOPICS,
      "try",
      "setup",
      "help",
      "version",
      ...Object.keys(LAUNCHER_ONLY_WORDS),
      ...Object.keys(CONSOLE_PAGE_OF),
    ];
    for (const name of names) expect(unknownCommand(name).message, name).not.toContain(`Did you mean "${name}"?`);
    for (const name of ["try", "help", "version"])
      expect(unknownCommand(name).message).toBe(`Unknown command "${name}".`);
  });

  it("suggests nothing far away, and never a worker", () => {
    expect(refusal("bogus")).toBe('Unknown command "bogus".');
    // Two mistakes in a three-letter word leave one letter of it.
    expect(refusal("sxy")).toBe('Unknown command "sxy".');
    expect(refusal("consle")).toBe('Unknown command "consle".');
    expect(refusal("egres")).toBe('Unknown command "egres".');
  });

  it.each(["sh\u001b[31mow", "show\n", "-x", "a".repeat(41), "", "warden.show", "\u202eshow"])(
    "does not say %j back",
    (typed) => {
      expect(refusal(typed)).toBe("Unknown command.");
    },
  );
});

describe("an unknown option", () => {
  it("names the options the command takes", () => {
    expect(refusal("verify", "--ledgre")).toBe(
      "Unknown option --ledgre. This command takes --ledger, --expect-seal, --defend, --chain.",
    );
    expect(refusal("show", FID, "--jsno")).toBe("Unknown option --jsno. This command takes --json.");
    expect(refusal("run", "--profile", "tamper")).toBe("Unknown option --profile. This command takes no options.");
  });

  it("names one authority verb's options, and no form the help leaves out", () => {
    expect(refusal("authority", "show", "--form", "x")).toBe("Unknown option --form. This command takes --from, --at.");
    expect(refusal("authority", "submit", "a.json", "--force")).toBe(
      "Unknown option --force. This command takes no options.",
    );
    expect(refusal("authority", "--form", "x")).not.toMatch(/--(?:publication|withdrawal)\b/);
  });

  it("does not say back an option that is not a plain name", () => {
    expect(refusal("verify", "--led\u001b[31mger")).toBe(
      "Unknown option. This command takes --ledger, --expect-seal, --defend, --chain.",
    );
  });
});

describe("a command that lives somewhere else", () => {
  it("points to the console page, in the launcher's words", () => {
    expect(Object.keys(CONSOLE_PAGE_OF).sort()).toEqual(Object.keys(RELOCATED_COMMAND_HELP).sort());
    for (const [name, words] of Object.entries(CONSOLE_PAGE_OF)) expect(refusal(name), name).toBe(words);
    // These two were never commands here, so nothing moved.
    expect(refusal("findings")).toBe("Findings are in the Warden console. To read one here, run warden show <id>.");
    expect(refusal("cases")).toMatch(/^Cases are in the Warden console\./);
    expect(refusal("doctor")).toBe("The doctor command moved to the console: Health.");
    for (const name of Object.keys(CONSOLE_PAGE_OF)) expect(refusal(name, "--json"), name).toBe(refusal(name));
  });

  it("points status to the launcher", () => {
    expect(refusal("status")).toBe("Run `warden status` on your own machine, not here.");
  });
});

describe("show --json", () => {
  it("reads the flag on either side of the id", () => {
    for (const argv of [
      ["show", FID, "--json"],
      ["show", "--json", FID],
      ["show", "--json", FID, "--json"],
    ])
      expect(parseArgv(argv), argv.join(" ")).toEqual({ name: "show", id: FID, json: true });
    expect(parseArgv(["show", FID])).toEqual({ name: "show", id: FID });
  });

  it("refuses a value for the flag, a second id and no id", () => {
    expect(refusal("show", FID, "--json=x")).toBe("--json takes no value");
    expect(refusal("show", `--json=${FID}`)).toBe("--json takes no value");
    expect(refusal("show", "--json", FID, "g-01")).toBe("show needs exactly one id");
    expect(refusal("show", "--json")).toBe("show needs exactly one id");
  });
});

it("sends a reader to one command's help in place of every permission at once", () => {
  expect(USAGE).toContain("\n  show <id> [--json] ");
  expect(USAGE).not.toContain("What each read-only command reads");
  expect(USAGE.replace(/\s+/g, " ")).toContain(
    "Run warden help <command> for what a command reads and the permissions it needs.",
  );
  for (const words of Object.values(READ_COMMAND_SOURCES)) expect(USAGE).not.toContain(words);
});
