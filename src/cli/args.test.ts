import { describe, expect, it } from "vitest";
import { UsageError } from "../model/errors.js";
import { parseArgv, USAGE } from "./args.js";

const FID = "f/6Yt3Bn9Kq2";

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

  it("uses the executable lane command in help and usage errors", () => {
    expect(USAGE).toMatch(/^ {2}lane +the live-event reader/m);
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
