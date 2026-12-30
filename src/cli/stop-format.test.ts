import { expect, it } from "vitest";
import { RETIRED_SLACK_SENTENCE } from "../model/config.js";
import { ConfigInvalidError, WARDEN_ERROR_CODES, WardenError, type WardenErrorCode } from "../model/errors.js";
import { ExitCode, exitCodeForStopClass, launcherStopExit, STOP_CLASSES } from "../model/exit.js";
import { configIssueLines, formatStop, operatorCause, type Stop } from "./stop-format.js";

it.each([
  ["GATE_DEPLOY_WINDOW_BUSY", 75],
  ["ALERTS_UNCONFIRMED", 65],
  ["LAUNCHER_LOCK_STALE", 78],
  ["ROOT_PIN", 1],
] as const)("%s says what happened and exits %d", (code: Stop["code"], exit) => {
  const cause = "The recorded reason remains visible.";
  expect(formatStop({ code, cause, next: "warden setup plan" })).toEqual({
    exit,
    lines: [`${code}: ${cause}`, "Next:", "  warden setup plan"],
  });
});

it("drives every classified code through the printed stop to its class exit", () => {
  const cause = "The recorded reason remains visible.";
  for (const [code, stopClass] of Object.entries(STOP_CLASSES) as [
    Stop["code"],
    (typeof STOP_CLASSES)[Stop["code"]],
  ][]) {
    const exit = exitCodeForStopClass(stopClass);
    expect(formatStop({ code, cause, next: "warden setup plan" }), code).toEqual({
      exit,
      lines: [`${code}: ${cause}`, "Next:", "  warden setup plan"],
    });
    expect(launcherStopExit(code), code).toBe(exit);
  }
});

const FIXED = "The fixed sentence.";
const cause = (code: WardenErrorCode, message: string) =>
  operatorCause(new WardenError(code, ExitCode.FAILED, message), FIXED);

it.each([
  [
    "a reason and its prefix dropped",
    "SIGN_OFFLINE_REFUSED",
    "sign-offline: re_sign: the head has moved to 41: draft it again",
    "The head has moved to 41: draft it again.",
  ],
  [
    "a prefix with no reason",
    "RECORD_INVALID",
    "submit: not a record the ledger writer takes (bad_shape)",
    "Not a record the ledger writer takes (bad_shape).",
  ],
  [
    "a sentence that already ends",
    "SUBMIT_REFUSED",
    "submit: not_in_release: This is not in the release.",
    "This is not in the release.",
  ],
  ["an id, never capitalised", "NOT_FOUND", "f/6Yt3Bn9Kq2: not found in runs/", "f/6Yt3Bn9Kq2: not found in runs/."],
  ["a flag, never capitalised", "FILE_UNREADABLE", "--from: the file is unreadable", "--from: the file is unreadable."],
  ["the first line only", "USAGE", "one thing\nanother thing", "one thing."],
  ["a carriage return", "USAGE", "one thing\r\nanother thing", "one thing."],
  ["no control character", "USAGE", "one \u001b[31mred\u001b[0m\u202e thing", "one red thing."],
  ["an access key", "NOT_FOUND", "AKIAIOSFODNN7EXAMPLE: not found", "[REDACTED:aws_access_key_id]: not found."],
  ["an empty message", "NOT_FOUND", "", FIXED],
  ["a prefix with nothing after it", "SUBMIT_REFUSED", "submit: ", FIXED],
] as const)("says the operator's own words: %s", (_what, code, message, said) => {
  expect(cause(code, message)).toBe(said);
});

it("bounds a long message and never cuts a secret in half to get past the redaction", () => {
  const long = cause("NOT_FOUND", "word ".repeat(200));
  expect(Array.from(long).length).toBeLessThanOrEqual(300);
  expect(long.endsWith("…")).toBe(true);
  expect(cause("NOT_FOUND", `${"a ".repeat(145)}AKIAIOSFODNN7EXAMPLE`)).not.toContain("AKIA");
});

it.each([298, 299, 300, 301])("holds a %i-character message and its full stop to 300 characters", (length) => {
  const said = cause("NOT_FOUND", "é".repeat(length));
  expect(Array.from(said).length).toBeLessThanOrEqual(300);
  expect(said.endsWith(length < 300 ? "é." : "é…")).toBe(true);
});

it("keeps the fixed sentence for every code whose message was not written for a person", () => {
  const own = WARDEN_ERROR_CODES.filter((code) => cause(code, "estate text") !== FIXED);
  expect([...own].sort()).toEqual([
    "AWS_CREDENTIALS_MISSING",
    "EXPORT_INVALID",
    "FILE_UNREADABLE",
    "FILE_UNWRITABLE",
    "NOT_FOUND",
    "RECORD_INVALID",
    "SIGN_OFFLINE_REFUSED",
    "SUBMIT_REFUSED",
    "USAGE",
  ]);
});

const SOURCE = "/etc/wardensec/config.yaml";
const issues = (...list: [path: string, message: string][]) =>
  configIssueLines(
    new ConfigInvalidError(
      "CONFIG_INVALID",
      SOURCE,
      list.map(([path, message]) => ({ path, message })),
    ),
  );

it("names the file and at most three problems in it", () => {
  expect(issues(["state.bucket", "expected string"])).toEqual([SOURCE, "  state.bucket: expected string"]);
  expect(issues(["a", "1"], ["b", "2"], ["c", "3"], ["d", "4"], ["e", "5"])).toEqual([
    SOURCE,
    "  a: 1",
    "  b: 2",
    "  c: 3",
    "  and 2 more",
  ]);
  expect(issues(["", "file not found"])).toEqual([SOURCE, "  top level: file not found"]);
});

it("prints a long path whole, without a control character", () => {
  const path = "/opt/deploy/Checkouts/warden-Estate-2026/Config-A1b2C3d4/config.yaml";
  const lines = (source: string) => configIssueLines(new ConfigInvalidError("CONFIG_MISSING", source, []));
  expect(lines(path)).toEqual([path]);
  expect(lines("/etc/a\u001b[31m\nb\u202e.yaml")).toEqual(["/etc/a [31m b .yaml"]);
});

it.each([
  ["an access key", "/srv/AKIAIOSFODNN7EXAMPLE/config.yaml", "/srv/[REDACTED:aws_access_key_id]/config.yaml"],
  [
    "an assigned secret that holds slashes",
    "/srv/aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY/config.yaml",
    "/srv/aws_secret_access_key=[REDACTED:assigned_secret]",
  ],
  ["an assigned password", "/srv/db_password=hunter2/config.yaml", "/srv/db_password=[REDACTED:assigned_secret]"],
  [
    "a random token in one segment",
    "/srv/Zk3Qx9Lm2Vb7Nc4Wd8Rf1Ty6Hg5Js0Pa/config.yaml",
    "/srv/[REDACTED:high_entropy]/config.yaml",
  ],
  [
    "a URL that carries a sign-in",
    "https://reader:hunter2@files.example.test/config.yaml",
    "https://[REDACTED:url_userinfo]@files.example.test/config.yaml",
  ],
  [
    "a URL that carries a token alone",
    "https://secret-token@files.example.test/config.yaml",
    "https://[REDACTED:url_userinfo]@files.example.test/config.yaml",
  ],
  [
    "a URL that carries a password alone",
    "https://:secret-pass@files.example.test/config.yaml",
    "https://[REDACTED:url_userinfo]@files.example.test/config.yaml",
  ],
  [
    "nothing in a mounted secret's path",
    "/var/run/secrets/kubernetes/serviceaccount/production/config.yaml",
    "/var/run/secrets/kubernetes/serviceaccount/production/config.yaml",
  ],
])("redacts from the source path: %s", (_what, source, said) => {
  expect(configIssueLines(new ConfigInvalidError("CONFIG_MISSING", source, []))).toEqual([said]);
});

it("bounds the source path after the redaction", () => {
  const [line = ""] = configIssueLines(
    new ConfigInvalidError("CONFIG_MISSING", `/${"a/".repeat(240)}AKIAIOSFODNN7EXAMPLE/${"b/".repeat(5000)}`, []),
  );
  expect(Array.from(line).length).toBeLessThanOrEqual(512);
  expect(line).not.toContain("AKIA");
  expect(line.endsWith("…")).toBe(true);
});

it("keeps the whole sentence that says where the retired Slack block went", () => {
  expect(issues(["slack", RETIRED_SLACK_SENTENCE])).toEqual([SOURCE, `  slack: ${RETIRED_SLACK_SENTENCE}`]);
});

it("never prints what a parser quoted from the file", () => {
  expect(issues(["", 'YAML: Bad "hunter2" at line 3, column 5:\n\npassword: hunter2\n    ^\n'])).toEqual([
    SOURCE,
    "  top level: not valid YAML (line 3, column 5)",
  ]);
  expect(issues(["", "YAML: Excessive alias count hunter2"])).toEqual([SOURCE, "  top level: not valid YAML"]);
  expect(issues(["", 'JSON: Unexpected token h, "hunter2" is not valid JSON'])).toEqual([
    SOURCE,
    "  top level: not valid JSON",
  ]);
});

it("redacts, bounds and flattens an issue, and names no namespace", () => {
  const [, line = ""] = issues(["accounts.AKIAIOSFODNN7EXAMPLE", `one\ntwo ${"word ".repeat(100)}`]);
  expect(line).toMatch(/^ {2}accounts\.\[REDACTED:aws_access_key_id\]: one two word /);
  expect(line.length).toBeLessThan(220);
  expect(line.endsWith("…")).toBe(true);
  const mismatch = new ConfigInvalidError("NAMESPACE_MISMATCH", "/podinfo/namespace", [
    { path: "namespace", message: "namespace blue != config namespace green" },
  ]);
  expect(configIssueLines(mismatch)).toEqual(["/podinfo/namespace"]);
});
