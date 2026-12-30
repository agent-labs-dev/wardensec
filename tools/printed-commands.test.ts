import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { USAGE } from "../src/cli/args.js";
import { LAUNCHER_HELP } from "../src/cli/catalogue.js";
import { SETUP_USAGE } from "../src/setup/dispatch-surface.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { commandArgv, launcherParser, wardenError } from "./printed-command-grammar.js";
import {
  allSourceSites,
  entryHelp,
  launcherSites,
  type Site,
  sourceSites,
  usageRows,
} from "./printed-command-sources.js";
import { externalError } from "./printed-external-commands.js";
import { SITE_FACTS } from "./site-facts.js";

const root = fileURLToPath(new URL("..", import.meta.url));
const parseLauncher = launcherParser(root);
let cachedSourceSites: readonly Site[] | undefined;
function repoSourceSites(): readonly Site[] {
  cachedSourceSites ??= allSourceSites(root);
  return cachedSourceSites;
}

// These formatters receive an already built command. Their callers or tables supply the checked forms.
const dispositions: Readonly<Record<string, string>> = {
  "src/install/copy.ts:${command}": "The first-run check passes R13.podCommand, checked at its definition.",
  "src/setup/card.ts:${command}": "The code formatter wraps commands from RECOVERY_COMMANDS.",
  "src/setup/edge-door.ts:${again}": "refusedCall forwards the edge command checked in edgeDoor.",
  "src/setup/edge-switch.ts:${command}": "The approval prompt forwards the checked start or stop command.",
  "src/setup/edge-switch.ts:${moveCommand(state, approved.release_sha256, name)}":
    "moveCommand returns the shared upgrade or rollback form of releaseCommand.",
  "src/setup/edge-switch.ts:${moveCommand(state, release_sha256, release.text.release)}":
    "moveCommand returns the shared upgrade or rollback form of releaseCommand.",
  "src/setup/eks-reader-plan.ts:${readerAccessCommand(row.arn, row.administrator.accessPlan)}":
    "readerAccessCommand supplies both reader command forms at its definition.",
  "src/setup/go-output.ts:${ssoLoginCommand(profile)}":
    "The session helper supplies the checked default and named-profile login forms.",
  "src/setup/session-renew.ts:${ssoLoginCommand(profile)}":
    "The session helper supplies the checked default and named-profile login forms.",
  "src/setup/session.ts:${ssoLoginCommand(profile)}": "The same file defines and checks both SSO login forms.",
  "src/setup/window.ts:${again}": "Window refusals forward the commands supplied by the setup and upgrade callers.",
  "src/cli/catalogue.ts:warden setup ${verb}":
    "Topic header; the flag rows and complete forms are verified from the catalogue.",
  "src/cli/catalogue.ts:warden ${launcherHelpForm(form)}": "This formats the catalogue forms that are parsed below.",
  "src/cli/help.ts:warden ${form}":
    "Lists catalogue forms parsed below, and preflight, which only the deployed entry runs.",
  "src/console/terminal-command.ts:${command}":
    "commandStep matches the backticked text to remove it from prose. Install and Uninstall supply the command.",
  "src/console/words/run-gaps.ts:${command}": "Now supplies REGION_REPAIR_COMMAND from regional-audit.ts.",
  "src/release/command.ts:warden --root-sha256=%s %s --to %s":
    "Shared shell format; its expanded release forms are parsed at call sites.",
  "src/release/command.ts:warden --root-sha256=<root-sha256> ${verb}":
    "Parameters are checked in each command returned to an operator.",
  "src/release/command.ts:warden --root-sha256=<root-sha256> ${verb} ${subverb}":
    "Parameters are checked in each command returned to an operator.",
  "src/setup/crash.ts:warden setup ${commandOf(i.argv)}":
    "Crash subject naming the failed entry; the next line uses a separate, checked command.",
  "src/setup/dispatch.ts:${resumeCommand}": "The execution options forward the plan's already formatted continuation.",
  "src/setup/go-output.ts:${command}":
    "This removes duplicate continuations from earlier diagnostics before showing the plan's command.",
  "src/setup/hosting.ts:warden ${command}":
    "The command named by this notice is explicitly refused; its separate setup suggestion is parsed.",
  "src/setup/uninstall/private-dns.ts:aws ec2 --region ${scope.region}":
    "Shared prefix; the endpoint mutation and readback forms using it are parsed separately.",
  "src/setup/uninstall/read-report.ts:warden refresh`":
    "First of two backtick-delimited commands; callers add the enclosing delimiters.",
  "src/setup/uninstall/read-report.ts:${opts.command}":
    "Removal report uses the continuation supplied by the removal operation.",
  "src/setup/uninstall/read-report.ts:${evidence.command __ removalCommand()}":
    "Removal report formats a supplied continuation or uses the parsed removal default.",
  "src/setup/upgrade-observe.ts:${failure.continuationCommand}":
    "The readback carries the continuation from the current upgrade or rollback request.",
  "launcher/warden:warden help${wd_near:+ $wd_near}":
    "Names only a command from the launcher catalogue, checked below.",
  "tools/site-facts.ts:warden ${launcherHelpForm(form)}": "Renders the checked launcher catalogue into the site.",
  "tools/site-facts.ts:warden ${u}": "The rendered licensing commands are parsed from SITE_FACTS below.",
  "tools/site-facts.ts:warden ${form}": "The rendered authority commands are parsed from SITE_FACTS below.",
};

function reviewedDisposition(site: Site): boolean {
  return Object.hasOwn(dispositions, `${site.file}:${site.command}`);
}

function check(site: Site): string | undefined {
  if (reviewedDisposition(site)) return undefined;
  if (site.unresolved) return "command needs a reviewed disposition";
  if (/ \[<ou id> \.\.\.\]$/.test(site.command)) {
    return usageRows(site.file, site.entry, [site.command])
      .map(check)
      .find((error) => error !== undefined);
  }
  try {
    if (/[.;,]\s*$/.test(site.command.replace(/&(?:gt|lt);/g, ">"))) return "punctuation trails the command";
    const [tool, ...args] = commandArgv(site.command);
    return tool === "warden" ? wardenError(site.entry, args, parseLauncher) : externalError(tool ?? "", args);
  } catch (error) {
    return String(error);
  }
}

describe("commands printed for an operator", () => {
  it("uses the shipped CLI and the pinned external forms", { timeout: 60_000 }, () => {
    const sites = [
      ...repoSourceSites(),
      ...usageRows(
        "tools/setup-cmd.ts",
        "launcher",
        LAUNCHER_HELP.flatMap(([usage, , forms]) => [usage, ...(forms ?? [])]),
      ),
      ...entryHelp(USAGE, "src/cli/words.ts", "deployed"),
      ...entryHelp(SETUP_USAGE, "src/setup/dispatch-surface.ts", "setup"),
      ...usageRows("data/site/authority.json", "launcher", SITE_FACTS["authority.json"]().commands),
      ...usageRows("data/site/licensing.json", "launcher", SITE_FACTS["licensing.json"]().commands),
    ];
    const issues = sites.flatMap((site) => {
      const error = check(site);
      return error === undefined ? [] : [`${site.file}:${site.line}: ${site.command} (${error})`];
    });
    if (issues.length) throw new Error(issues.join("\n"));
    expect(sites.filter(({ file }) => file.startsWith("src/")).length).toBeGreaterThan(700);
    expect(sites.some(({ file }) => file.startsWith("infra/cloudformation/"))).toBe(true);
    expect(sites.some(({ file }) => file === "launcher/warden")).toBe(true);
    const enrollment = sites.filter(({ file }) => file === "launcher/enroll-member-defend.sh");
    for (const kind of ["role", "user", "group"]) {
      expect(enrollment.some(({ command }) => command.includes(`iam detach-${kind}-policy`))).toBe(true);
    }
    for (const kind of ["role", "user"]) {
      expect(enrollment.some(({ command }) => command.includes(`iam get-${kind}`))).toBe(true);
      expect(enrollment.some(({ command }) => command.includes(`iam delete-${kind}-permissions-boundary`))).toBe(true);
    }
    expect(enrollment.some(({ command }) => command.includes("iam delete-policy"))).toBe(true);
  });

  it.each([
    'out("Run `warden setup status` now.");',
    "out(`warden authority export --out`);",
    'out("Next: warden verify --ledger.");',
  ])("rejects %s", (contents) => {
    const sites = sourceSites("src/example.ts", contents);
    expect(sites).toHaveLength(1);
    expect(check(sites[0] as Site)).toBeDefined();
  });
});

it.each([
  ['out(["warden", "verify", "--made-up"].join(" "));', "warden verify --made-up"],
  ['const args = ["warden", "verify"]; args.push("--made-up"); out(args.join(" "));', "warden verify --made-up"],
  ['const pieces = ["warden", "setup", "status"] as const; out(pieces.join(" "));', "warden setup status"],
  [
    'const args = ["verify", "--made-up"]; const cmd = ["warden", ...args].join(" "); console.log(cmd);',
    "warden verify --made-up",
  ],
  [
    `const verb = "verify"; const opts = "--made-up"; const command = \`warden \${verb} \${opts}\`; out(command);`,
    "warden verify --made-up",
  ],
  [`const command = "warden verify"; out(\`\${command} --made-up\`);`, "warden verify --made-up"],
  [
    `const command = "warden verify"; { const command = "warden setup"; out(\`\${command} status\`); }`,
    "warden setup status",
  ],
])("checks the assembled form in %s", (source, command) => {
  const assembled = sourceSites("src/example.ts", source).find((site) => site.command === command);
  expect(assembled).toBeDefined();
  expect(check(assembled as Site)).toBeDefined();
});

it("requires a disposition for a printed command whose source is opaque", () => {
  const sites = sourceSites("src/example.ts", "const command = unknown(); out(command);");
  expect(sites).toHaveLength(1);
  expect(check(sites[0] as Site)).toBe("command needs a reviewed disposition");
});

it("checks shell hints outside the main launcher, including formats and variables", () => {
  const file = "launcher/enrollment.sh";
  const contents = [
    "command='warden verify --made-up'",
    "printf '%s\\n' \"$command\"",
    "printf 'Run aws iam get-role --made-up %q\\n' \\",
    '  "$role"',
  ].join("\n");
  const sites = launcherSites(file, contents);
  expect(sites.some((site) => site.line === 2 && site.command === "warden verify --made-up" && check(site))).toBe(true);
  expect(
    sites.some((site) => site.line === 3 && !site.unresolved && site.command.includes("--made-up") && check(site)),
  ).toBe(true);
});

it("requires a single job source", () => {
  const checkJob = (...args: string[]) => externalError("kubectl", ["create", "job", "sample", ...args]);
  expect(checkJob()).toBeDefined();
  expect(checkJob("--from", "cronjob/sample", "--image=sample")).toBeDefined();
  expect(checkJob("--image")).toBeDefined();
  expect(checkJob("--from=deployment/sample")).toBeDefined();
  expect(checkJob("--from=cronjob/sample")).toBeUndefined();
  expect(checkJob("--image", "sample")).toBeUndefined();
});

it("requires the object key when recovery passes S3 version JSON", () => {
  const args = ["s3api", "delete-object", "--bucket", "sample", "--cli-input-json"];
  expect(externalError("aws", [...args, "{}"])).toBeDefined();
  expect(externalError("aws", [...args, '{"Key":"key with spaces","VersionId":"sample"}'])).toBeUndefined();
});

it.each([
  "warden --root-sha256=<root-sha256> org --to <release> --admin-door",
  "warden setup --expect-account <account> --expect-partition <partition> --region <region>",
  "warden post-quantum --regions <region> --out <file-name>",
  "warden authority submit --publication=<signed-file>",
])("validates current launcher arguments for %s", (command) => {
  const [, ...args] = commandArgv(command);
  expect(wardenError("launcher", args, parseLauncher)).toBeUndefined();
});

it("rejects a relocated health command and a portal handover without its full scope", () => {
  expect(wardenError("launcher", ["doctor"], parseLauncher)).toContain("moved to the console: Health");
  expect(wardenError("launcher", ["setup", "--expect-account", "000000000000"], parseLauncher)).toContain("together");
});

it("expands the pinned organization syntax with or without its optional targets", () => {
  const synopsis = "warden --root-sha256=<root-sha256> org --to <release> <hub account id> [<ou id> ...]";
  const sites = usageRows("src/example.ts", "launcher", [synopsis]);
  expect(sites).toHaveLength(2);
  expect(sites.map(check)).toEqual([undefined, undefined]);
});

it.each([
  ["aws eks describe-nodegroup --cluster-name c", "missing --nodegroup-name"],
  ["aws iam made-up-op", "AWS operation has no pinned syntax rule"],
  ["aws iam", "AWS operation has no pinned syntax rule"],
  ["aws login extra", "AWS operation has no pinned syntax rule"],
  ["aws login --made-up", "unsupported option --made-up"],
  ["aws login --profile", "--profile needs a value"],
  ["aws configure list-profiles extra", "unexpected AWS argument"],
  ["aws s3 rb https://example.com/bucket", "s3 rb needs a bucket URL"],
  ["kubectl get", "get takes either --raw or a resource"],
  ["kubectl get --raw /apis/apps/v1 pods", "get takes either --raw or a resource"],
  ["kubectl create job demo extra --image=demo", "wrong number of kubectl arguments"],
  ["kubectl -A logs demo", "unsupported option -A"],
  ["kubectl create job demo --image=demo -A", "unsupported option -A"],
  ["kubectl delete pod", "delete needs a resource name or selector"],
  ["kubectl delete pod/", "delete needs a resource name or selector"],
  ["kubectl delete --raw /api/v1/namespaces/demo pod", "takes no resource arguments"],
  ["kubectl delete --raw /api/v1/namespaces/demo --filename=demo.yaml", "delete takes only one command form"],
  ["not-a-tool get demo", "unknown executable"],
])("rejects invalid external command %s", (command, reason) => {
  const [tool, ...args] = commandArgv(command);
  expect(externalError(tool ?? "", args)).toContain(reason);
});

it.each([
  "kubectl -A get pods",
  "kubectl get --raw /apis/apps/v1",
  "kubectl delete pod demo",
  "kubectl delete pod/demo",
  "kubectl delete pod --selector=app=demo",
  "kubectl delete --raw /api/v1/namespaces/demo",
  "kubectl delete --raw /api/v1/namespaces/demo -f -",
  "kubectl delete -f demo.yaml",
  "aws s3 rb s3://demo",
  "aws configure list-profiles",
  "aws login",
  "aws login --profile demo",
])("accepts valid external command %s", (command) => {
  const [tool, ...args] = commandArgv(command);
  expect(externalError(tool ?? "", args)).toBeUndefined();
});

it("rejects a trailing shell comment but keeps quoted and attached hashes", () => {
  expect(() =>
    commandArgv("aws ec2 modify-vpc-endpoint --vpc-endpoint-id vpce-example --no-private-dns-enabled # label"),
  ).toThrow("trailing shell comment");
  expect(commandArgv("git log -1 '--format=%H # data'")).toEqual(["git", "log", "-1", "--format=%H # data"]);
  expect(commandArgv("warden authority submit --publication=#proof.json")).toEqual([
    "warden",
    "authority",
    "submit",
    "--publication=#proof.json",
  ]);
});

it("includes a runnable post-quantum form in the primary launcher usage", () => {
  const synopsis = LAUNCHER_HELP.find(([usage]) => usage.split(" ")[0] === "post-quantum")?.[0];
  expect(synopsis).toBeDefined();
  for (const site of usageRows("src/cli/words.ts", "launcher", [synopsis ?? ""])) {
    expect(check(site)).toBeUndefined();
  }
});

it("includes site-facts sources in the printed command inventory", { timeout: 60_000 }, () => {
  expect(repoSourceSites()).toContainEqual(
    expect.objectContaining({ file: "tools/site-facts.ts", command: "warden help <command>" }),
  );
});

it("checks an aliased setup helper and the options added at the print site", () => {
  const source = [
    'import { setupHint as hint } from "./command-lines.js";',
    'out(`Run \\`${hint(deps, "do")} --step A17\\`.`);',
  ].join("\n");
  const sites = sourceSites("src/setup/example.ts", source);
  expect(sites.length).toBeGreaterThan(0);
  expect(sites.map(check)).toContain("setup do needs --plan-sha and --yes");
});

it("checks an imported command constant and its suffix, including through re-exports", () => {
  for (const specifier of ["../../checks/words.js", "../../notify/words.js"]) {
    const source = [
      `import { CONFIRM_COMMAND as confirm } from "${specifier}";`,
      "out(`Run \\`${confirm} --made-up\\`.`);",
    ].join("\n");
    const sites = sourceSites("src/console/words/example.ts", source);
    expect(sites, specifier).toContainEqual(expect.objectContaining({ command: "warden alerts confirm --made-up" }));
    expect(
      sites.map(check).every((error) => error !== undefined),
      specifier,
    ).toBe(true);
  }
});

it.each([
  ["a named export", 'export { CONFIRM_COMMAND as again } from "../checks/words.js";'],
  ["a star export", 'export * from "./middle.js";'],
  [
    "an export with a comment before its list",
    'export /* one form */ { CONFIRM_COMMAND as again } from "../checks/words.js";',
  ],
  ["an export over two lines", 'export\n{ CONFIRM_COMMAND as again } from "../checks/words.js";'],
  ["an export list with no space", 'export{CONFIRM_COMMAND as again}from "../checks/words.js";'],
  [
    "an import that is then exported",
    'import { CONFIRM_COMMAND } from "../checks/words.js";\nexport { CONFIRM_COMMAND as again };',
  ],
  [
    "a type export beside a list",
    'export type Id = string;\nexport { CONFIRM_COMMAND as again } from "../checks/words.js";',
  ],
])("follows %s to the command it forwards", (_form, text) => {
  const dir = makeTempDir("printed-commands-");
  const write = (file: string, contents: string): void => {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), contents);
  };
  write("src/lib/middle.ts", 'export { CONFIRM_COMMAND as again } from "../checks/words.js";\n');
  write("src/lib/forward.ts", `${text}\n`);
  write("src/lib/other.ts", "export const again = 1;\nexport type Other = string;\nexport default again;\n");
  const source = (module: string) =>
    `import { again } from "../lib/${module}.js";\nout(\`Run \\\`\${again} --made-up\\\`.\`);`;
  const commandsOf = (module: string) =>
    sourceSites("src/console/example.ts", source(module), dir).map(({ command }) => command);
  expect(commandsOf("forward")).toContain("warden alerts confirm --made-up");
  expect(commandsOf("other")).not.toContain("warden alerts confirm --made-up");
});

it("reads the source it is given, not an earlier one of the same name", () => {
  const forward = (verb: string) => `export { a } from "./a.js";\nout("Run \`warden ${verb}\` next.");`;
  for (const verb of ["refresh", "help"]) {
    expect(sourceSites("src/example.ts", forward(verb)).map(({ command }) => command)).toEqual([`warden ${verb}`]);
  }
});

it("requires review for an unknown value in a quoted run instruction", () => {
  const sites = sourceSites("src/example.ts", "out(`Run \\`${retry}\\` next.`);");
  expect(sites.map(check)).toContain("command needs a reviewed disposition");
});

it.each([
  ["goHint", "warden setup go"],
  ["eksAccessHint", "warden setup eks-access"],
])("checks %s sent directly to the output writer", (helper, shortForm) => {
  const source = [`import { ${helper} as next } from "./command-lines.js";`, "out(next(deps));"].join("\n");
  const sites = sourceSites("src/setup/example.ts", source);
  expect(sites).toContainEqual(expect.objectContaining({ command: shortForm }));
  expect(sites.map(check).every((error) => error === undefined)).toBe(true);
});
