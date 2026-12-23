import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parse as parseYaml } from "yaml";
import { type CfnObject, type CfnValue, parseTemplate } from "./cfn.js";
import { ESTATE_TEMPLATES, INSTALL_ID_PATTERN, MIGRATION_SOURCE_TEMPLATES } from "./estate-names.js";
import { ROOT } from "./policy-docs.js";

// One install per estate. There is no environment and no instance to choose: every
// template in infra/cloudformation is read from the directory itself, so a template added later is held to the same
// line the day it lands. This is the template half; the source half joins it when the source loses the environment too.

const DIR = join(ROOT, "infra", "cloudformation");
const FILES = readdirSync(DIR)
  .filter((f) => f.endsWith(".yaml"))
  .sort();
const text = (file: string): string => readFileSync(join(DIR, file), "utf8");
const parsed = (file: string): CfnObject => parseTemplate(text(file));
const section = (t: CfnObject, name: string): Record<string, CfnValue> =>
  (t[name] ?? {}) as unknown as Record<string, CfnValue>;

// The words an environment or an instance slot has been spelled with in these templates. Matched on names only
// (parameters, conditions, references, outputs, Lambda variables), never on prose, so "environment variables" in a
// comment is not a finding.
const SLOT = /^(Environment|InstanceId|SuffixNames|Env|Instance)$|environment|instance_?id/i;

// Every Ref and every ${Name} inside a Sub, anywhere in a template.
function references(value: CfnValue, out: Set<string> = new Set()): Set<string> {
  if (Array.isArray(value)) {
    for (const v of value) references(v, out);
    return out;
  }
  if (value === null || typeof value !== "object") return out;
  for (const [k, v] of Object.entries(value)) {
    if (k === "Ref" && typeof v === "string") out.add(v);
    if (k === "Fn::Sub") {
      const body = Array.isArray(v) ? v[0] : v;
      if (typeof body === "string") for (const m of body.matchAll(/\$\{([A-Za-z0-9:.]+)\}/g)) out.add(m[1] as string);
    }
    if (k === "Condition" && typeof v === "string") out.add(v);
    references(v as CfnValue, out);
  }
  return out;
}

// The variables every Lambda function in a template is given.
function lambdaVariables(t: CfnObject): string[] {
  const out: string[] = [];
  for (const raw of Object.values(section(t, "Resources"))) {
    const r = raw as CfnObject;
    if (r.Type !== "AWS::Lambda::Function") continue;
    const env = (r.Properties as CfnObject | undefined)?.Environment as CfnObject | undefined;
    out.push(...Object.keys((env?.Variables ?? {}) as CfnObject));
  }
  return out;
}

describe("no template has an environment or an instance slot", () => {
  it("reads every template in the directory, and the name rules cover the same set", () => {
    expect(FILES.length).toBeGreaterThanOrEqual(8);
    // A migration's source template is in the directory but under the member template's names. The organisation
    // template names nothing the name rules track, so it is in neither list; it is read here.
    const named = [...ESTATE_TEMPLATES, ...MIGRATION_SOURCE_TEMPLATES].map((t) => t.file.split("/").pop());
    expect([...named, "wardensec-org.yaml"].sort()).toEqual(FILES);
  });

  it.each(FILES)("%s declares no such parameter, condition or output", (file) => {
    const t = parsed(file);
    for (const part of ["Parameters", "Conditions", "Outputs"]) {
      const found = Object.keys(section(t, part)).filter((name) => SLOT.test(name));
      expect(found, `${file} ${part}`).toEqual([]);
    }
  });

  it.each(FILES)("%s references none", (file) => {
    const found = [...references(parsed(file) as unknown as CfnValue)].filter((name) => SLOT.test(name));
    expect(found, file).toEqual([]);
  });

  it.each(FILES)("%s gives no function an environment or instance variable", (file) => {
    expect(
      lambdaVariables(parsed(file)).filter((v) => /ENVIRONMENT|INSTANCE/.test(v)),
      file,
    ).toEqual([]);
  });

  it.each(FILES)("%s writes no <env> slot anywhere, prose included", (file) => {
    expect(text(file).match(/<(env|environment|instance|instance_?id)>/gi) ?? [], file).toEqual([]);
  });

  // no link launches the edge any more; `warden setup` builds both addresses from the zone, by the one rule
  // Console.<zone> and sign.<zone>, two siblings under the product zone.
  it("builds the two fixed addresses from the zone, with no environment in either", () => {
    expect(section(parsed("wardensec-address.yaml"), "Outputs")["4Continue"]).toBeUndefined();
    const describe = (name: string) =>
      String((section(parsed("wardensec-edge.yaml"), "Parameters")[name] as CfnObject).Description);
    expect(describe("ConsoleHostname")).toContain("console.<ZoneName>");
    expect(describe("SigningHostname")).toContain("sign.<ZoneName>");
  });

  it("puts a CAA record on each Warden name and none on the zone, so the customer's apex is never bound", () => {
    // The zone can be the top of the customer's own domain. A record there would bind every certificate in it; one
    // on each of the two names speaks only for what the edge stack owns, and still covers the signing address.
    const resources = section(parsed("wardensec-edge.yaml"), "Resources");
    const caa = Object.values(resources).filter(
      (r) =>
        (r as CfnObject).Type === "AWS::Route53::RecordSet" &&
        ((r as CfnObject).Properties as CfnObject).Type === "CAA",
    );
    expect(caa.map((r) => ((r as CfnObject).Properties as CfnObject).Name)).toEqual([
      { Ref: "ConsoleHostname" },
      { Ref: "SigningHostname" },
    ]);
  });

  it("hands the console connector no environment", () => {
    const values = JSON.stringify(section(parsed("wardensec-edge.yaml"), "Outputs").ValuesForRender);
    expect(values).not.toMatch(/\\"env\\"/);
  });
});

describe("InstallId is one parameter, drawn once, with one shape", () => {
  const declaring = FILES.filter((f) => "InstallId" in section(parsed(f), "Parameters"));

  it("is a hub parameter, and the hub publishes it for the stacks that read it", () => {
    expect(declaring).toContain("wardensec-hub.yaml");
    const out = section(parsed("wardensec-hub.yaml"), "Outputs").InstallId as CfnObject;
    expect(out.Value).toEqual({ Ref: "InstallId" });
  });

  it("is drawn into the base stack, the first stack, which publishes it for the gate to read back", () => {
    expect(declaring).toContain("wardensec-base.yaml");
    const out = section(parsed("wardensec-base.yaml"), "Outputs").InstallId as CfnObject;
    expect(out.Value).toEqual({ Ref: "InstallId" });
  });

  it.each(FILES.filter((f) => "InstallId" in section(parsed(f), "Parameters")))(
    "%s takes it with the one pattern and no default",
    (file) => {
      const spec = section(parsed(file), "Parameters").InstallId as CfnObject;
      expect(spec.Type).toBe("String");
      expect(spec.AllowedPattern).toBe(INSTALL_ID_PATTERN.source);
      // Drawn by the bootstrap at the first install and read back afterwards; a default would be the same id for
      // every estate, which is the collision the id exists to prevent.
      expect(spec.Default).toBeUndefined();
    },
  );

  it("is taken only by the templates that name a survivor or a survivor's name, or tag their resources with it", () => {
    expect(declaring).toEqual([
      // the address, cluster and three Defend templates tag every resource they create with its install.
      "wardensec-address.yaml",
      "wardensec-applier.yaml",
      // the deploy role's policies name the release and signed-code buckets and this install's secrets.
      "wardensec-base-deploy-ecs.yaml",
      "wardensec-base-deploy.yaml",
      "wardensec-base-sign-in.yaml",
      "wardensec-base.yaml",
      "wardensec-boundaries.yaml",
      "wardensec-cluster.yaml",
      "wardensec-defend-cluster.yaml",
      "wardensec-defend.yaml",
      // the ECS stack tags every resource with its install, and its roles name the release repository and bucket.
      "wardensec-ecs.yaml",
      "wardensec-edge.yaml",
      "wardensec-flowlogs.yaml",
      // the gate's closed environment carries INSTALL_ID (src/gate/main.ts GATE_ENV), which names the survivors.
      "wardensec-gate.yaml",
      "wardensec-hub.yaml",
      "wardensec-member-defend.yaml",
      "wardensec-member-fence-admin.yaml",
      "wardensec-member.yaml",
      // the organisation template names the state bucket in its policies and passes InstallId to the StackSet.
      "wardensec-org.yaml",
      // the release store's bucket and repositories carry it in their names.
      "wardensec-release-foundation.yaml",
      "wardensec-release.yaml",
      "wardensec-spoke.yaml",
    ]);
    for (const file of declaring)
      expect(references(parsed(file) as unknown as CfnValue).has("InstallId"), file).toBe(true);
  });

  it("matches what the bootstrap draws: eight of a-z and 2-7", () => {
    expect(INSTALL_ID_PATTERN.test("abcdefgh")).toBe(true);
    expect(INSTALL_ID_PATTERN.test("a2b3c4d7")).toBe(true);
    for (const bad of ["", "abcdefg", "abcdefghi", "ABCDEFGH", "abcdefg1", "abcdefg8", "abcd-efg", "wardensec"])
      expect(INSTALL_ID_PATTERN.test(bad), bad).toBe(false);
  });
});

// ---- the source half ------------------------------------------------------------------------------------
//
// The same line, held over the code, the chart and the operator's documents: no stack name takes an argument, no
// answer, values key, console field or launch parameter is an environment or an instance, no hostname is built from
// one, the renderer derives none, and nothing anywhere writes an <env> slot. The documents count because an operator
// copies their commands; a command with an <env> slot in it is a question the product never asks.

const SOURCE_DIRS = ["src", "tools", "charts", "install", "setup", ".github", ".claude", "runbooks", "docs"];
const SOURCE_FILES = ["README.md", "CONTRIBUTING.md", "SECURITY.md", "package.json", "Dockerfile"];
const SCANNED = /\.(ts|mts|mjs|js|json|ya?ml|sh|md|txt)$/;
// This test is the one place that spells the forbidden words on purpose.
const NOT_SCANNED = new Set(["tools/no-environment.test.ts", "node_modules"]);

function sourceFiles(): string[] {
  const out: string[] = [];
  const walk = (rel: string): void => {
    if (NOT_SCANNED.has(rel) || rel.endsWith("/node_modules")) return;
    let entries: import("node:fs").Dirent[];
    try {
      entries = readdirSync(join(ROOT, rel), { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const child = `${rel}/${e.name}`;
      if (e.isDirectory()) walk(child);
      else if (SCANNED.test(e.name) && !NOT_SCANNED.has(child)) out.push(child);
    }
  };
  for (const dir of SOURCE_DIRS) walk(dir);
  return [...out, ...SOURCE_FILES].sort();
}

// The spellings an environment or an instance slot has had in this repository: a slot in a name or a path, the
// variables and helpers that carried one, and the command-line flags that asked for one.
const SOURCE_SLOTS: readonly [string, RegExp][] = [
  // Case matters: <Instance> is a type argument in TypeScript, not a slot.
  [
    "an <env> or <instance> slot",
    /<(env|environment|Environment|ENV|ENVIRONMENT|instance|instance_?id|INSTANCE(_?ID)?)>/g,
  ],
  [
    "a name that carried the environment",
    /\b(WARDEN_ENV|HUB_ENVIRONMENT|HUB_SUFFIX|hubSuffix|ENV_RE|ENV_PATTERN|ENV_PLACEHOLDER|ENV_MAX_CHARS|ENV_RESERVED_WORDS|envIssues|envFromConsoleHostname|SETUP_INSTANCE_ID)\b/g,
  ],
  ["a flag that asks for one", /(?<![\w-])--(env|environment|instance)(?![\w-])/g],
];

describe("the source has no environment or instance slot", () => {
  const files = sourceFiles();

  it("reads the code, the chart, the workflows and the operator's documents", () => {
    for (const must of [
      "src/install/contract.ts",
      "src/model/hostnames.ts",
      "src/setup/answers.ts",
      "charts/wardensec/values.yaml",
      "docs/architecture.md",
      "README.md",
    ])
      expect(files, must).toContain(must);
  });

  it.each(SOURCE_SLOTS)("no file carries %s", (what, pattern) => {
    const found: string[] = [];
    // A test may spell a removed flag to prove it is refused; everything an operator reads or runs may not.
    const held = what.startsWith("a flag") ? files.filter((f) => !/\.test\.(ts|sh)$/.test(f)) : files;
    for (const file of held) {
      const lines = readFileSync(join(ROOT, file), "utf8").split("\n");
      lines.forEach((line, i) => {
        for (const m of line.matchAll(pattern)) found.push(`${file}:${i + 1}: ${m[0]}`);
      });
    }
    expect(found).toEqual([]);
  });

  it("names every stack by a constant, with no function form", async () => {
    const { STACK_NAMES } = await import("../src/install/contract.js");
    expect(Object.keys(STACK_NAMES).sort()).toEqual([
      "address",
      "base",
      "cluster",
      // Defend's hub stack, submitted by A17.
      "defend",
      "edge",
      "gate",
      "hub",
      "hubGlobal",
      "memberDefend",
      "org",
      // Warden on ECS, in the cluster stack's place, submitted by A05e and A11e.
      "runtime",
    ]);
    for (const [key, name] of Object.entries(STACK_NAMES)) {
      expect(typeof name, key).toBe("string");
      expect(name, key).toMatch(/^wardensec-[a-z]+(-[a-z]+)?$/);
    }
    expect(new Set(Object.values(STACK_NAMES)).size).toBe(Object.keys(STACK_NAMES).length);
  });

  it("puts the console at console.<zone> and the signing page at sign.<zone>, and nowhere else", async () => {
    const hostnames = await import("../src/model/hostnames.js");
    for (const gone of ["ENV_PATTERN", "ENV_MAX_CHARS", "ENV_RESERVED_WORDS", "envIssues", "envFromConsoleHostname"])
      expect(Object.keys(hostnames), gone).not.toContain(gone);
    const zone = "wardensec.example.com";
    expect(hostnames.consoleHostnameFor(zone)).toBe(`console.${zone}`);
    expect(hostnames.signingHostnameFor(zone)).toBe(`sign.${zone}`);
    expect(hostnames.hostnameIssues(`console.${zone}`, `sign.${zone}`, zone)).toEqual([]);
    // The shapes an environment would make, each refused by name.
    for (const [consoleHost, signer] of [
      [`staging.${zone}`, `sign.staging.${zone}`],
      [`console.${zone}`, `sign.console.${zone}`],
      [`production.${zone}`, `sign.${zone}`],
      [`console.${zone}`, `sign.production.${zone}`],
    ] as const)
      expect(hostnames.hostnameIssues(consoleHost, signer, zone).length, `${consoleHost} ${signer}`).toBeGreaterThan(0);
  });

  it("asks no environment and no instance, and refuses an answers file that still carries either", async () => {
    const { ANSWER_KEYS, Answers, AnswersV2 } = await import("../src/setup/answers.js");
    expect(ANSWER_KEYS.filter((k) => SLOT.test(k))).toEqual([]);
    const shape = Object.keys(AnswersV2.shape);
    expect(shape.filter((k) => SLOT.test(k))).toEqual([]);
    const valid = Object.fromEntries(shape.map((k) => [k, "x"]));
    for (const stale of ["environment", "instance"])
      expect(Answers.safeParse({ ...valid, [stale]: "dev" }).success, stale).toBe(false);
  });

  // This test's subject changed: the overlay's values file and placeholders are deleted; the chart's values are the one
  // vocabulary a cluster install reads.
  it("has no chart values key for one", () => {
    const keys: string[] = [];
    const walk = (v: unknown, at: string): void => {
      if (v === null || typeof v !== "object" || Array.isArray(v)) return;
      for (const [k, x] of Object.entries(v)) {
        keys.push(at === "" ? k : `${at}.${k}`);
        walk(x, at === "" ? k : `${at}.${k}`);
      }
    };
    walk(parseYaml(readFileSync(join(ROOT, "charts", "wardensec", "values.yaml"), "utf8")), "");
    expect(keys.length).toBeGreaterThan(10);
    expect(keys.filter((k) => /(^|\.)(env|environment|instance|instanceId|suffix)$/i.test(k))).toEqual([]);
  });

  it("has no console field or launch parameter named for one", async () => {
    const { ConsoleConfig, ConsoleEdgeConfig } = await import("../src/model/config.js");
    const { ValuesForRender } = await import("../src/install/values-for-render.js");
    const { ADDRESS_PARAMETERS, EDGE_PARAMETERS, CONNECT_KEYS, HUB_LAUNCH_PARAMETERS, HUB_REQUIRED_PARAMETERS } =
      await import("../src/install/contract.js");
    const fields = [
      ...Object.keys(ConsoleConfig.shape),
      ...Object.keys(ConsoleEdgeConfig.shape),
      ...Object.keys(ValuesForRender.shape),
      ...ADDRESS_PARAMETERS.map((p) => p.name),
      ...EDGE_PARAMETERS.map((p) => p.name),
      ...HUB_LAUNCH_PARAMETERS,
      ...HUB_REQUIRED_PARAMETERS,
      ...CONNECT_KEYS,
    ];
    expect(fields.filter((f) => SLOT.test(f) || /(^|_)ENV(_|$)|SUFFIX/.test(f))).toEqual([]);
  });

  it("keeps no values file, rendered overlay, Argo pointer or pin tooling in the repository", () => {
    // the kustomize tree and its values vocabulary are deleted; an estate's own values live with the estate, never here
    // .
    expect(existsSync(join(ROOT, "deploy"))).toBe(false);
    // The customer-fork CI scripts went with the fork workflows: no pin tooling, and no directory to hold one.
    expect(existsSync(join(ROOT, "tools", "ci"))).toBe(false);
  });
});
