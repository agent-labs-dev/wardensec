import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ROOT } from "./capabilities.js";

// The deployed tree's direct dependencies are a closed, reviewed list: the vulnerability collectors' AWS SDK clients
// join it in this one slice, before any collector, so parallel collector slices never edit package.json. A new direct
// dependency is a change to this list, made in the commit that adds it.

type Lock = { packages: Record<string, { version?: string; link?: boolean; dev?: boolean }> };
type Manifest = { dependencies: Record<string, string>; devDependencies?: Record<string, string> };

const read = (file: string): string => readFileSync(join(ROOT, file), "utf8");
const MANIFEST = JSON.parse(read("package.json")) as Manifest;
const LOCK = JSON.parse(read("package-lock.json")) as Lock;
const SETUP_LOCK = JSON.parse(read(join("setup", "package-lock.json"))) as Lock;
const ALLOW = read("deps.allowlist")
  .split("\n")
  .map((line) => line.trim())
  .filter((line) => line !== "" && !line.startsWith("#"));

// The line every AWS SDK v3 client in the deployed tree is pinned to.
const SDK_LINE = "3.1123.0";

// the clients the vulnerability collectors (..) read through.
const VULNERABILITY_CLIENTS = [
  "@aws-sdk/client-ecr",
  "@aws-sdk/client-ecs",
  "@aws-sdk/client-elastic-beanstalk",
  "@aws-sdk/client-elasticache",
  "@aws-sdk/client-inspector2",
  "@aws-sdk/client-kafka",
  "@aws-sdk/client-lambda",
  "@aws-sdk/client-memorydb",
  "@aws-sdk/client-mq",
  "@aws-sdk/client-opensearch",
  "@aws-sdk/client-ssm",
] as const;

// the Config collector's client ("Intelligence read collectors", intelligence 3.x dependencies).
const INTELLIGENCE_CLIENTS = ["@aws-sdk/client-config-service"] as const;

// Everything the deployed tree depended on before.
const EARLIER_DEPENDENCIES = [
  "@aws-sdk/client-accessanalyzer",
  "@aws-sdk/client-account",
  "@aws-sdk/client-athena",
  "@aws-sdk/client-cloudtrail",
  "@aws-sdk/client-cloudwatch",
  "@aws-sdk/client-cloudwatch-logs",
  "@aws-sdk/client-ec2",
  "@aws-sdk/client-eks",
  "@aws-sdk/client-eventbridge",
  "@aws-sdk/client-guardduty",
  "@aws-sdk/client-iam",
  "@aws-sdk/client-kms",
  "@aws-sdk/client-organizations",
  "@aws-sdk/client-rds",
  "@aws-sdk/client-route53resolver",
  "@aws-sdk/client-s3",
  "@aws-sdk/client-s3-control",
  "@aws-sdk/client-secrets-manager",
  "@aws-sdk/client-sns",
  "@aws-sdk/client-sts",
  "@kubernetes/client-node",
  "@smithy/node-http-handler",
  "bs58",
  "canonicalize",
  "https-proxy-agent",
  "pino",
  "yaml",
  "zod",
];

const DEV_DEPENDENCIES = [
  "@biomejs/biome",
  "@smithy/signature-v4",
  "@types/node",
  "@typescript/native-preview",
  "aws-sdk-client-mock",
  "esbuild",
  "tsx",
  "typescript",
  "vitest",
];

// Lines that name no npm package: Debian packages and test binaries installed by the Dockerfile, each with a reason.
const NON_NPM = ["openssh-client", "dash", "openssl", "git", "kube-apiserver", "etcd"];

function installed(lock: Lock): Set<string> {
  const out = new Set<string>();
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (path === "" || entry.link === true) continue;
    out.add(`${path.replace(/^.*node_modules\//, "")}@${entry.version ?? ""}`);
  }
  return out;
}

// The one package published only as dated builds (`7.0.0-dev.<date>.<n>`): the type checker the pre-push gate runs.
// It may carry that form as a development dependency and nowhere else.
const PRERELEASE_OK: ReadonlySet<string> = new Set(["@typescript/native-preview"]);

const nameOf = (entry: string): string => entry.slice(0, entry.indexOf("@", 1));

describe("deps.allowlist and the deployed tree's dependencies", () => {
  it("adds exactly the vulnerability collectors' clients and no other direct dependency", () => {
    expect(Object.keys(MANIFEST.dependencies).sort()).toEqual(
      [...EARLIER_DEPENDENCIES, ...VULNERABILITY_CLIENTS, ...INTELLIGENCE_CLIENTS].sort(),
    );
    expect(Object.keys(MANIFEST.devDependencies ?? {}).sort()).toEqual([...DEV_DEPENDENCIES].sort());
  });

  it("pins every AWS SDK client, the new ones included, exactly to one version line", () => {
    for (const [name, version] of Object.entries(MANIFEST.dependencies)) {
      if (name.startsWith("@aws-sdk/client-")) expect(`${name}@${version}`).toBe(`${name}@${SDK_LINE}`);
    }
    // An exact version, never a range. Every production dependency, with no exception; every development dependency
    // but the one in PRERELEASE_OK, which the next test holds to its own form.
    const entries = [
      ...Object.entries(MANIFEST.dependencies),
      ...Object.entries(MANIFEST.devDependencies ?? {}).filter(([name]) => !PRERELEASE_OK.has(name)),
    ];
    for (const [name, version] of entries) expect(version, name).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it("allows a dated prerelease only to the native type checker, as a development dependency", () => {
    for (const name of PRERELEASE_OK) {
      expect(MANIFEST.dependencies[name], `${name} is a production dependency`).toBeUndefined();
      expect(MANIFEST.devDependencies?.[name], name).toMatch(/^\d+\.\d+\.\d+-dev\.\d{8}\.\d+$/);
    }
  });

  it("resolves each new client in the deployed lockfile at that line, as a production dependency", () => {
    const root = LOCK.packages[""] as unknown as { dependencies: Record<string, string> };
    for (const name of [...VULNERABILITY_CLIENTS, ...INTELLIGENCE_CLIENTS]) {
      expect(root.dependencies[name]).toBe(SDK_LINE);
      const entry = LOCK.packages[`node_modules/${name}`];
      expect(entry?.version).toBe(SDK_LINE);
      expect(entry?.dev).not.toBe(true);
      expect(ALLOW).toContain(`${name}@${SDK_LINE}`);
    }
  });

  it("holds both lockfiles to the allowlist", () => {
    const allow = new Set(ALLOW);
    const missing: string[] = [];
    for (const [file, lock] of [
      ["package-lock.json", LOCK],
      ["setup/package-lock.json", SETUP_LOCK],
    ] as const) {
      for (const name of installed(lock)) if (!allow.has(name)) missing.push(`${file}: ${name}`);
    }
    expect(missing).toEqual([]);
  });

  it("lists nothing neither lockfile installs, outside the declared non-npm tools", () => {
    const used = new Set([...installed(LOCK), ...installed(SETUP_LOCK)]);
    const stale = ALLOW.filter((entry) => !used.has(entry) && !NON_NPM.includes(nameOf(entry)));
    expect(stale).toEqual([]);
    expect(new Set(ALLOW).size).toBe(ALLOW.length);
  });
});
