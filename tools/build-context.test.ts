import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ROOT } from "./capabilities.js";
import { isPublicSnapshot } from "./open-core-paths.js";

// The Dockerfile's test stage is the gate that runs the whole suite: ci.yml builds it as its
// test-stage job, so every src/ test lives or dies with that build.
// Those suites read the repository's own shape - the workflows, the PR template, README.md, docs/ and runbooks/ - and
// .dockerignore decides which of them the build stage's `COPY . .` can see. A pull request cannot catch a narrowing:
// its checks run on a full checkout, so the file is there, and the ENOENT appears only in the image build of a commit
// that already merged. This test is that missing check. It holds the exclusion set closed at history, build
// output, local state and secrets - the same set tools/no-estate-values.test.ts skips when it walks for tracked files
// - and asserts that nothing in it hides a path the suite reads. Excluding more is not a saving: the runtime stage
// copies dist/, node_modules/, package.json and models.lock by name, so nothing kept in the context is published.

const PATTERNS: readonly string[] = readFileSync(join(ROOT, ".dockerignore"), "utf8")
  .split("\n")
  .map((line) => line.trim())
  .filter((line) => line !== "" && !line.startsWith("#"));

const NOT_SOURCE: readonly string[] = [
  ".git",
  ".claude",
  "node_modules",
  // The setup tree's own dependency set is installed in its own stage from setup/package-lock.json, never carried in
  // from a developer's checkout. Docker matches a pattern segment against a path segment, so `node_modules` above
  // does not reach a nested one and this second line is the whole of what keeps it out.
  "setup/node_modules",
  "dist",
  // The two trees' compiled output, and local build output that can carry an operator's own estate values
  // (tools/no-estate-values.test.ts skips the same three).
  "setup-dist",
  "out",
  "coverage",
  ".warden-local",
  "*.log",
  ".env",
  ".env.*",
  ".DS_Store",
];

// Paths outside src/ and tools/ that the suites read or enumerate: tools/workflow-lint,
// tools/launch-url, tools/install-doc, tools/manifests, src/install/copy and src/install/links. A new read of a new
// repository path needs no entry here - the closed set above already keeps it in the context - but a path listed here
// must never fall out of one.
const READ_BY_THE_SUITE: readonly string[] = [
  ".github/workflows",
  "README.md",
  "data",
  "charts",
  "docs",
  "fixtures",
  "infra",
  "runbooks",
];

const SPECIAL = new Set([".", "+", "^", "$", "{", "}", "(", ")", "|", "[", "]", "\\", "/"]);

// Docker matches one pattern segment against one path segment with Go's filepath.Match, and a match on a leading run
// of segments excludes everything beneath it: `docs/*` drops every file under docs/, and `.github` drops the workflows.
function segmentMatches(pattern: string, segment: string): boolean {
  let source = "";
  for (const char of pattern) {
    if (char === "*") source += "[^/]*";
    else if (char === "?") source += "[^/]";
    else source += SPECIAL.has(char) ? `\\${char}` : char;
  }
  return new RegExp(`^${source}$`).test(segment);
}

function excludes(pattern: string, path: string): boolean {
  const parts = pattern.split("/").filter(Boolean);
  const segments = path.split("/").filter(Boolean);
  if (parts.length > segments.length) return false;
  return parts.every((part, i) => segmentMatches(part, segments[i] ?? ""));
}

describe("the image's build context", () => {
  it("excludes history, build output, local state and secrets, and nothing else", () => {
    expect(PATTERNS).toEqual(NOT_SOURCE);
  });

  it("carries no negation, because a negation is a whole tree dropped for one file kept", () => {
    expect(PATTERNS.filter((pattern) => pattern.startsWith("!"))).toEqual([]);
  });

  it("keeps every repository path the suite reads", () => {
    expect(READ_BY_THE_SUITE.filter((path) => PATTERNS.some((pattern) => excludes(pattern, path)))).toEqual([]);
  });

  // In the image this is the assertion that fires: the context decided what exists under /app. On a checkout it is
  // the cheap statement that the paths above are still the repository's own.
  it("is the context the suite actually runs against", () => {
    const missing = READ_BY_THE_SUITE.filter((path) => !existsSync(join(ROOT, path)));
    expect(missing).toEqual(isPublicSnapshot() ? [".github/workflows"] : []);
  });
});

// Tools the suite needs that are not npm packages: `ssh-keygen` and `dash`, for the shell half of the SSHSIG checks,
// and `openssl` and `git`, which the release ceremony hashes and reads history with. They are installed in the `deps`
// stage by exact Debian version, listed under `# tools` in deps.allowlist with a reason line each, and never reach the
// runtime image: the runtime stage starts from its own base and copies only the application's own paths.
const DOCKERFILE = readFileSync(join(ROOT, "Dockerfile"), "utf8");

function stages(text: string): Map<string, { from: string; body: string[] }> {
  const out = new Map<string, { from: string; body: string[] }>();
  let current: { from: string; body: string[] } | null = null;
  // Continuation lines belong to the instruction they continue.
  for (const line of text.replace(/\\\n/g, " ").split("\n")) {
    const from = /^FROM\s+(?:--platform=\S+\s+)?(\S+)\s+AS\s+(\S+)/i.exec(line);
    if (from) {
      current = { from: from[1] as string, body: [] };
      out.set(from[2] as string, current);
    } else if (current && line.trim() !== "" && !line.trim().startsWith("#")) {
      current.body.push(line.trim());
    }
  }
  return out;
}

function allowlistTools(): string[] {
  const lines = readFileSync(join(ROOT, "deps.allowlist"), "utf8")
    .split("\n")
    .map((line) => line.trim());
  const at = lines.indexOf("# tools");
  // The `# envtest` section that follows holds the local API server's binaries: not Debian packages, and never
  // installed by apt, so they are not part of this list.
  const end = lines.indexOf("# envtest");
  return at < 0
    ? []
    : lines.slice(at + 1, end > at ? end : undefined).filter((line) => line !== "" && !line.startsWith("#"));
}

describe("the tools the suite runs", () => {
  const all = stages(DOCKERFILE);

  it("are openssh-client, dash, openssl and git, each with a reason line, pinned by exact version", () => {
    expect(allowlistTools().map((entry) => entry.split("@")[0])).toEqual(["openssh-client", "dash", "openssl", "git"]);
    const lines = readFileSync(join(ROOT, "deps.allowlist"), "utf8").split("\n");
    for (const entry of allowlistTools()) {
      expect(entry).toMatch(/^[a-z0-9.+-]+@[0-9][A-Za-z0-9.+:~-]*$/);
      expect(lines[lines.indexOf(entry) - 1]?.startsWith("# ")).toBe(true);
    }
  });

  it("are installed in the deps stage at exactly the allowlisted versions, and nowhere else", () => {
    const installs = [...all.entries()].flatMap(([name, stage]) =>
      stage.body.filter((line) => /apt-get|apk |dpkg -i/.test(line)).map((line) => ({ name, line })),
    );
    expect(installs.map((install) => install.name)).toEqual(["deps"]);
    const pinned = [...(installs[0]?.line ?? "").matchAll(/\b([a-z0-9.+-]+)=(\S+)/g)].map((m) => `${m[1]}@${m[2]}`);
    expect(pinned).toEqual(allowlistTools());
  });

  it("prunes the audited dependency tree offline and shares only portable production packages", () => {
    const deps = all.get("deps")?.body.join("\n");
    expect(deps).toContain("&& sh /usr/local/lib/wardensec-build/audit-signatures.sh");
    const prod = all.get("prod-deps")?.body.join("\n");
    expect(prod).toContain("COPY --from=deps /app/node_modules ./node_modules");
    expect(prod).toContain("RUN --network=none npm prune --offline --ignore-scripts --omit=dev --no-audit");
    expect(prod).not.toMatch(/npm (ci|install)/);
    const lock = JSON.parse(readFileSync(join(ROOT, "package-lock.json"), "utf8"));
    for (const [path, { dev, ...pkg }] of Object.entries<Record<string, unknown>>(lock.packages)) {
      if (!path || dev) continue;
      for (const key of ["os", "cpu", "libc", "hasInstallScript"]) expect(pkg, path).not.toHaveProperty(key);
    }
  });

  it("boots both entry points in the runtime stage with deployed reads confined to /app", () => {
    const body = all.get("runtime")?.body ?? [];
    const runs = body.filter((line) => /^RUN\b/i.test(line));
    expect(runs).toEqual([
      'RUN ["/nodejs/bin/node", "/opt/wardensec/setup/main.js", "setup", "--help"]',
      'RUN ["/nodejs/bin/node", "--permission", "--allow-fs-read=/app", "--disallow-code-generation-from-strings", "/app/dist/main.js", "--help"]',
    ]);
    const smoke = body.findIndex((line) => /^RUN\b/i.test(line));
    const last = (needle: string) =>
      body
        .map((line, i) => (line.includes(needle) ? i : -1))
        .filter((i) => i >= 0)
        .pop();
    expect(smoke).toBeGreaterThan(last("/opt/wardensec/node_modules") ?? Number.POSITIVE_INFINITY);
    expect(smoke).toBeGreaterThan(last("/opt/wardensec/package.json") ?? Number.POSITIVE_INFINITY);
    expect(smoke).toBeGreaterThan(last("COPY") ?? Number.POSITIVE_INFINITY);
  });

  it("never reach the runtime image", () => {
    const runtime = all.get("runtime");
    expect(runtime?.from).toMatch(/^\$\{RUNTIME_IMAGE\}$/);
    // Nothing the runtime is built from inherits the deps stage's filesystem.
    for (const name of ["prod-deps", "setup-deps", "runtime"]) {
      expect(["deps", "build", "test", "setup-build"]).not.toContain(all.get(name)?.from);
    }
    const copies = (runtime?.body ?? []).filter((line) => line.startsWith("COPY"));
    const fromStages = [
      ...new Set(copies.map((line) => /--from=(\S+)/.exec(line)?.[1]).filter((s): s is string => Boolean(s))),
    ].sort();
    expect(fromStages).toEqual(["build", "prod-deps", "setup-build", "setup-deps"]);
    const headerCopies = /runtime \([^)]*\), which copies from ([^.]+)\./.exec(DOCKERFILE)?.[1] ?? "";
    const namedStages = headerCopies
      .split(/,|\band\b/)
      .map((s) => s.trim())
      .filter(Boolean)
      .sort();
    expect(namedStages).toEqual(fromStages);
    const sources = copies.map((line) => /^COPY\s+(?:--\S+\s+)*(\S+)\s+\S+$/.exec(line)?.[1] ?? line);
    expect(sources.filter((src) => !/^\/(app|setup)\//.test(src))).toEqual([]);
  });
});

// On ECS Fargate a task's /tmp is a volume, and one the image does not declare comes up root-owned: the nonroot user
// cannot write it, and every entry point writes there (the ECS start's pinned files first). Declared, it takes the base
// image's mode (1777). The chart's side, that every EKS pod mounts its own /tmp over it, is tools/check-manifests.test.ts.
describe("the runtime image's /tmp", () => {
  const body = stages(DOCKERFILE).get("runtime")?.body ?? [];

  it("is the image's one declared volume, declared as the nonroot user after every build step", () => {
    const volumes = body.filter((line) => /^VOLUME\b/i.test(line));
    expect(volumes).toEqual(['VOLUME ["/tmp"]']);
    const at = body.indexOf('VOLUME ["/tmp"]');
    // A RUN after VOLUME would lose what it wrote to /tmp; the user it runs as is the one the volume serves.
    expect(body.slice(at).filter((line) => line.startsWith("RUN"))).toEqual([]);
    expect(body.slice(0, at).filter((line) => line.startsWith("USER"))).toEqual(["USER 65532:65532"]);
  });
});
