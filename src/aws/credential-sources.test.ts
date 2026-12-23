import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import {
  clusterOfArn,
  TOKEN_EXPIRY_SKEW_MS,
  TOKEN_UNKNOWN_EXPIRY_REUSE_MS,
  tokenSource,
} from "../install/kube/token.js";

// On embedded EKS the pods take the attested role's credentials from the Pod Identity agent, which EKS renews; a
// chained session lasts at most an hour. Nothing in the pods' code may hold a key pair past that.

const ROOTS = ["src/run", "src/console", "src/aws", "src/collectors", "src/lane", "src/install/kube", "src/cli"];

function runtimeFiles(): string[] {
  return ROOTS.flatMap((root) =>
    readdirSync(root, { recursive: true, withFileTypes: true })
      .filter((f) => f.isFile() && f.name.endsWith(".ts") && !f.name.endsWith(".test.ts"))
      .map((f) => join(f.parentPath, f.name))
      .filter((f) => !f.includes("__fixtures__") && !f.includes("/testing/")),
  ).sort();
}

describe("the AWS credentials of the scanner's and the console's pods", () => {
  it("builds no client in the pods' runtime or CLI from static credentials", () => {
    // Every client in the scanner's and the console's code takes a provider that renews (the SDK's chain or
    // a broker session) or resolves one copy per operation. A literal key pair, the SDK's static provider or a key
    // read from the environment would outlive the one-hour session.
    // The agents' model credentials: an invoke-only grant of fifteen minutes, carried as data, never a client's.
    const ALLOWED = new Set(["src/run/agents/ports.ts"]);
    const files = runtimeFiles();
    expect(files.length).toBeGreaterThan(100);
    const found = files.flatMap((file) =>
      readFileSync(file, "utf8")
        .split("\n")
        .flatMap((line, i) =>
          /fromStatic|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|credentials:\s*\{/.test(line) && !ALLOWED.has(file)
            ? [`${file}:${i + 1}`]
            : [],
        ),
    );
    expect(found).toEqual([]);
  });

  it("accounts for every credential closure in the pods' runtime and CLI, and refreshes long-lived loops", () => {
    // Awslite clients take a synchronous () => Credentials closure. Every closure in runtime/CLI code must either
    // resolve fresh per request/step or refresh inside its loop (liteBinding.ready, lane beforeCycle).
    const REVIEWED_CLOSURES = new Set([
      "src/aws/lite.ts",
      "src/cli/authority.ts",
      "src/cli/lane.ts",
      "src/cli/proof-live.ts",
      "src/console/checks.ts",
      "src/console/command.ts",
      "src/console/vulns-readers.ts",
      "src/run/agents/ports.ts",
      "src/run/defend-trail.ts",
      "src/run/footprint-step.ts",
      "src/run/lane-checks.ts",
      "src/run/s3-path-check.ts",
      "src/run/tick-build.ts",
      "src/run/tick-describe.ts",
    ]);
    const files = runtimeFiles();
    const withClosures = new Set<string>();
    const visit = (file: string, sf: ts.SourceFile, node: ts.Node) => {
      if (
        (ts.isPropertyAssignment(node) || ts.isVariableDeclaration(node)) &&
        ts.isIdentifier(node.name) &&
        node.name.text === "credentials" &&
        node.initializer !== undefined &&
        (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
      )
        withClosures.add(file);
      ts.forEachChild(node, (child) => visit(file, sf, child));
    };
    for (const file of files) {
      const sf = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
      visit(file, sf, sf);
    }
    expect([...withClosures].sort()).toEqual([...REVIEWED_CLOSURES].sort());
    // The live-event worker runs across hours: its hub and spoke credential closures refresh before every cycle.
    const lane = readFileSync("src/cli/lane.ts", "utf8");
    const beforeCycle = lane.slice(lane.indexOf("beforeCycle:"));
    expect(beforeCycle).toContain("creds = await provider()");
    expect(beforeCycle).toContain("refreshSpokes()");
  });

  it("bounds EKS bearer token caching by credential expiry and unknown-expiry safety across every caller", async () => {
    const callers = runtimeFiles().filter((file) => /\btokenSource\(/.test(readFileSync(file, "utf8")));
    expect(callers).toEqual(["src/cli/proof-estate.ts", "src/install/kube/token.ts", "src/run/k8s/eks.ts"]);
    // A 1-hour chained session with 9 minutes left must never have its bearer token reused past expiry minus skew.
    const cluster = clusterOfArn("arn:aws:eks:eu-west-1:111122223333:cluster/prod");
    let t = Date.parse("2026-10-20T08:00:00.000Z");
    let calls = 0;
    const firstExpiry = t + 9 * 60_000;
    const source = tokenSource(
      () => {
        calls++;
        return Promise.resolve({
          accessKeyId: `ASIAEXAMPLE0000000${calls}`,
          secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
          sessionToken: `token-${calls}`,
          expiration: new Date(calls === 1 ? firstExpiry : t + 60 * 60_000),
        });
      },
      cluster,
      () => new Date(t),
    );
    const first = await source();
    t = firstExpiry - TOKEN_EXPIRY_SKEW_MS;
    expect(await source()).not.toBe(first);
    expect(calls).toBe(2);
    // With no expiry carried, reuse stays strictly bounded well inside a 1-hour chained session's refresh margin.
    expect(TOKEN_UNKNOWN_EXPIRY_REUSE_MS).toBeLessThanOrEqual(60_000);
  });
});
