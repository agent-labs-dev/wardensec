import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { parseTemplate } from "../../tools/cfn.js";
import { pairingKey } from "../authority/genesis-pairing.js";
import { USAGE } from "../cli/args.js";
import { commandsFor } from "../cli/commands.js";
import { dispatch } from "../cli/dispatch.js";
import { MODE as DEPLOYED_MODE } from "../cli/mode.deployed.js";
import {
  DEPLOYED_ENTRY,
  SETUP_ENTRY,
  SETUP_FS_READ,
  SETUP_FS_WRITE,
  setupRunCommand,
  setupRunCommandNotes,
} from "../cli/mode.js";
import { AWS_SDK_CLIENTS, runtimeAwsCaller } from "../install/aws-call.js";
import { RESPONDER_ACTIONS } from "../install/checks/types.js";
import { UNINSTALL_ACTIONS } from "../install/uninstall-ports.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import {
  CLOUDFORMATION_STACK_WRITES,
  GATE_ACTIONS,
  MUTATING_ACTIONS,
  SETUP_ACTIONS,
  SETUP_DOOR,
  SETUP_READ_ACTIONS,
  STACK_MUTATING_ACTIONS,
  STOCK_MUTATING_ACTIONS,
} from "./actions.js";
import { setupAws } from "./aws.js";
import { APPLIER_CONCURRENCY_READ } from "./bootstrap/applier-reservation.js";
import { BOOTSTRAP_DEPLOYMENT_WRITES } from "./bootstrap/deployment.js";
import { BOOTSTRAP_ACTIONS, BOOTSTRAP_READ_ACTIONS } from "./bootstrap/door.js";
import { DEPLOYMENT_REVIEW_READ_ACTIONS } from "./deployment-review.js";
import { ADMIN_DOOR_ACTIONS } from "./doors.js";
import { MEMBER_REVIEW_READ_ACTIONS } from "./member-deployment.js";
import { MODE as SETUP_MODE } from "./mode.setup.js";
import { ORG_DOOR, ORG_READ_DOOR } from "./org/door.js";
import { STOPPED_ACTIONS } from "./uninstall/stopped.js";

// The mode boundary (setup). Deployed mode's inability to create is not one fact, it is six, and they are asserted here
// strongest-first — the capability that is not present, then the file that cannot be read, then the door that refuses,
// and only fourth the code path nobody calls. The one about Node's permission model lives in
// tools/setup-isolation.test.ts because it is a claim about Node and is proven by running Node.
//
// Every assertion here fails if the isolation is removed. That is the acceptance criterion for U2, and the reason
// this file exists rather than a paragraph in a document.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const SRC = join(ROOT, "src");
const DEPLOYED_ENTRIES = ["src/main.ts", "src/run/lifecycle.ts", "src/sink/server.ts", "src/console/command.ts"];
const SETUP_ENTRY_FILE = "src/setup/main.ts";

const rel = (path: string): string => relative(ROOT, path).replaceAll("\\", "/");
const IMAGE = "registry.local/wardensec@sha256:0000000000000000000000000000000000000000000000000000000000000000";

// Every form of import that creates an edge, INCLUDING the side-effect one. `import "./x.js";` names no binding and
// carries no `from`, so a pattern built around `from`, `import(` and `require(` misses it — and an entry point that
// reached the setup tree that way would stay out of `deployed.files`, leaving the offender filter below with an empty
// list and every assertion in this file passing on a boundary that had been breached.
const IMPORT_SPECIFIER = /(?:from\s*|import\s*\(\s*|require\(\s*|import\s+)["']([^"']+)["']/g;

// Every relative specifier, transitively, with the repository's .js suffixes rewritten back to .ts. Bare specifiers
// are collected separately: which SDK packages a tree can even name is part of what the boundary is about.
function closure(entries: readonly string[]): { files: Set<string>; packages: Set<string> } {
  const files = new Set<string>();
  const packages = new Set<string>();
  const pending = entries.map((e) => resolve(ROOT, e));
  while (pending.length > 0) {
    const file = pending.pop();
    if (file === undefined || files.has(file)) continue;
    files.add(file);
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch {
      continue;
    }
    for (const m of text.matchAll(IMPORT_SPECIFIER)) {
      const spec = m[1] ?? "";
      if (!spec.startsWith(".")) {
        if (!spec.startsWith("node:")) packages.add(spec);
        continue;
      }
      let target = resolve(dirname(file), spec);
      if (target.endsWith(".js")) target = `${target.slice(0, -3)}.ts`;
      if (existsSync(target)) pending.push(target);
      else if (existsSync(join(target, "index.ts"))) pending.push(join(target, "index.ts"));
      else throw new Error(`${rel(file)} imports ${spec}, which does not resolve to a source file`);
    }
  }
  return { files: new Set([...files].map(rel)), packages };
}

function sourcesUnder(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...sourcesUnder(path));
    else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts")) out.push(path);
  }
  return out;
}

const deployed = closure(DEPLOYED_ENTRIES);
const setup = closure([SETUP_ENTRY_FILE]);

// (a) IMPORT CLOSURE ------------------------------------------------------------------------------------------
describe("(a) the two trees do not reach each other", () => {
  it("reaches no file under src/setup from any deployed entry point", () => {
    const offenders = [...deployed.files].filter((f) => f.startsWith("src/setup/")).sort();
    expect(offenders).toEqual([]);
    // The walk is real: it found the tree it was pointed at.
    expect(deployed.files.size).toBeGreaterThan(100);
    expect(deployed.files.has("src/cli/mode.deployed.ts")).toBe(true);
  });

  // The walk itself, tested rather than trusted. Every assertion in this describe block is a filter over what the
  // walk found, so a walk that misses an edge reports no offenders and passes. A side-effect import is the edge with
  // no `from` in it, and it is the one an entry point would reach the setup tree by if it ever did.
  it("follows a side-effect import, which is the edge that carries no binding to look for", () => {
    const dir = makeTempDir("warden-closure-");
    writeFileSync(join(dir, "target.ts"), "export const reached = true;\n");
    writeFileSync(join(dir, "entry.ts"), 'import "./target.js";\n');
    const walked = closure([join(dir, "entry.ts")]);
    expect([...walked.files].filter((f) => f.endsWith("/target.ts"))).toHaveLength(1);
    expect(walked.files.size).toBe(2);
  });

  it("reaches no decision, signer or passkey code from the setup entry point", () => {
    const forbidden = [...setup.files].filter(
      (f) => f === "src/console/routes/decide.ts" || f.startsWith("src/signer/") || f === "src/policy/webauthn.ts",
    );
    // a passkey registered against a local console would be bound to rpId "localhost" and every decision signed with it
    // would be refused once the console moved. So setup mode records no decisions, and the way that is kept true is
    // that the code is not reachable rather than not called.
    expect(forbidden).toEqual([]);
    expect(setup.files.size).toBeGreaterThan(5);
  });

  it("reaches no module that reads a data file the setup tree does not carry", () => {
    // A real crash, in the real image, on an early end-to-end run: src/setup/journal.ts imported escHtml from the
    // dashboard, the dashboard imports layouts, layouts imports src/render/templates.ts — and that module reads
    // rules/templates/remediation.yaml AT MODULE LOAD. `npm run build:setup` is tsc alone, so the file is not beside
    // the setup tree, and the fallback path it then tries (/opt/src/...) is outside every --allow-fs-read the setup
    // entry is given: ERR_ACCESS_DENIED before `warden setup` printed a single line.
    //
    // The fix was to stop importing it (escHtml now lives in src/render/escape.ts, which reads nothing), and this is
    // what keeps it fixed. Each of these modules reads a file beside itself in dist/ and nowhere else.
    const eager = [...setup.files].filter(
      (f) => f === "src/render/dashboard.ts" || f === "src/render/layouts.ts" || f.startsWith("src/rules/"),
    );
    expect(eager).toEqual([]);
    // And the escaper the setup tree does use is still the same function the dashboard publishes.
    expect(setup.files.has("src/render/escape.ts")).toBe(true);
  });

  it("compiles in one mode constant per tree, and neither tree imports the other's", () => {
    expect(DEPLOYED_MODE).toBe("deployed");
    expect(SETUP_MODE).toBe("setup");
    expect(deployed.files.has("src/setup/mode.setup.ts")).toBe(false);
    expect(setup.files.has("src/cli/mode.deployed.ts")).toBe(false);
    expect(setup.files.has("src/setup/mode.setup.ts")).toBe(true);
  });

  it("names no CloudFormation SDK package anywhere the deployed tree can reach", () => {
    // The strongest form of "deployed mode cannot create": the client it would need is not a dependency of this
    // repository at all, so there is nothing to construct even if every other layer failed at once.
    expect([...deployed.packages]).not.toContain("@aws-sdk/client-cloudformation");
    const manifest = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
      dependencies: Record<string, string>;
    };
    expect(Object.keys(manifest.dependencies)).not.toContain("@aws-sdk/client-cloudformation");
    // And the mirror, which is what makes the line above a boundary rather than an oversight: the SETUP tree does carry
    // it, from its own manifest and its own lockfile, so the act engine works and the deployed tree still cannot
    // construct a client. Without this pair of assertions the honest way to read the one above is "nothing in this
    // repository can reach CloudFormation", which was true, and was the defect (U2).
    const setupManifest = JSON.parse(readFileSync(join(ROOT, "setup", "package.json"), "utf8")) as {
      dependencies: Record<string, string>;
    };
    expect(Object.keys(setupManifest.dependencies)).toContain("@aws-sdk/client-cloudformation");
    expect(readFileSync(join(ROOT, "setup", "package-lock.json"), "utf8")).toContain(
      "node_modules/@aws-sdk/client-cloudformation",
    );
  });

  it("keeps the setup tree out of the deployed build output", () => {
    // dist/ is what /app holds. tsconfig.json excludes src/setup so the file is not merely unreadable, it is absent.
    const tsconfig = readFileSync(join(ROOT, "tsconfig.json"), "utf8");
    expect(tsconfig).toContain('"src/setup/**"');
    const setupTsconfig = JSON.parse(
      readFileSync(join(ROOT, "tsconfig.setup.json"), "utf8").replace(/^\s*\/\/.*$/gm, ""),
    ) as { compilerOptions: { outDir: string }; include: string[] };
    expect(setupTsconfig.compilerOptions.outDir).toBe("setup-dist");
    expect(setupTsconfig.include).toEqual(["src/setup"]);
  });
});

// (b) VERB CLOSURE --------------------------------------------------------------------------------------------
describe("(b) what each tree's call sites may name", () => {
  const setupAllowed = new Set(SETUP_ACTIONS.map(([s, a]) => `${s}:${a}`));
  // The files whose calls go through another door's caller, each held to that door's own list instead: the
  // administrator's door and the bootstrap tree, under the account administrator's session, and the organisation's
  // door, under the management account administrator's session through the org tree's caller.
  const OWN_DOORS: Readonly<Record<string, readonly (readonly [string, string])[]>> = {
    "src/setup/doors.ts": ADMIN_DOOR_ACTIONS,
    "src/setup/bootstrap/deployment.ts": [["sts", "AssumeRole"], ...BOOTSTRAP_DEPLOYMENT_WRITES],
    // The stored review's reads run on the setup session, through SETUP_ACTIONS.
    "src/setup/deployment-review.ts": [
      ...DEPLOYMENT_REVIEW_READ_ACTIONS,
      ...SETUP_ACTIONS.filter(([s, a]) => s === "s3" && ["GetObject", "ListObjectsV2"].includes(a)),
    ],
    "src/setup/member-deployment.ts": MEMBER_REVIEW_READ_ACTIONS,
    "src/setup/artifact-retention.ts": [
      ["cloudformation", "DescribeStackSet"],
      ["s3", "ListObjectVersions"],
      ["s3", "DeleteObject"],
    ],
    "src/setup/bootstrap/pass-role.ts": BOOTSTRAP_READ_ACTIONS,
    "src/setup/bootstrap/index.ts": [...BOOTSTRAP_ACTIONS, ...BOOTSTRAP_READ_ACTIONS],
    // Parts of the bootstrap tree kept beside index.ts, under the same door.
    "src/setup/bootstrap/pool-protection.ts": [...BOOTSTRAP_ACTIONS, ...BOOTSTRAP_READ_ACTIONS],
    "src/setup/bootstrap/zone-ttl.ts": [...BOOTSTRAP_ACTIONS, ...BOOTSTRAP_READ_ACTIONS],
    "src/setup/bootstrap/deploy-pass.ts": [...BOOTSTRAP_ACTIONS, ...BOOTSTRAP_READ_ACTIONS],
    // the base's repair, through the same door as A02's base step.
    "src/setup/bootstrap/base-update.ts": [...BOOTSTRAP_ACTIONS, ...BOOTSTRAP_READ_ACTIONS],
    "src/setup/bootstrap/gate-code.ts": [...BOOTSTRAP_ACTIONS, ...BOOTSTRAP_READ_ACTIONS],
    // A02's collision-safe submit, inside the same administrator door.
    "src/setup/bootstrap/door.ts": [
      ...BOOTSTRAP_ACTIONS,
      ...BOOTSTRAP_READ_ACTIONS,
      ["cloudformation", "DeleteChangeSet"],
    ],
    // the removal of an install that stopped before genesis, under the uninstall's door and the store's one update.
    "src/setup/uninstall/stopped.ts": STOPPED_ACTIONS.filter(
      ([service, action]) =>
        service !== "cloudformation" || !["CreateChangeSet", "DescribeChangeSet", "ExecuteChangeSet"].includes(action),
    ),
    "src/setup/uninstall/retire-release-store.ts": [
      ["cloudformation", "CreateChangeSet"],
      ["cloudformation", "DescribeChangeSet"],
      ["cloudformation", "ExecuteChangeSet"],
    ],
    "src/setup/uninstall/stopped-read.ts": STOPPED_ACTIONS,
    "src/setup/uninstall/release-exit.ts": STOPPED_ACTIONS,
    "src/setup/window-closure.ts": BOOTSTRAP_READ_ACTIONS,
    "src/setup/bootstrap/applier-reservation.ts": APPLIER_CONCURRENCY_READ,
    "src/setup/uninstall/remove-stack.ts": STOPPED_ACTIONS,
    "src/setup/uninstall/console-certificate.ts": STOPPED_ACTIONS,
    "src/setup/uninstall/edge-load-balancer.ts": UNINSTALL_ACTIONS.filter(
      ([service, action]) =>
        (service === "cloudformation" && ["DescribeChangeSet", "GetTemplate", "DeleteChangeSet"].includes(action)) ||
        (service === "elasticloadbalancing" && action === "DescribeLoadBalancerAttributes") ||
        (service === "wafv2" && action === "GetWebACLForResource"),
    ),
    "src/setup/uninstall/edge-firewall.ts": UNINSTALL_ACTIONS.filter(
      ([s, a]) =>
        (s === "wafv2" && ["GetWebACL", "ListResourcesForWebACL"].includes(a)) ||
        (s === "elasticloadbalancing" && a === "DescribeLoadBalancers"),
    ),
    "src/setup/uninstall/leftovers.ts": STOPPED_ACTIONS,
    // A leftover user pool's deletion protection, turned off by the stopped removal before its delete.
    "src/setup/uninstall/leftover-pool.ts": STOPPED_ACTIONS.filter(
      ([service, action]) => service === "cognito-idp" && ["DescribeUserPool", "UpdateUserPool"].includes(action),
    ),
    "src/setup/org/admin-door.ts": ORG_DOOR,
    // The read-only org tree alone asks whether the organization has a resource policy.
    "src/setup/org/door.ts": ORG_READ_DOOR,
  };

  it("holds every AWS call site under src/setup to SETUP_ACTIONS, or its own door's list, with no computed action names", () => {
    const offenders: string[] = [];
    const pairs: string[] = [];
    for (const file of sourcesUnder(join(SRC, "setup"))) {
      const text = readFileSync(file, "utf8");
      // A call through the install's paging helpers names its pair the same way: callAllListed(aws, "svc", "Action", ...).
      const literal = [
        ...text.matchAll(/\baws\.call\(\s*"([a-z0-9-]+)"\s*,\s*"([A-Za-z0-9]+)"/g),
        ...text.matchAll(/\bcallAll(?:Pages|Listed)\(\s*[\w.]+\s*,\s*"([a-z0-9-]+)"\s*,\s*"([A-Za-z0-9]+)"/g),
      ];
      const sites = [...text.matchAll(/\baws\.call\(|\bcallAll(?:Pages|Listed)\(/g)].length;
      // The same counting trick the responder's test uses: a call whose pair is not a literal is itself a failure,
      // so a computed action name cannot slip past the allowlist reader.
      if (literal.length !== sites) offenders.push(`${rel(file)}: an aws.call without a literal (service, action)`);
      const own = OWN_DOORS[rel(file)];
      const allowed = own === undefined ? setupAllowed : new Set(own.map(([s, a]) => `${s}:${a}`));
      for (const [, service, action] of literal) {
        pairs.push(`${service}:${action}`);
        if (!allowed.has(`${service}:${action}`)) offenders.push(`${rel(file)}: ${service}:${action}`);
      }
    }
    expect(offenders).toEqual([]);
    expect(pairs).toContain("sts:GetCallerIdentity");
  });

  it("has no AWS call site at all in the deployed closure that could name a pair", () => {
    // The deployed image reaches AWS through the scanner's own clients, not through the pair-based door: there is
    // no aws.call( site in its import closure, so there is nothing to hold to a list.
    const offenders: string[] = [];
    for (const file of deployed.files) {
      const text = readFileSync(join(ROOT, file), "utf8");
      for (const m of [
        ...text.matchAll(/\baws\.call\(\s*"([a-z0-9-]+)"\s*,\s*"([A-Za-z0-9]+)"/g),
        ...text.matchAll(/\bcallAll(?:Pages|Listed)\(\s*[\w.]+\s*,\s*"([a-z0-9-]+)"\s*,\s*"([A-Za-z0-9]+)"/g),
      ]) {
        const pair = `${m[1]}:${m[2]}`;
        if (!RESPONDER_ACTIONS.some(([s, a]) => `${s}:${a}` === pair)) offenders.push(`${file}: ${pair}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  it("constructs no stack-mutating SDK command anywhere the deployed tree can reach", () => {
    // A fixed list of CloudFormation's stack and StackSet writes, not setup's own door: the check must not shrink when
    // the door does.
    const forbidden = CLOUDFORMATION_STACK_WRITES.map((a) => `${a}Command`);
    const offenders: string[] = [];
    for (const file of deployed.files) {
      const text = readFileSync(join(ROOT, file), "utf8");
      for (const name of forbidden) if (text.includes(name)) offenders.push(`${file}: ${name}`);
    }
    expect(offenders).toEqual([]);
  });

  it("is nine mutating pairs: termination protection, the five stocking verbs, the door's resend, the signing job and the authenticated confirmation, none the deployed door's", () => {
    // A widening is a visible change to this list, reviewed here, rather than a line added to an allowlist
    // somewhere that nothing compares against anything.
    //
    // No stack-changing verb is setup's: its acts reach every stack that runs as Wardensec-Deploy through the install
    // gate, and the bootstrap tree, the administrator's door and the uninstall make their writes through their own
    // callers. Termination protection is the one stack verb, which a change set cannot carry. The door's one write is
    // another: resending the first person's temporary password (`warden setup door reissue`), which no stack update
    // can do without deleting the user. So is the signing job: the verifier zip, signed with the
    // install's own profile after it hashed to the release's digest, which no stack update can do. The A17 readback
    // is not setup's the install service records it as the hub's A17Readback, which the gate then carries for
    // good, so it works where the organization guard binds. So is the keeper's authenticated confirmation
    // (wiring audit 2): sns:ConfirmSubscription with AuthenticateOnUnsubscribe, which subscribes no one and which no
    // stack can do, since only the mailed token proves the address (this test's subject narrowed with the door).
    expect(MUTATING_ACTIONS.map(([s, a]) => `${s}:${a}`)).toEqual([
      "s3:PutObject",
      "ecr:InitiateLayerUpload",
      "ecr:UploadLayerPart",
      "ecr:CompleteLayerUpload",
      "ecr:PutImage",
      "cognito-idp:AdminCreateUser",
      "cognito-idp:AdminSetUserPassword",
      "cognito-idp:AdminDeleteSoftwareToken",
      "signer:StartSigningJob",
      "sns:ConfirmSubscription",
    ]);
    expect(STACK_MUTATING_ACTIONS).toHaveLength(0);
    expect(STOCK_MUTATING_ACTIONS.every(([service]) => service === "s3" || service === "ecr")).toBe(true);
    const names = SETUP_ACTIONS.map(([s, a]) => `${s}:${a}`);
    // the gate's verb is in the door (SETUP_DOOR), and not in the SDK door: awslite signs it, one call site.
    for (const [s, a] of GATE_ACTIONS) expect(names).not.toContain(`${s}:${a}`);
    expect(SETUP_DOOR.map(([s, a]) => `${s}:${a}`)).toContain("lambda:InvokeFunction");
    const responder = new Set(RESPONDER_ACTIONS.map(([s, a]) => `${s}:${a}`));
    expect(MUTATING_ACTIONS.filter(([s, a]) => responder.has(`${s}:${a}`))).toEqual([]);
  });

  // Each mutating pair has the files it may be named in and no
  // others. The argument-level rules (IfNoneMatch, ChecksumSHA256, ExpectedBucketOwner, the two repositories) are
  // proven by the recording fakes in src/setup/stock.test.ts and src/setup/registry-protected-start.test.ts.
  it("names each mutating pair only from its own call sites", () => {
    const SITES: Record<string, readonly string[]> = {
      // Stocking, and the bootstrap tree's one put of the gate zip key.
      "s3:PutObject": ["src/setup/stock.ts", "src/setup/bootstrap/index.ts"],
      "ecr:InitiateLayerUpload": ["src/setup/registry.ts"],
      "ecr:UploadLayerPart": ["src/setup/registry.ts"],
      "ecr:CompleteLayerUpload": ["src/setup/registry.ts"],
      "ecr:PutImage": ["src/setup/registry.ts"],
      // the door's resend, from the reissue command alone.
      "cognito-idp:AdminCreateUser": ["src/setup/door.ts"],
      "cognito-idp:AdminSetUserPassword": ["src/setup/door.ts"],
      "cognito-idp:AdminDeleteSoftwareToken": ["src/setup/door.ts"],
      // the signing job, from the code-signing step alone.
      "signer:StartSigningJob": ["src/setup/code-signing.ts"],
      // the keeper's authenticated confirmation, from `defend confirm` alone.
      "sns:ConfirmSubscription": ["src/setup/defend.ts"],
    };
    expect(Object.keys(SITES).sort()).toEqual(MUTATING_ACTIONS.map(([s, a]) => `${s}:${a}`).sort());
    const offenders: string[] = [];
    for (const file of sourcesUnder(join(SRC, "setup"))) {
      const text = readFileSync(file, "utf8");
      for (const m of text.matchAll(/\baws\.call\(\s*"([a-z0-9-]+)"\s*,\s*"([A-Za-z0-9]+)"/g)) {
        const pair = `${m[1]}:${m[2]}`;
        const allowed = SITES[pair];
        if (allowed !== undefined && !allowed.includes(rel(file))) offenders.push(`${rel(file)}: ${pair}`);
      }
    }
    expect(offenders).toEqual([]);
  });

  it("puts only checksummed, owner-checked, add-only release objects, stock, code and index offers", () => {
    const text = readFileSync(join(SRC, "setup", "stock.ts"), "utf8");
    const sites = [...text.matchAll(/\baws\.call\(\s*"s3"\s*,\s*"PutObject"\s*,\s*(\{[^}]*\})/g)];
    expect(sites).toHaveLength(1);
    const literal = sites[0]?.[1] ?? "";
    for (const part of [
      'IfNoneMatch: "*"',
      "ChecksumSHA256: checksum",
      "ExpectedBucketOwner: deps.account",
      "Key: key,",
    ]) {
      expect(literal).toContain(part);
    }
    // An index renewal has its own content-addressed key because the original stock manifest is immutable.
    const keys = [...text.matchAll(/putAt\(deps, ([^,]+),/g)].map((m) => m[1]);
    expect(keys.sort()).toEqual([
      '`stock/index/${sha256(bytes).toString("hex")}.txt`',
      "codeRecordKey(release.release_sha256)",
      "pairingKey(instance",
      "releaseCodeKey(release.text.release",
      'releaseObjectKey(sha256(bytes).toString("hex"))',
      "stockKey(release.release_sha256)",
    ]);
    expect(text).toContain("putAt(deps, pairingKey(instance, commitment, file),");
    expect(text).toContain('file: "offer" | "draft" = "offer"');
    const commitment = "b".repeat(64);
    expect(pairingKey("abcdefgh", commitment, "offer")).toBe(`stock/setup-pairing/${commitment}.json`);
    expect(pairingKey("abcdefgh", commitment, "draft")).toBe(`stock/setup-pairing/${commitment}-draft.json`);
    expect(() => pairingKey("abcdefgh", "../other", "offer")).toThrow(RangeError);
    // And every ECR call names the caller's own registry.
    const registry = readFileSync(join(SRC, "setup", "registry.ts"), "utf8");
    const ecr = [...registry.matchAll(/\baws\.call\(\s*"ecr"\s*,\s*"[A-Za-z]+"\s*,\s*(\{[^}]*\})/g)];
    expect(ecr.length).toBeGreaterThanOrEqual(6);
    for (const m of ecr) expect(m[1]).toMatch(/registryId: deps\.account,\s*repositoryName: repo\b/);
  });

  it("holds the door beside the base template's installer policy (D-T1's note)", () => {
    // At launch setup runs under the operator's own session; the installer role is the narrower identity the gate's
    // design moves stocking to. So the relation is two inclusions, not equality, and the difference is named:
    //   every non-CloudFormation write setup holds, the installer role holds too;
    //   every action the installer role holds, setup's door holds, except the gate's verb and the reads the
    //   preflight brings with.
    const template = parseTemplate(readFileSync(join(ROOT, "infra/cloudformation/wardensec-base.yaml"), "utf8"));
    // The role's grant is the one managed policy it attaches: its boundary's own document.
    const resources = template.Resources as Record<
      string,
      { Properties: { PolicyDocument?: unknown; ManagedPolicyArns?: unknown[] } }
    >;
    expect(resources.InstallerRole?.Properties.ManagedPolicyArns).toEqual([{ Ref: "InstallerBoundary" }]);
    const doc = resources.InstallerBoundary?.Properties.PolicyDocument as
      | { Statement: Record<string, unknown>[] }
      | undefined;
    const statements = doc?.Statement ?? [];
    expect(statements.length).toBeGreaterThan(3);
    const installer = new Set(
      statements
        .filter((st) => st.Effect === "Allow")
        .flatMap((st) => (Array.isArray(st.Action) ? st.Action : [st.Action]) as string[]),
    );
    // IAM authorizes HeadObject as s3:GetObject and ListObjectsV2 as s3:ListBucket (the installer's ListBucket on the
    // authority bucket makes an absent position 0 read 404).
    // ListObjectVersions as s3:ListBucketVersions, and a GetObject that names a VersionId as s3:GetObjectVersion.
    const iam = (s: string, a: string) =>
      s === "s3" && a === "HeadObject"
        ? "s3:GetObject"
        : s === "s3" && a === "ListObjectsV2"
          ? "s3:ListBucket"
          : s === "s3" && a === "ListObjectVersions"
            ? "s3:ListBucketVersions"
            : `${s}:${a}`;
    const door = new Set(
      SETUP_DOOR.flatMap(([s, a]) =>
        s === "s3" && a === "GetObject" ? ["s3:GetObject", "s3:GetObjectVersion"] : [iam(s, a)],
      ),
    );
    expect(STOCK_MUTATING_ACTIONS.map(([s, a]) => iam(s, a)).filter((x) => !installer.has(x))).toEqual([]);
    const WAF_CHECKS_ON_GET_WEB_ACL_FOR_RESOURCE = [
      "cognito-idp:GetWebACLForResource",
      "elasticloadbalancing:GetLoadBalancerWebACL",
      // AWS also asks for the web ACL it returns (live: "no identity-based policy allows wafv2:GetWebACL").
      "wafv2:GetWebACL",
    ];
    // The signing job checks the release and signed buckets with the caller's access before it reads the zip; the setup
    // tree makes neither call itself, so neither is in the door.
    const SIGNER_BUCKET_CHECKS = ["s3:GetBucketVersioning", "s3:GetBucketLocation"];
    // The ECS checklist rows (R9, R11, R13 on ECS) read through setup's own awslite client (src/awslite/svc/ecs-ready.ts),
    // which signs its requests itself, not through the SDK caller this door guards; tools/installer-door.test.ts holds
    // each of its calls to the installer's grant.
    const ECS_READS_OUTSIDE_THE_SDK = [
      "ecs:DescribeClusters",
      "ecs:DescribeServices",
      "ecs:ListTasks",
      "ecs:DescribeTasks",
    ];
    expect(door.has("wafv2:GetWebACLForResource")).toBe(true);
    expect([...installer].filter((x) => !door.has(x)).sort()).toEqual(
      [...WAF_CHECKS_ON_GET_WEB_ACL_FOR_RESOURCE, ...SIGNER_BUCKET_CHECKS, ...ECS_READS_OUTSIDE_THE_SDK].sort(),
    );
  });

  it("reaches the bootstrap tree from nowhere outside it but its entry", () => {
    // The tree is reachable only from setup's own A02 (src/setup/a02.ts).
    const BOOTSTRAP_ENTRIES: readonly string[] = ["src/setup/a02.ts"];
    const importers: string[] = [];
    for (const file of sourcesUnder(SRC)) {
      const r = rel(file);
      if (r.startsWith("src/setup/bootstrap/")) continue;
      const text = readFileSync(file, "utf8");
      for (const m of text.matchAll(IMPORT_SPECIFIER)) {
        const spec = m[1] ?? "";
        if (spec.startsWith(".") && resolve(dirname(file), spec).includes(`${join("src", "setup", "bootstrap")}`)) {
          if (!BOOTSTRAP_ENTRIES.includes(r)) importers.push(r);
        }
      }
    }
    expect(importers).toEqual([]);
    expect(existsSync(join(SRC, "setup", "bootstrap", "index.ts"))).toBe(true);
  });

  it("reaches no model client and no sink from the setup entry point", () => {
    expect([...setup.files].filter((f) => f.startsWith("src/llm/") || f.startsWith("src/sink/"))).toEqual([]);
    expect([...setup.packages].filter((p) => /anthropic|openai|bedrock/i.test(p))).toEqual([]);
  });

  // the door's one write resends a temporary password and does nothing else: one call site, MessageAction RESEND as a
  // literal, so it can never create a user, suppress the mail or set a password.
  it("resends the door's temporary password and can do nothing else with AdminCreateUser", () => {
    const text = readFileSync(join(SRC, "setup", "door.ts"), "utf8");
    const sites = [...text.matchAll(/\baws\.call\(\s*"cognito-idp"\s*,\s*"AdminCreateUser"\s*,\s*(\{[^}]*\})/g)];
    expect(sites).toHaveLength(1);
    expect(sites[0]?.[1]).toContain('MessageAction: "RESEND"');
    expect(sites[0]?.[1]).not.toMatch(/TemporaryPassword|SUPPRESS|UserAttributes/);
  });

  // the keeper's confirmation is always authenticated: one call site, AuthenticateOnUnsubscribe "true" as a literal, on
  // the topic and token the caller confirms and nothing else.
  it("confirms a subscription only with AuthenticateOnUnsubscribe, from one call site", () => {
    const text = readFileSync(join(SRC, "setup", "defend.ts"), "utf8");
    const sites = [...text.matchAll(/\baws\.call\(\s*"sns"\s*,\s*"ConfirmSubscription"\s*,\s*(\{[^}]*\})/g)];
    expect(sites).toHaveLength(1);
    expect(sites[0]?.[1]).toContain('AuthenticateOnUnsubscribe: "true"');
    expect(sites[0]?.[1]).toMatch(/^\{ TopicArn: topicArn, Token: token, AuthenticateOnUnsubscribe: "true" \}$/);
  });

  // setup writes no tag at all. The readback is the install service's `readback` op, which records it through
  // the hub stack as Wardensec-Deploy, the one role Warden's organization guard lets tag a Warden role.
  it("tags no role: the A17 readback goes through the install service", () => {
    for (const file of sourcesUnder(join(SRC, "setup"))) {
      const text = readFileSync(file, "utf8");
      expect(/"TagRole"/.test(text), rel(file)).toBe(false);
    }
    expect(readFileSync(join(SRC, "setup", "gate-client.ts"), "utf8")).toContain(
      'ask(invoke, { op: "readback", ...r })',
    );
  });

  // Setup invokes only the live alias of a fixed installation function.
  it("invokes only the fixed gate live aliases, from one call site", () => {
    const sites: string[] = [];
    for (const file of sourcesUnder(join(SRC, "setup"))) {
      const text = readFileSync(file, "utf8");
      if (/\/2015-03-31\/functions\//.test(text) || /"Invoke"/.test(text)) sites.push(rel(file));
    }
    expect(sites).toEqual(["src/setup/gate-client.ts"]);
    const text = readFileSync(join(SRC, "setup", "gate-client.ts"), "utf8");
    expect(text).toContain('export const GATE_FUNCTION = "wardensec-gate";');
    expect(text).toContain('export const GATE_ALIAS = "live";');
    expect([...text.matchAll(/"Invoke",/g)]).toHaveLength(1);
    expect(text).toContain('query: [["Qualifier", GATE_ALIAS]]');
    // The one install service on ECS too: the client names no other function.
    expect(text).toContain("{ FunctionName: GATE_FUNCTION }");
    expect(text).not.toMatch(/ecs-?bootstrap/i);
  });

  it("grants setup mode no delete, no assume, no minting and no secret value", () => {
    const names = SETUP_ACTIONS.map(([s, a]) => `${s}:${a}`);
    expect(names.filter((n) => n.includes(":Delete"))).toEqual([]);
    for (const forbidden of [
      "sts:AssumeRole",
      "sts:GetSessionToken",
      "sts:GetFederationToken",
      "secretsmanager:GetSecretValue",
      "kms:Decrypt",
      "cloudformation:CancelUpdateStack",
      "cloudformation:ContinueUpdateRollback",
      "logs:FilterLogEvents",
      "lambda:InvokeFunction",
    ]) {
      expect(names).not.toContain(forbidden);
    }
    // Every read setup adds is a read; every read the checklist already makes is still there. Cognito spells its read
    // AdminGetUser — the Admin is about whose API it is, not about what it does. Stocking's read-backs are HeadObject,
    // BatchGetImage and BatchCheckLayerAvailability, which are reads by another spelling.
    expect(
      SETUP_READ_ACTIONS.filter(
        ([, a]) => !/^(Describe|List|Get|Lookup|Simulate|AdminGet|Head|BatchGet|BatchCheck)/.test(a),
      ),
    ).toEqual([]);
    expect(names).toContain("cloudtrail:LookupEvents");
    // and the union carries each pair once.
    expect(new Set(names).size).toBe(names.length);
  });
});

// (c) RUNTIME REFUSAL -----------------------------------------------------------------------------------------
describe("(c) the door refuses before it loads a client", () => {
  const asked = [
    ["cloudformation", "CreateChangeSet"],
    ["cloudformation", "ExecuteChangeSet"],
    ["cloudformation", "CreateStack"],
    ["cloudformation", "UpdateStack"],
    ["cloudformation", "DeleteStack"],
  ] as const;

  it("refuses every create verb asked of the deployed allowlist, without loading an SDK", async () => {
    const loader = vi.fn(() => Promise.reject(new Error("the SDK must not be loaded")));
    const aws = runtimeAwsCaller({
      region: "eu-central-1",
      allow: RESPONDER_ACTIONS,
      loader,
      sleep: () => Promise.resolve(),
    });
    for (const [service, action] of asked) {
      await expect(aws.call(service, action, {}, z.unknown())).rejects.toMatchObject({
        code: "ActionNotAllowed",
        service,
        action,
      });
    }
    expect(loader).not.toHaveBeenCalled();
  });

  it("refuses DeleteStack in setup mode too: Warden never deletes, in either mode", async () => {
    const loader = vi.fn(() => Promise.reject(new Error("the SDK must not be loaded")));
    const aws = setupAws({ region: "eu-central-1", loader });
    await expect(
      (aws as { call: (s: string, a: string, i: object, o: z.ZodType) => Promise<unknown> }).call(
        "cloudformation",
        "DeleteStack",
        {},
        z.unknown(),
      ),
    ).rejects.toMatchObject({ code: "ActionNotAllowed" });
    expect(loader).not.toHaveBeenCalled();
  });

  it("lets setup mode past the gate for the ten verbs it declares — the asymmetry is the allowlist, not a refusal", async () => {
    const loader = vi.fn(() => Promise.resolve({}));
    const aws = setupAws({ region: "eu-central-1", loader });
    for (const [service, action] of MUTATING_ACTIONS) {
      // Past the allowlist, so the failure is now the absent SDK package, not the pair.
      await expect(
        (aws as { call: (s: string, a: string, i: object, o: z.ZodType) => Promise<unknown> }).call(
          service,
          action,
          {},
          z.unknown(),
        ),
      ).rejects.toMatchObject({ code: "SdkUnavailable" });
    }
    expect(loader).toHaveBeenCalledTimes(MUTATING_ACTIONS.length);
  });
});

// (d) DISPATCH CLOSURE ----------------------------------------------------------------------------------------
describe("(d) `setup` typed at the deployed entry point", () => {
  const harness = () => {
    const out: string[] = [];
    const err: string[] = [];
    return {
      out,
      err,
      deps: { env: {}, stdout: (s: string) => void out.push(s), stderr: (s: string) => void err.push(s) },
    };
  };

  it("exits 64 and prints the entry point that does have it, importing nothing of the setup tree", async () => {
    vi.doMock("./main.js", () => {
      throw new Error("the deployed dispatch imported the setup entry point");
    });
    const h = harness();
    expect(await dispatch(["setup"], h.deps)).toBe(64);
    expect(await dispatch(["setup", "plan", "A11"], h.deps)).toBe(64);
    const text = h.err.join("");
    expect(text).toContain("unknown command setup");
    expect(text).toContain(SETUP_ENTRY);
    expect(text).toContain(DEPLOYED_ENTRY);
    expect(text).toContain("the read-only scanner");
    // And it says how setup is run: the launcher, on the operator's own machine. No image digest or docker line.
    expect(text).toContain("Run it on your own machine with your AWS session");
    expect(text).toContain("\n  warden setup");
    expect(text).toContain("https://wardensec.ai/install");
    expect(text).not.toContain("docker run");
    vi.doUnmock("./main.js");
  });

  it("says in USAGE how setup is run, with no docker line and no checkout hint", () => {
    expect(USAGE).toContain("Follow the signed setup instructions linked from https://wardensec.ai/install");
    expect(USAGE).not.toContain("npm run");
    expect(USAGE).not.toContain("<registry>");
  });

  it("has no setup in the command table, and cannot build one", () => {
    expect(Object.keys(commandsFor("deployed"))).not.toContain("setup");
    expect(() => commandsFor("setup")).toThrow(
      [
        `setup does not run from ${DEPLOYED_ENTRY}, the read-only scanner. It is a separate program, ${SETUP_ENTRY}.`,
        "Run it on your own machine with your AWS session (full steps: https://wardensec.ai/install):",
        "  warden setup",
      ].join("\n"),
    );
  });

  it("prints a run command whose permission flags are exactly the paths setup mode declares", () => {
    // The flags are the enforcement, so they are derived from one list rather than typed twice, and a path added to
    // that list without a reason shows up here.
    const command = setupRunCommand(IMAGE);
    for (const path of SETUP_FS_READ) expect(command).toContain(`--allow-fs-read=${path}`);
    for (const path of SETUP_FS_WRITE) expect(command).toContain(`--allow-fs-write=${path}`);
    expect(command).toContain(`${SETUP_ENTRY} setup`);
    expect(command).toContain('-v "$HOME/.aws:/home/nonroot/.aws:ro"');
    expect(command).toContain("--permission");
    // No write anywhere but /tmp, and no read of /app: the setup tree resolves its own node_modules.
    expect([...command.matchAll(/--allow-fs-write=(\S+)/g)].map((m) => m[1])).toEqual([...SETUP_FS_WRITE]);
    expect(command).not.toContain("--allow-fs-read=/app");
  });

  it("prints it in a form that survives PowerShell, and says which shell is which", () => {
    // One line, no backslashes, no newlines.
    const command = setupRunCommand(IMAGE);
    expect(command).not.toContain("\n");
    expect(command).not.toContain("\\");
    // $HOME, $PWD and a valueless -e are all read the same way by bash, zsh and PowerShell, which is why one line
    // can serve all three.
    expect(command).toContain('-v "$HOME/.aws:');
    expect(command).toContain('-v "$PWD/warden-journal:');
    expect(command).toMatch(/ -e AWS_PROFILE -e AWS_REGION /);
    // And it is said, rather than left for the reader to discover by pasting.
    const notes = setupRunCommandNotes().join("\n");
    expect(notes).toContain("bash");
    expect(notes).toContain("zsh");
    expect(notes).toContain("PowerShell");
    expect(notes).toContain("cmd.exe");
    expect(notes).toContain("%USERPROFILE%");
  });
});

// (f) THE TWO DEPENDENCY SETS ---------------------------------------------------------------------------------
// U2's other half, and the half the walk actually ran into: the boundary is not only which FILES a tree may read,
// it is which PACKAGES are on its resolution path at all. /app resolves package.json's production set; /opt/wardensec
// resolves setup/package.json's, installed in its own Dockerfile stage from its own lockfile. Node resolves a bare
// specifier upward from the importing file, so neither path is reachable from the other tree.
//
// The setup image serves setup and administrator removal; derive its dependency set from both doors. An action added to the door with
// no client added to the manifest fails here, at a gate, instead of at an operator's keyboard as SdkUnavailable —
// which is how `@aws-sdk/client-cloudformation` came to be in no dependency set at all while every act called it.
describe("(f) each tree's own dependency set", () => {
  const SETUP_MANIFEST = JSON.parse(readFileSync(join(ROOT, "setup", "package.json"), "utf8")) as {
    type: string;
    dependencies: Record<string, string>;
  };
  const SETUP_LOCK = JSON.parse(readFileSync(join(ROOT, "setup", "package-lock.json"), "utf8")) as {
    lockfileVersion: number;
    packages: Record<string, { version?: string; link?: boolean }>;
  };
  const ROOT_MANIFEST = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
    dependencies: Record<string, string>;
  };
  const DOCKERFILE = readFileSync(join(ROOT, "Dockerfile"), "utf8");

  // Packaging a removal reader does not add it to the installer session.
  const admitted = [
    ...new Set([...SETUP_ACTIONS, ...UNINSTALL_ACTIONS].map(([service]) => AWS_SDK_CLIENTS[service].pkg)),
  ].sort();
  const clientsIn = (names: readonly string[]): string[] =>
    names.filter((n) => n.startsWith("@aws-sdk/client-")).sort();

  it("ships one client per service admitted by setup or administrator removal, and no others", () => {
    expect(clientsIn(Object.keys(SETUP_MANIFEST.dependencies))).toEqual(admitted);
    // The derivation is real: it found services, not an empty list that would make the assertion vacuous.
    expect(admitted.length).toBeGreaterThan(10);
    expect(admitted).toContain("@aws-sdk/client-cloudformation");
    expect(SETUP_ACTIONS.some(([s]) => String(s) === "inspector2")).toBe(false);
    expect(UNINSTALL_ACTIONS.filter(([s]) => s === "inspector2")).toEqual([["inspector2", "GetSbomExport"]]);
  });

  it("resolves no AWS client the door cannot name, even transitively", () => {
    // A client pulled in as somebody else's dependency is still a client on the path, so the LOCKFILE is held to the
    // same list as the manifest. @aws-sdk/nested-clients is the SDK's own internal sso-oidc/sts bundle and is not a
    // client this repository can name a pair for.
    const installed = clientsIn(Object.keys(SETUP_LOCK.packages).map((p) => p.replace(/^.*node_modules\//, "")));
    expect([...new Set(installed)]).toEqual(admitted);
    expect(SETUP_LOCK.lockfileVersion).toBe(3);
  });

  it("keeps every client the door cannot name out of the deployed set too", () => {
    // The mirror of the assertion above, from the other side: the deployed manifest carries clients for the
    // scanner's own reads (kms, rds, guardduty, cloudwatch-logs and the rest) and the setup manifest carries none
    // of them, because setup mode has no pair that could reach one.
    const inSetup: readonly string[] = admitted;
    const deployedOnly = clientsIn(Object.keys(ROOT_MANIFEST.dependencies)).filter((p) => !inSetup.includes(p));
    expect(deployedOnly.length).toBeGreaterThan(0);
    expect(clientsIn(Object.keys(SETUP_MANIFEST.dependencies)).filter((p) => deployedOnly.includes(p))).toEqual([]);
  });

  it("holds both lockfiles to deps.allowlist, one reviewed list for the whole image", () => {
    const allow = new Set(
      readFileSync(join(ROOT, "deps.allowlist"), "utf8")
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line !== "" && !line.startsWith("#")),
    );
    const missing: string[] = [];
    for (const file of ["package-lock.json", join("setup", "package-lock.json")]) {
      const lock = JSON.parse(readFileSync(join(ROOT, file), "utf8")) as {
        packages: Record<string, { version?: string; link?: boolean }>;
      };
      for (const [path, entry] of Object.entries(lock.packages)) {
        if (path === "" || entry.link === true) continue;
        const name = `${path.replace(/^.*node_modules\//, "")}@${entry.version ?? ""}`;
        if (!allow.has(name)) missing.push(`${file}: ${name}`);
      }
    }
    expect(missing).toEqual([]);
  });

  it("is the set the image puts on /opt/wardensec, and the deployed set is not", () => {
    expect(DOCKERFILE).toContain("COPY --from=setup-deps /setup/node_modules /opt/wardensec/node_modules");
    expect(DOCKERFILE).not.toContain("COPY --from=prod-deps /app/node_modules /opt/wardensec/node_modules");
    // Setup has its own lockfile, no lifecycle scripts and no development dependencies.
    expect(DOCKERFILE).toContain("COPY setup/package.json setup/package-lock.json setup/.npmrc ./");
    expect(DOCKERFILE).toContain("npm ci --ignore-scripts --omit=dev");
    // And the manifest beside it is its own, so /opt/wardensec/setup/*.js is ESM by the nearest package.json.
    expect(DOCKERFILE).toContain(
      "COPY --from=setup-build /app/runtime-meta/setup/package.json /opt/wardensec/package.json",
    );
    expect(SETUP_MANIFEST.type).toBe("module");
  });

  it("pins both trees to the same versions of everything they share", () => {
    // Two manifests are two places to bump a version. Where the trees name the same package they must name the same
    // version, or the image ships one library twice and a defect fixed in one tree survives in the other.
    const disagreements = Object.entries(SETUP_MANIFEST.dependencies)
      .filter(([name]) => ROOT_MANIFEST.dependencies[name] !== undefined)
      .filter(([name, version]) => ROOT_MANIFEST.dependencies[name] !== version)
      .map(([name, version]) => `${name}: /app ${ROOT_MANIFEST.dependencies[name]} vs /opt/wardensec ${version}`);
    expect(disagreements).toEqual([]);
  });
});
