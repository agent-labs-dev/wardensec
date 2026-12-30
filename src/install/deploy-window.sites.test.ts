import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { SETUP_ACTIONS } from "../setup/actions.js";

// Every call that makes CloudFormation start a stack operation, wherever it is in src/, either runs inside the deploy
// window (src/install/deploy-window.ts) with the stack's marker written before it, or names a stack that cannot carry
// Wardensec-Deploy. A new call site fails this walk until it is placed in one of the two lists below; and setup's own
// door (the installer's caller) admits none of these verbs.
//
// Not openers, each for a stated reason: UpdateTerminationProtection and SetStackPolicy change a stack's settings, run
// no resource handler and use no service role; Describe*, Get* and List* are reads.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const VERBS = [
  "CreateChangeSet",
  "ExecuteChangeSet",
  "CreateStack",
  "UpdateStack",
  "DeleteStack",
  "ContinueUpdateRollback",
  "RollbackStack",
  "ImportStacksToStackSet",
] as const;
// An SDK call (`x.call("cloudformation", "<Verb>"`) or an awslite one (`client.call("<Verb>"`).
const CALL = new RegExp(`\\.call\\(\\s*(?:"cloudformation"\\s*,\\s*)?"(${VERBS.join("|")})"`, "g");
const WINDOW_IMPORT = /from "(?:\.\.?\/)+(?:install\/|(?:gate\/)?apply\/)?(?:deploy-window(?:-caller)?|window)\.js"/;

function sources(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) {
      if (name !== "__fixtures__") out.push(...sources(path));
    } else if (name.endsWith(".ts") && !name.endsWith(".test.ts")) out.push(path);
  }
  return out;
}

function callSites(): string[] {
  const out: string[] = [];
  for (const path of sources(join(ROOT, "src"))) {
    const file = relative(ROOT, path);
    const text = readFileSync(path, "utf8");
    for (const m of text.matchAll(CALL)) {
      const fileSite = `${file} ${m[1]}`;
      if (file !== "src/setup/network/administrator.ts") {
        out.push(fileSite);
        continue;
      }
      const tree = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
      const declaration = tree.statements.find((d) => d.getStart(tree) <= m.index && m.index < d.end);
      const name = declaration && ts.isFunctionDeclaration(declaration) ? declaration.name?.text : undefined;
      out.push(`${file}#${name ?? "unnamed"} ${m[1]}`);
    }
  }
  return [...new Set(out)].sort();
}

/**
 * Each call site that can reach a stack carrying Wardensec-Deploy: the file that opens its window, the call there
 * that writes the stack's marker (or, for a change set's creation, opens a lease), and the call there that leads to the
 * operation. The opener imports the window module and the first appears before the second.
 */
const WINDOWED: Readonly<Record<string, { opener: string; marker: string; operation: string }[]>> = {
  "src/gate/retire/aws.ts DeleteStack": [
    {
      opener: "src/gate/retire/wiring.ts",
      marker:
        'openWindow(win, "retire", {\n          region: regionOf(name),\n          stack: name,\n          token,\n          exact: { stackId: id, owner: scope.install },',
      operation: ".deleteStack(id, deployRole, token, confirmAttempt)",
    },
  ],
  "src/awslite/svc/cloudformation.ts CreateChangeSet": [
    {
      opener: "src/applier/handler.ts",
      marker: 'const lease = await openWindow(open.port, "gate");',
      operation: "cfn: applierStackPort(targetCfn)",
    },
  ],
  "src/awslite/svc/cloudformation.ts ContinueUpdateRollback": [
    {
      opener: "src/applier/continue-rollback.ts",
      marker: "const execution = await applyWindowOf(window, {",
      operation: "() => targetCfn.continueUpdateRollback(stackId, token, scope.role)",
    },
  ],
  "src/awslite/svc/cloudformation.ts ExecuteChangeSet": [
    {
      opener: "src/gate/apply/window.ts",
      marker: "await renewLease(w.port, lease, ref);",
      operation: "await cfn.execute(arn, ref.token);",
    },
  ],
  "src/install/uninstall-ports.ts DeleteStack": [
    { opener: "src/install/uninstall-ports.ts", marker: "inOperationWindow(", operation: "remove," },
  ],
  "src/setup/edge-door.ts CreateChangeSet": [
    { opener: "src/setup/edge-door.ts", marker: "inCreateWindow(d.window", operation: '"CreateChangeSet", input' },
  ],
  "src/setup/edge-door.ts ExecuteChangeSet": [
    { opener: "src/setup/edge-door.ts", marker: "inOperationWindow(", operation: '"ExecuteChangeSet",' },
  ],
  // doorStackOps's two writes run in the windows of their two callers: A18 through the act engine (one held lease
  // across create and execute, or two leases when a confirm sits between them), A06c's recovery.
  "src/setup/doors.ts CreateChangeSet": [
    { opener: "src/setup/execute.ts", marker: "inCreateWindow(", operation: "createPhase(deps.sleep)" },
    {
      opener: "src/setup/execute.ts",
      marker: "openHeldWindow(deps.stackOps.window)",
      operation: "deps.stackOps.createChangeSet(",
    },
    { opener: "src/setup/a06c.ts", marker: "inCreateWindow(", operation: "r.ops.createChangeSet(" },
  ],
  "src/setup/doors.ts ExecuteChangeSet": [
    { opener: "src/setup/execute.ts", marker: "inOperationWindow(deps.stackOps.window,", operation: "startExecute," },
    { opener: "src/setup/execute.ts", marker: ": held.operate(", operation: "startExecute," },
    { opener: "src/setup/a06c.ts", marker: "inOperationWindow(", operation: "r.ops.executeChangeSet(" },
  ],
  // The bootstrap tree's change sets: the gate's create (RoleARN Wardensec-Deploy) and the base's seal (RoleARN
  // Wardensec-Deploy) inside the window, and a stuck seal's rollback continued the same way.
  // Before genesis, the removal of a first create that failed: the empty stack, inside the apply's window.
  "src/gate/recover/aws.ts DeleteStack": [
    {
      opener: "src/gate/apply/window.ts",
      marker: "region: cfn.regionOf(stackName), stack: stackName, token: operationToken(w.port)",
      operation: "() => del(ref.token)",
    },
  ],
  "src/setup/bootstrap/deployment.ts CreateChangeSet": [
    {
      opener: "src/setup/execute.ts",
      marker: "inCreateWindow(deps.stackOps.window,",
      operation: "createPhase(deps.sleep)",
    },
    {
      opener: "src/setup/execute.ts",
      marker: "openHeldWindow(deps.stackOps.window)",
      operation: "deps.stackOps.createChangeSet(",
    },
  ],
  "src/setup/bootstrap/deployment.ts ExecuteChangeSet": [
    { opener: "src/setup/execute.ts", marker: "inOperationWindow(deps.stackOps.window,", operation: "startExecute," },
    { opener: "src/setup/execute.ts", marker: ": held.operate(", operation: "startExecute," },
  ],
  "src/setup/bootstrap/index.ts CreateChangeSet": [
    {
      opener: "src/setup/bootstrap/index.ts",
      marker: "inCreateWindow(deps.window, make,",
      operation: "making = await attempt()",
    },
    {
      opener: "src/setup/bootstrap/index.ts",
      marker: "inCreateWindow(deps.window, createUpdate,",
      operation: "await createUpdate()",
    },
  ],
  // A02's collision-safe submit. Under Wardensec-Deploy it is reached through the two bootstrap creates above, inside
  // their windows; the applier's and the administrator's own creates carry no RoleARN and need none.
  "src/setup/bootstrap/door.ts CreateChangeSet": [
    {
      opener: "src/setup/bootstrap/index.ts",
      marker: "inCreateWindow(deps.window, make,",
      operation: "making = await attempt()",
    },
    {
      opener: "src/setup/bootstrap/index.ts",
      marker: "inCreateWindow(deps.window, createUpdate,",
      operation: "await createUpdate()",
    },
  ],
  "src/setup/bootstrap/index.ts ExecuteChangeSet": [
    { opener: "src/setup/bootstrap/index.ts", marker: "inOperationWindow(", operation: "execute," },
    { opener: "src/setup/bootstrap/index.ts", marker: "inOperationWindow(", operation: "executeUpdate," },
  ],
  // Before genesis, base-update's move of the gate's code: its change set (RoleARN Wardensec-Deploy) and its execution.
  "src/setup/bootstrap/gate-code.ts CreateChangeSet": [
    { opener: "src/setup/bootstrap/gate-code.ts", marker: "inCreateWindow(deps.window,", operation: "make)" },
  ],
  "src/setup/bootstrap/gate-code.ts ExecuteChangeSet": [
    { opener: "src/setup/bootstrap/gate-code.ts", marker: "inOperationWindow(", operation: "execute," },
  ],
  "src/setup/bootstrap/index.ts ContinueUpdateRollback": [
    { opener: "src/setup/bootstrap/index.ts", marker: "inOperationWindow(", operation: "continued," },
  ],
  // This release's own release store or gate whose create failed, deleted before A02 creates it again.
  "src/setup/bootstrap/index.ts DeleteStack": [
    {
      opener: "src/setup/bootstrap/index.ts",
      marker: "async function deleteOwnFailed(",
      operation: "inOperationWindow(\n      deps.window,\n      { region: deps.region, stack, token, exact:",
    },
  ],
  // The removal of an install that stopped before genesis: the release store's update to Retiring, and each delete of
  // a stack that runs as Wardensec-Deploy, inside the administrator's window.
  "src/setup/uninstall/retire-release-store.ts CreateChangeSet": [
    {
      opener: "src/setup/uninstall/retire-release-store.ts",
      marker: "inCreateWindow(d.window, () => make())",
      operation: "make()",
    },
  ],
  "src/setup/uninstall/retire-release-store.ts ExecuteChangeSet": [
    {
      opener: "src/setup/uninstall/retire-release-store.ts",
      marker: "inOperationWindow(",
      operation: '"ExecuteChangeSet",',
    },
  ],
  "src/setup/uninstall/remove-stack.ts DeleteStack": [
    {
      opener: "src/setup/uninstall/remove-stack.ts",
      marker: "inOperationWindow(",
      operation: "start,",
    },
  ],
};

/** Call sites whose stack cannot carry Wardensec-Deploy, each with why. */
const NO_DEPLOY: Readonly<Record<string, string>> = {
  "src/setup/org/admin-door.ts CreateChangeSet":
    "wardensec-org only (door.ts orgAws), in the organization's management account, which is never the hub and holds no Wardensec-Deploy",
  "src/setup/org/admin-door.ts ExecuteChangeSet": "the same change set on wardensec-org",
  "src/setup/network/administrator.ts#createAdministratorNetwork CreateStack":
    "The administrator creates the reviewed network stack without RoleARN.",
  "src/setup/network/administrator.ts#removeAdministratorNetwork DeleteStack":
    "Reads the recorded stack ID and refuses any retained service role immediately before deletion.",
  "src/setup/bootstrap/base-update.ts CreateChangeSet":
    "wardensec-base and wardensec-base-deploy only, the administrator's own stacks with no service role; refused when either names one",
  "src/setup/bootstrap/base-update.ts ExecuteChangeSet": "the same change sets on the base and its deploy policies",
  "src/proof/drill/aws.ts DeleteStack":
    "wd-drill-<run> only, by the id its create returned (any other id is refused): the drill's own stack of decoys, made with the person's session and no service role",
};

describe("every stack operation's call site in src/", () => {
  const sites = callSites();

  it("is windowed or names a stack with no Wardensec-Deploy, and nothing else", () => {
    expect(sites.length).toBeGreaterThan(10);
    expect(sites).toEqual([...Object.keys(WINDOWED), ...Object.keys(NO_DEPLOY)].sort());
  });

  it("opens the window and writes the marker before the call that starts the operation", () => {
    for (const [site, openers] of Object.entries(WINDOWED)) {
      for (const o of openers) {
        const text = readFileSync(join(ROOT, o.opener), "utf8");
        expect(text, `${site}: ${o.opener} imports the window`).toMatch(WINDOW_IMPORT);
        const marker = text.indexOf(o.marker);
        const operation = text.indexOf(o.operation, marker);
        expect(marker, `${site}: ${o.opener} ${o.marker}`).toBeGreaterThan(-1);
        expect(operation, `${site}: ${o.opener} ${o.operation} after ${o.marker}`).toBeGreaterThan(marker);
      }
    }
  });

  it("the bootstrap tree opens the window for the release store's and the gate's creates and the store's updates, and the base runs under the administrator's own session", () => {
    // index.ts and the input check kept beside it.
    const text = ["index.ts", "param-refusal.ts"]
      .map((file) => readFileSync(join(ROOT, "src/setup/bootstrap", file), "utf8"))
      .join("\n");
    expect(text).toContain("const deploy = input.roleArn !== undefined;");
    expect(text).toMatch(
      /if \(!deploy\) return [^;]+;\s*return shared \? shared.create\(deps.window, make, a02ExecutionMs\(name\)\) : inCreateWindow\(deps.window, make, true\)/,
    );
    expect(text).toMatch(
      /shared\s*\? shared.execute\(\s*deps.window,\s*a02ExecutionMs\(name\),\s*\{ ...ref, exact: \{ owner, stackId \} \},\s*execute,/,
    );
    // An update with a role runs in the window; the store's seal and follow always name one, the deploy policies'
    // follow never does.
    expect(text).toMatch(
      /u.role !== undefined\s*\? shared\s*\? await shared.create\(deps.window, createUpdate, A02_STORE_UPDATE_ESTIMATE_MS\)\s*: await inCreateWindow\(deps.window, createUpdate, true\)/,
    );
    expect(text).toMatch(
      /shared\s*\? shared.execute\(\s*deps.window,\s*A02_STORE_UPDATE_ESTIMATE_MS,\s*ref,\s*executeUpdate,/,
    );
    expect(text).toContain("role: { arn: deployRole, only: SEAL_CHANGES },");
    expect(text).toContain("role: { arn: deployRole, only: STORE_FOLLOW_CHANGES, some: true },");
    // The base is refused a service role (paramRefusal), so nothing of it ever runs in a window.
    expect(text).toContain('"the base is created under the administrator\'s own session"');
  });

  it("is never reachable through the installer's caller: setup's door admits none of these verbs", () => {
    const door = new Set<string>(SETUP_ACTIONS.filter(([s]) => s === "cloudformation").map(([, a]) => a));
    expect(VERBS.filter((v) => door.has(v))).toEqual([]);
  });
});
