import { readdirSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { AwsError } from "../awslite/http.js";
import {
  DEPLOY_POLICY_NAMES,
  FUSE_POLICY_NAMES,
  FuseDefaultChangedError,
  fuseDocumentText,
  fusePolicyArn,
  openWindow,
} from "../install/deploy-window.js";
import { iamReservation } from "../install/window-context.js";
import type { GateWindowPortDeps } from "./window-port.js";
import { gateWindowPort, windowPolicyScope } from "./window-port.js";

// The gate's deploy-window port over awslite: every IAM call names role/Wardensec-Deploy and nothing else, every page
// of its tags and attached policies is read (and a role that lists more than IAM holds is an error, never a short
// read), an untag goes in batches IAM takes, and a marked stack is read by name in its marker's Region: absent when
// CloudFormation says it does not exist or was deleted, and an error (unread) for any other failure.

const ACCOUNT = "111122223333";

class Fakes {
  readonly calls: string[] = [];
  tagPages: { key: string; value: string }[][] = [[]];
  /** The fuse policy's current default document, as GetPolicyVersion answers it (decoded by awslite). */
  fuseText = fuseDocumentText(0);
  policyPages: string[][] = [[]];
  inlinePages: string[][] = [[]];
  /** What DescribeStacks answers in each Region, by stack name: a status, or an error to throw. */
  stacks = new Map<string, string | Error>();
  /** What DescribeStackEvents answers first, by `<Region> <stack>`: the newest event's token, null for none, or an error. */
  events = new Map<string, string | null | Error>();

  deps(): GateWindowPortDeps {
    const written = { requestId: null };
    const page = <T>(pages: T[][], token: string | null) => {
      const n = token === null ? 0 : Number(token);
      return { items: pages[n] ?? [], next: n + 1 < pages.length ? String(n + 1) : null };
    };
    return {
      iam: {
        listRoleTags: (role, token) => {
          this.calls.push(`ListRoleTags ${role} ${token ?? "-"}`);
          return Promise.resolve(page(this.tagPages, token));
        },
        tagRole: (role, tags) => {
          this.calls.push(`TagRole ${role} ${tags.map((t) => `${t.key}=${t.value}`).join(",")}`);
          return Promise.resolve(written);
        },
        untagRole: (role, keys) => {
          this.calls.push(`UntagRole ${role} ${keys.length}`);
          return Promise.resolve(written);
        },
        listAttachedRolePolicies: (role, token) => {
          this.calls.push(`ListAttachedRolePolicies ${role} ${token ?? "-"}`);
          const p = page(this.policyPages, token);
          return Promise.resolve({ ...p, items: p.items.map((policyArn) => ({ policyArn, policyName: "n" })) });
        },
        listRolePolicies: (role, token) => {
          this.calls.push(`ListRolePolicies ${role} ${token ?? "-"}`);
          return Promise.resolve(page(this.inlinePages, token));
        },
        attachRolePolicy: (role, arn) => {
          this.calls.push(`AttachRolePolicy ${role} ${arn}`);
          return Promise.resolve(written);
        },
        detachRolePolicy: (role, arn) => {
          this.calls.push(`DetachRolePolicy ${role} ${arn}`);
          return Promise.resolve(written);
        },
        getPolicy: (arn) => {
          this.calls.push(`GetPolicy ${arn}`);
          return Promise.resolve({ defaultVersionId: "v1" } as Awaited<
            ReturnType<GateWindowPortDeps["iam"]["getPolicy"]>
          >);
        },
        getPolicyVersion: (arn) => {
          this.calls.push(`GetPolicyVersion ${arn}`);
          return Promise.resolve({
            versionId: "v1",
            isDefaultVersion: true,
            document: this.fuseText,
          } as Awaited<ReturnType<GateWindowPortDeps["iam"]["getPolicyVersion"]>>);
        },
      } as GateWindowPortDeps["iam"],
      lambda: {
        invoke: (fnName, _qualifier, payload) => {
          this.calls.push(`Invoke ${fnName}`);
          const req = payload as { mode: string; requiredDeadlineS: number };
          this.fuseText = fuseDocumentText(req.requiredDeadlineS);
          return Promise.resolve(
            JSON.stringify({ ok: true, deadline_s: req.requiredDeadlineS, version_id: "v1", drift: false }),
          );
        },
      },
      cfnIn: (region) =>
        ({
          describeStacks: (name: string | null) => {
            this.calls.push(`DescribeStacks ${region} ${name ?? "-"}`);
            const hit = this.stacks.get(`${region} ${name ?? ""}`);
            if (hit instanceof Error) return Promise.reject(hit);
            if (hit === undefined) return Promise.reject(cfnError("ValidationError"));
            return Promise.resolve({ items: [{ stackStatus: hit }], next: null });
          },
          describeStackEvents: (name: string, token: string | null) => {
            this.calls.push(`DescribeStackEvents ${region} ${name} ${token ?? "-"}`);
            const hit = this.events.get(`${region} ${name}`);
            if (hit instanceof Error) return Promise.reject(hit);
            const items = hit === undefined ? [] : [{ clientRequestToken: hit }, { clientRequestToken: "older" }];
            return Promise.resolve(token === null ? { items, next: "n2" } : { items: [], next: null });
          },
        }) as unknown as ReturnType<GateWindowPortDeps["cfnIn"]>,
      policyScope: "eks",
      partition: "aws-us-gov",
      account: ACCOUNT,
      now: () => 1,
      sleep: () => Promise.resolve(),
      random: (n) => new Uint8Array(n),
    };
  }
}

const cfnError = (code: string, kind: "client" | "denied" | "throttled" = "client", status = 400) =>
  new AwsError("cloudformation", "DescribeStacks", kind, status, code, null);

describe("the gate's deploy-window port", () => {
  it("derives the scope at every production constructor", () => {
    const files = readdirSync("src", { recursive: true, encoding: "utf8" })
      .filter((file) => file.endsWith(".ts") && !file.endsWith(".test.ts") && !file.includes("__fixtures__"))
      .map((file) => `src/${file}`);
    const program = ts.createProgram(files, { noEmit: true, module: ts.ModuleKind.NodeNext, skipLibCheck: true });
    const checker = program.getTypeChecker();
    const sites: string[] = [];
    const failures: string[] = [];
    const functionOrigin = (declaration: ts.Declaration | undefined) =>
      declaration && ts.isFunctionDeclaration(declaration) && declaration.name
        ? { name: declaration.name.text, source: declaration.getSourceFile().fileName }
        : null;
    const resolved = (call: ts.CallExpression) => {
      const direct = functionOrigin(checker.getResolvedSignature(call)?.declaration);
      if (direct) return direct;
      // An explicitly annotated alias can hide the original declaration from the call signature.
      let reference: ts.Expression = call.expression;
      const seen = new Set<ts.Symbol>();
      while (true) {
        const symbol = checker.getSymbolAtLocation(
          ts.isPropertyAccessExpression(reference) ? reference.name : reference,
        );
        if (!symbol || seen.has(symbol)) return null;
        seen.add(symbol);
        const declaration = (symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol)
          .valueDeclaration;
        const origin = functionOrigin(declaration);
        if (origin) return origin;
        if (
          !declaration ||
          (!ts.isVariableDeclaration(declaration) && !ts.isPropertyAssignment(declaration)) ||
          !declaration.initializer
        )
          return null;
        reference = declaration.initializer;
      }
    };
    const hostingProof = (value: ts.Expression | undefined): boolean => {
      if (!value) return false;
      const declaration = checker.getSymbolAtLocation(value)?.valueDeclaration;
      if (ts.isPropertyAccessExpression(value)) {
        return (
          value.name.text === "hosting" &&
          ts.isPropertyAccessExpression(value.expression) &&
          value.expression.name.text === "installedHosting" &&
          checker
            .getSymbolAtLocation(value.expression.name)
            ?.declarations?.some((entry) => entry.getSourceFile().fileName.endsWith("/gate/main.ts")) === true
        );
      }
      if (declaration && ts.isBindingElement(declaration) && ts.isVariableDeclaration(declaration.parent.parent)) {
        const installation = declaration.parent.parent.initializer;
        const read = installation && checker.getSymbolAtLocation(installation)?.valueDeclaration;
        return Boolean(
          read &&
            ts.isVariableDeclaration(read) &&
            read.initializer &&
            ts.isAwaitExpression(read.initializer) &&
            ts.isCallExpression(read.initializer.expression) &&
            resolved(read.initializer.expression)?.name === "readInstallationHosting" &&
            resolved(read.initializer.expression)?.source.endsWith("/applier/hosting.ts"),
        );
      }
      if (
        declaration &&
        ts.isVariableDeclaration(declaration) &&
        declaration.getSourceFile().fileName.endsWith("/gate/retire/wiring.ts")
      ) {
        const value = declaration.initializer;
        if (!value || !ts.isBinaryExpression(value) || value.operatorToken.kind !== ts.SyntaxKind.QuestionQuestionToken)
          return false;
        const configured = checker.getSymbolAtLocation(value.left)?.valueDeclaration;
        return (
          configured !== undefined &&
          ts.isVariableDeclaration(configured) &&
          configured.initializer?.getText() === "env[RETIRE_HOSTING]" &&
          value.right.getText() === '"eks"'
        );
      }
      return false;
    };
    for (const file of files) {
      const source = program.getSourceFile(file);
      if (!source) throw new Error(`Could not read ${file}`);
      const visit = (node: ts.Node) => {
        if (ts.isCallExpression(node)) {
          const target = resolved(node);
          const argument = node.arguments[0];
          const props = argument && ts.isObjectLiteralExpression(argument) ? argument.properties : [];
          const scope = props.find((entry) => entry.name?.getText(source) === "policyScope");
          const where = `${file}:${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}`;
          if (target?.name === "gateWindowPort" && target.source.endsWith("/gate/window-port.ts")) {
            sites.push(where);
            const scopeCall = scope && ts.isPropertyAssignment(scope) ? scope.initializer : undefined;
            if (
              !scopeCall ||
              !ts.isCallExpression(scopeCall) ||
              resolved(scopeCall)?.name !== "windowPolicyScope" ||
              !resolved(scopeCall)?.source.endsWith("/gate/window-port.ts") ||
              !hostingProof(scopeCall.arguments[0])
            )
              failures.push(where);
          }
          if (target?.name === "callerWindowPort" && target.source.endsWith("/install/deploy-window-caller.ts")) {
            sites.push(where);
            if (
              !argument ||
              !ts.isObjectLiteralExpression(argument) ||
              props.some((entry) => entry.name?.getText(source) === "installationHosting")
            )
              failures.push(where);
          }
          if (
            target?.name === "journalWindowPort" &&
            target.source.endsWith("/install/journal-window-port.ts") &&
            scope
          ) {
            sites.push(where);
            const origin = ts.isShorthandPropertyAssignment(scope)
              ? checker.getShorthandAssignmentValueSymbol(scope)?.valueDeclaration
              : undefined;
            if (
              file !== "src/setup/recover-window.ts" ||
              !origin ||
              !ts.isVariableDeclaration(origin) ||
              !origin.initializer?.getText(source).includes("await recoveryPolicies(")
            )
              failures.push(where);
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(source);
    }
    expect(sites.length).toBeGreaterThan(3);
    expect(failures).toEqual([]);
  }, 120_000);

  it.each(["eks", "ecs"] as const)("opens a %s window with the fuse and all six attachments", async (hosting) => {
    const fake = new Fakes();
    const tags = new Map<string, string>([["wardensec:hosting", hosting]]);
    const syncTags = () => {
      fake.tagPages = [[...tags.entries()].map(([key, value]) => ({ key, value }))];
    };
    syncTags();
    const attached: string[] = [];
    const deps = fake.deps();
    const tagRole = deps.iam.tagRole;
    deps.iam.tagRole = (role, added) => {
      for (const { key, value } of added) tags.set(key, value);
      syncTags();
      return tagRole(role, added);
    };
    const attach = deps.iam.attachRolePolicy;
    deps.iam.attachRolePolicy = (role, arn) => {
      attached.push(arn);
      fake.policyPages = [attached];
      return attach(role, arn);
    };
    const port = gateWindowPort({ ...deps, policyScope: windowPolicyScope(hosting) });
    expect((await openWindow(port, "gate")).ok).toBe(true);
    expect(attached).toEqual([
      `arn:aws-us-gov:iam::${ACCOUNT}:policy/${FUSE_POLICY_NAMES[hosting]}`,
      ...DEPLOY_POLICY_NAMES.map(
        (name) =>
          `arn:aws-us-gov:iam::${ACCOUNT}:policy/${hosting === "ecs" ? name.replace("Deploy-", "Deploy-Ecs-") : name}`,
      ),
    ]);
  });

  it("names every window policy in its own partition and account", () => {
    expect(gateWindowPort(new Fakes().deps()).policyArns).toEqual(
      DEPLOY_POLICY_NAMES.map((n) => `arn:aws-us-gov:iam::${ACCOUNT}:policy/${n}`),
    );
  });

  it("reads every page of the role's tags, and refuses a role that lists more pages than IAM holds", async () => {
    const f = new Fakes();
    f.tagPages = [[{ key: "a", value: "1" }], [{ key: "b", value: "2" }]];
    expect(await gateWindowPort(f.deps()).roleTags()).toEqual({ a: "1", b: "2" });
    expect(f.calls).toEqual(["ListRoleTags Wardensec-Deploy -", "ListRoleTags Wardensec-Deploy 1"]);
    const many = new Fakes();
    many.tagPages = Array.from({ length: 5 }, (_, i) => [{ key: `k${i}`, value: "v" }]);
    await expect(gateWindowPort(many.deps()).roleTags()).rejects.toThrow(/more tags than IAM holds/);
  });

  it("reads every page of the attached policies, and refuses a role that lists more than IAM allows", async () => {
    const f = new Fakes();
    f.policyPages = [["p1"], ["p2"]];
    expect(await gateWindowPort(f.deps()).attachedPolicies()).toEqual(["p1", "p2"]);
    const many = new Fakes();
    many.policyPages = Array.from({ length: 11 }, (_, i) => [`p${i}`]);
    await expect(gateWindowPort(many.deps()).attachedPolicies()).rejects.toThrow(/more attached policies/);
  });

  it("reads every page of the role's inline policy names, and refuses a role that lists more than one read holds", async () => {
    const f = new Fakes();
    f.inlinePages = [["a"], ["b"]];
    expect(await gateWindowPort(f.deps()).inlinePolicies()).toEqual(["a", "b"]);
    expect(f.calls).toEqual(["ListRolePolicies Wardensec-Deploy -", "ListRolePolicies Wardensec-Deploy 1"]);
    const many = new Fakes();
    many.inlinePages = Array.from({ length: 11 }, (_, i) => [`p${i}`]);
    await expect(gateWindowPort(many.deps()).inlinePolicies()).rejects.toThrow(/more inline policies/);
  });

  it("writes, removes, attaches and detaches on role/Wardensec-Deploy only, untagging at most 50 keys a call", async () => {
    const f = new Fakes();
    const port = gateWindowPort(f.deps());
    await port.tagRole({ "wardensec:window:gate:0000000000000001": "100" });
    await port.untagRole(Array.from({ length: 51 }, (_, i) => `wardensec:window:stack:${i}`));
    await port.attachPolicy(port.policyArns[0] as string);
    await port.detachPolicy(port.policyArns[0] as string);
    expect(f.calls).toEqual([
      "TagRole Wardensec-Deploy wardensec:window:gate:0000000000000001=100",
      "UntagRole Wardensec-Deploy 50",
      "UntagRole Wardensec-Deploy 1",
      `AttachRolePolicy Wardensec-Deploy ${port.policyArns[0]}`,
      `DetachRolePolicy Wardensec-Deploy ${port.policyArns[0]}`,
    ]);
  });

  it.each(["eks", "ecs"] as const)("refuses even a reserved Gate detach of the retained %s fuse", async (hosting) => {
    const f = new Fakes();
    const port = gateWindowPort({ ...f.deps(), roleGeneration: "2", policyScope: hosting });
    await expect(
      iamReservation.run(
        () => Promise.resolve(),
        () => port.detachPolicy(fusePolicyArn(port.policyArns, hosting)),
      ),
    ).rejects.toThrow("Only role-deleting removal can detach the serial deploy fuse.");
    expect(f.calls).toEqual([]);
  });

  it("reads a marked stack by name in its marker's Region: absent when it does not exist or was deleted", async () => {
    const f = new Fakes();
    f.stacks.set("ap-southeast-2 wardensec-defend-cluster-a", "UPDATE_IN_PROGRESS");
    f.stacks.set("eu-west-1 wardensec-edge", "DELETE_COMPLETE");
    f.stacks.set("eu-west-1 wardensec-gone", cfnError("ValidationError"));
    const port = gateWindowPort(f.deps());
    expect(await port.stackStatus({ region: "ap-southeast-2", stack: "wardensec-defend-cluster-a" })).toBe(
      "UPDATE_IN_PROGRESS",
    );
    expect(await port.stackStatus({ region: "eu-west-1", stack: "wardensec-edge" })).toBeNull();
    expect(await port.stackStatus({ region: "eu-west-1", stack: "wardensec-gone" })).toBeNull();
    expect(await port.stackStatus({ region: "eu-west-1", stack: "wardensec-none" })).toBeNull();
    expect(f.calls).toContain("DescribeStacks ap-southeast-2 wardensec-defend-cluster-a");
  });

  it("reads the operation a marked stack runs from the first page's newest event, in the marker's Region", async () => {
    const f = new Fakes();
    f.events.set("ap-southeast-2 wardensec-defend-cluster-a", "wardensec-0123456789abcdef");
    f.events.set("eu-west-1 wardensec-edge", null);
    f.events.set("eu-west-1 wardensec-gone", cfnError("ValidationError"));
    f.events.set("eu-west-1 wardensec-hub", cfnError("Throttling", "throttled"));
    const port = gateWindowPort(f.deps());
    expect(await port.stackOperation({ region: "ap-southeast-2", stack: "wardensec-defend-cluster-a" })).toBe(
      "wardensec-0123456789abcdef",
    );
    // One page, whatever lies behind it: the newest event is the first.
    expect(f.calls).toEqual(["DescribeStackEvents ap-southeast-2 wardensec-defend-cluster-a -"]);
    expect(await port.stackOperation({ region: "eu-west-1", stack: "wardensec-edge" })).toBeNull();
    expect(await port.stackOperation({ region: "eu-west-1", stack: "wardensec-gone" })).toBeNull();
    await expect(port.stackOperation({ region: "eu-west-1", stack: "wardensec-hub" })).rejects.toMatchObject({
      code: "Throttling",
    });
  });

  it("holds named stack markers on incomplete stack and event pages", async () => {
    const deps = new Fakes().deps();
    const ref = { region: "eu-west-1", stack: "wardensec-edge" };
    const port = gateWindowPort({
      ...deps,
      cfnIn: () => ({
        describeStacks: () => Promise.resolve({ items: [], next: "more" }),
        describeStackEvents: () => Promise.resolve({ items: [], next: "more" }),
      }),
    });
    await expect(port.stackStatus(ref)).rejects.toThrow("unread");
    await expect(port.stackOperation(ref)).rejects.toThrow("unread");
  });

  it("never reads a stack answer without its one stack as absence", async () => {
    const deps = new Fakes().deps();
    const cfn = { ...deps.cfnIn("eu-west-1"), describeStacks: () => Promise.resolve({ items: [], next: null }) };
    const port = gateWindowPort({ ...deps, cfnIn: () => cfn });
    await expect(port.stackStatus({ region: "eu-west-1", stack: "wardensec-edge" })).rejects.toThrow("unread");
  });

  it("leaves a marked stack it could not read unread: refused, throttled or failing is an error, never absent", async () => {
    for (const e of [
      cfnError("AccessDenied", "denied", 403),
      cfnError("Throttling", "throttled"),
      new Error("socket hang up"),
    ]) {
      const f = new Fakes();
      f.stacks.set("us-east-1 wardensec-hub-global", e);
      await expect(
        gateWindowPort(f.deps()).stackStatus({ region: "us-east-1", stack: "wardensec-hub-global" }),
      ).rejects.toBe(e);
    }
  });

  it("refuses a fuse document when the live default version changes between GetPolicy and GetPolicyVersion", async () => {
    const f = new Fakes();
    let reads = 0;
    const base = f.deps();
    const port = gateWindowPort({
      ...base,
      iam: {
        ...base.iam,
        getPolicy: () =>
          Promise.resolve({ defaultVersionId: ++reads === 1 ? "v1" : "v2" } as Awaited<
            ReturnType<GateWindowPortDeps["iam"]["getPolicy"]>
          >),
      },
    });
    await expect(port.fuse.document(`arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-Fuse`)).rejects.toBeInstanceOf(
      FuseDefaultChangedError,
    );
  });

  it("R2-L3: propagates reportFuseDrift through gateWindowPort and is wired in gate head, retire, and applier", async () => {
    const { readFileSync } = await import("node:fs");
    const { resolve } = await import("node:path");
    const f = new Fakes();
    const base = f.deps();
    const aboveS = 1_900_000_000 + 20 * 86_400;
    f.fuseText = fuseDocumentText(aboveS);
    const attached = new Set<string>();
    const tags = new Map<string, string>([["wardensec:hosting", "eks"]]);
    const drifts: unknown[] = [];
    const port = gateWindowPort({
      ...base,
      now: () => 1_900_000_000_000,
      sleep: () => Promise.resolve(),
      iam: {
        ...base.iam,
        listRoleTags: () =>
          Promise.resolve({ items: [...tags.entries()].map(([key, value]) => ({ key, value })), next: null }),
        tagRole: (_r, list) => {
          for (const t of list) tags.set(t.key, t.value);
          return Promise.resolve({ requestId: null });
        },
        listAttachedRolePolicies: () =>
          Promise.resolve({
            items: [...attached].map((policyArn) => ({ policyArn, policyName: policyArn.split("/").at(-1) ?? "" })),
            next: null,
          }),
        attachRolePolicy: (_r, arn) => {
          attached.add(arn);
          return Promise.resolve({ requestId: null });
        },
      },
      lambda: {
        invoke: (_fn, _q, payload) => {
          const req = payload as { requiredDeadlineS: number };
          f.fuseText = fuseDocumentText(req.requiredDeadlineS);
          return Promise.resolve(
            JSON.stringify({
              ok: true,
              deadline_s: req.requiredDeadlineS,
              version_id: "v1",
              drift: true,
              previous_deadline_s: aboveS,
            }),
          );
        },
      },
      reportFuseDrift: (notice) => drifts.push(notice),
    });
    const opened = await openWindow(port, "retire");
    expect(opened.ok).toBe(true);
    expect(drifts).toHaveLength(1);
    expect(drifts[0]).toMatchObject({ previousDeadlineS: aboveS });
    // Every production gateWindowPort caller wires reportFuseDrift (gate head, retire, applier).
    for (const rel of ["src/gate/head-wiring.ts", "src/gate/retire/wiring.ts", "src/applier/handler.ts"]) {
      const text = readFileSync(resolve(process.cwd(), rel), "utf8");
      expect(text, rel).toContain("reportFuseDrift");
    }
  });
});
