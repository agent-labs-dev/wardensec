import { z } from "zod";
import { AWS_SDK_CLIENTS, AwsCallError } from "../../../install/aws-call.js";
import { SdkError } from "../../__fixtures__/sdk.js";
import { CREDENTIALS_PKG } from "../../credentials.js";
import type { SetupDeps } from "../../dispatch.js";
import { goAccount } from "./go-account.js";

// Test only: the whole ECS walk of go-account.ts, with one place to make any AWS call fail the way AWS fails it.
// The product code is the real one. Only CloudFormation's answers after an operation are corrected to what AWS returns:
// an executed change set reads back as executed, and a deleted stack still answers by its ID.

export type Call = { door: string; service: string; action: string; input: Record<string, unknown>; region?: string };
export type Fault = (call: Call, next: () => Promise<unknown>) => unknown;

const servicePkg = new Map<string, string>(
  Object.entries(AWS_SDK_CLIENTS).map(([service, spec]) => [spec.pkg, service]),
);

export function rollbackWorld(dns: "elsewhere" | "route53-here" = "elsewhere", over: Record<string, unknown> = {}) {
  const h = goAccount(false, false, undefined, "ecs", [], { dns, protected: true, wholeWalk: true, ...over });
  const faults: Fault[] = [];
  const calls: Call[] = [];
  /** Change sets that were executed, by ID, with the status AWS shows afterwards. */
  const executed = new Map<string, "EXECUTE_COMPLETE" | "EXECUTE_FAILED">();
  /** Stacks deleted by hand, by ID. */
  const deleted = new Map<string, { name: string; role: string | null }>();
  const pass = (call: Call, next: () => Promise<unknown>): Promise<unknown> => {
    calls.push(call);
    const step = (i: number): Promise<unknown> => {
      const fault = faults[i];
      if (fault === undefined) return next();
      return Promise.resolve().then(() => fault(call, () => step(i + 1)));
    };
    return step(0);
  };
  const wrapLoader =
    (loader: (pkg: string) => Promise<unknown>, door: string) =>
    async (pkg: string): Promise<unknown> => {
      const mod = (await loader(pkg)) as Record<string, unknown>;
      const service = servicePkg.get(pkg);
      if (service === undefined) return mod;
      return new Proxy(mod, {
        get(target, name) {
          const value = target[name as string];
          if (typeof value !== "function" || !String(name).endsWith("Client")) return value;
          const Base = value as new (o?: { region?: string }) => { send(cmd: unknown): Promise<unknown> };
          return class {
            private readonly inner: InstanceType<typeof Base>;
            constructor(private readonly options: { region?: string } = {}) {
              this.inner = new Base(options);
            }
            send(cmd: { action: string; input: Record<string, unknown> }) {
              return pass(
                {
                  door,
                  service,
                  action: cmd.action,
                  input: cmd.input,
                  ...(this.options.region ? { region: this.options.region } : {}),
                },
                () => this.inner.send(cmd),
              );
            }
          };
        },
      });
    };
  for (const [door, aws] of [
    ["approved", h.estate.aws],
    ["source", h.approvedSource],
  ] as const) {
    const base = aws.call.bind(aws);
    aws.call = async (service, action, input, output) => {
      try {
        const raw = await pass({ door, service, action, input: { ...input } }, async () => {
          const answer = await base(service, action, input, z.unknown());
          if (service === "cloudformation" && action === "ExecuteChangeSet")
            executed.set(String(input.ChangeSetName), "EXECUTE_COMPLETE");
          return answer;
        });
        return output.parse(raw);
      } catch (e) {
        if (e instanceof SdkError)
          throw new AwsCallError(service, action, e.name, e.$metadata.httpStatusCode, e.message);
        throw e;
      }
    };
  }
  type Source = NonNullable<ReturnType<NonNullable<SetupDeps["bootstrapSource"]>>>;
  const truthful = (source: Source): Source => {
    const reads = source.deploymentReads;
    if (reads === undefined) return source;
    return {
      ...source,
      deploymentReads: (region) => {
        const r = reads(region);
        return {
          ...r,
          describeChangeSet: async (name, token, stackId) => {
            const answer = await r.describeChangeSet(name, token, stackId);
            const after = executed.get(answer.changeSetId);
            return after === undefined ? answer : { ...answer, executionStatus: after };
          },
          describeStacks: (name, token) => {
            const gone = typeof name === "string" ? deleted.get(name) : undefined;
            if (gone !== undefined)
              return Promise.resolve({
                next: null,
                items: [{ stackId: name, stackName: gone.name, stackStatus: "DELETE_COMPLETE", roleArn: gone.role }],
              } as never);
            return r.describeStacks(name, token);
          },
        };
      },
    };
  };
  const run = (opts: Parameters<typeof h.run>[0] = {}) =>
    h.run({
      ...opts,
      configure: (deps: SetupDeps) => {
        const next = opts.configure?.(deps) ?? deps;
        const door = opts.installer ? "installer" : "admin";
        const source = next.bootstrapSource;
        return {
          ...next,
          ...(next.loader === undefined ? {} : { loader: wrapLoader(next.loader, door) }),
          ...(source === undefined
            ? {}
            : {
                bootstrapSource: (...a: Parameters<NonNullable<SetupDeps["bootstrapSource"]>>) => {
                  const made = source(...a);
                  return made === null || made === undefined ? made : truthful(made);
                },
              }),
        };
      },
    });
  return { h, faults, calls, run, executed, deleted };
}

export type RollbackWorld = ReturnType<typeof rollbackWorld>;

/** Each run starts from a new sign-in of eight hours, as a person makes when they come back later. */
export const freshSignIn =
  (w: RollbackWorld) =>
  (deps: SetupDeps): SetupDeps => {
    const { loader } = deps;
    if (loader === undefined) return deps;
    return {
      ...deps,
      loader: (pkg) =>
        pkg === CREDENTIALS_PKG
          ? Promise.resolve({
              fromNodeProviderChain: () => () =>
                Promise.resolve({
                  accessKeyId: "ASIAEXAMPLE",
                  secretAccessKey: "fixture-example",
                  sessionToken: "fixture-session",
                  expiration: new Date(w.h.now() + 8 * 3_600_000),
                }),
            })
          : loader(pkg),
    };
  };

/**
 * The serial install setup makes (deploy role V2, one journal window for the whole walk), as serial-journey.test.ts sets
 * it up at the administrator handoff. Pass `serialDeployment: true` to the installer's runs with it.
 */
export function serialInstall(w: RollbackWorld) {
  const { h } = w;
  h.wrapRead("cloudformation:DescribeStacks", (read) => (input, region) => {
    const base = h.estate.stacks.get("wardensec-base");
    const gate = h.estate.stacks.get("wardensec-gate");
    const store = h.estate.stacks.get("wardensec-release");
    if (base && gate && store?.parameters.BootstrapPrincipalArn === "" && !base.parameters.DeployJournalVersion) {
      base.parameters.DeployJournalVersion = "j000001EXAMPLE";
      h.estate.stacks.set("wardensec-release-foundation", {
        status: "UPDATE_COMPLETE",
        parameters: { InstallId: "abcd2345", ReleaseCustodyStage: "stocked" },
        outputs: { ReleaseBucketName: store.outputs.ReleaseBucketName ?? "", DeployWindowProtocol: "3" },
      });
      base.outputs.DeployRoleArn = `${h.deployRole}V2`;
      for (const name of ["wardensec-applier", "wardensec-boundaries"]) {
        const owned = h.estate.stacks.get(name);
        if (owned) owned.parameters.DeployRoleSuffix = "V2";
      }
      for (const stack of [gate, store]) {
        stack.role = base.outputs.DeployRoleArn;
        stack.parameters.DeployRoleSuffix = "V2";
        stack.outputs.DeployWindowProtocol = "3";
      }
    }
    return read?.(input, region);
  });
}

export const stackOf = (input: Record<string, unknown>) => {
  const s = String(input.StackName ?? "");
  return s.startsWith("arn:") ? (s.split("/")[1] ?? "") : s;
};

/** Everything a customer reads on the screen in one run. */
export const screen = (r: { text: string; errors: string }) => `${r.text}\n${r.errors}`;

/** Every command line the screen prints, as printed. */
export const commands = (text: string) => [
  ...new Set(
    text.split("\n").flatMap((l) =>
      [
        ...l.matchAll(
          /(?:warden (?:--root-sha256=\S+ )?(?:setup|uninstall|refresh|door|edge|status)[^`\n]*|aws [a-z][^`\n]*)/g,
        ),
      ].map((m) =>
        m[0]
          .trim()
          .replace(/--root-sha256=\S+ /, "")
          .replace(/--plan-sha ([0-9a-f]{6})[0-9a-f]+/, "--plan-sha $1..."),
      ),
    ),
  ),
];

export type Kept = { id: string; type: string; physical: string };

/**
 * The next operation on `stack` ends the way CloudFormation ends a failed create or update. A failed create leaves the
 * stack with only what DeletionPolicy Retain keeps; a failed update puts the stack back to what it was.
 */
export function failStack(
  w: RollbackWorld,
  stack: string,
  status: string,
  cause: { id: string; type: string; reason: string },
  kept: readonly Kept[] = [],
  when: (n: number, input: Record<string, unknown>) => boolean = (n) => n === 1,
) {
  let n = 0;
  let sentAt: Date | null = null;
  w.faults.push(async (call, next) => {
    // DescribeStacks names the time of the last update, also when that update was put back.
    if (call.service === "cloudformation" && call.action === "DescribeStacks" && sentAt !== null) {
      const answer = (await next()) as { Stacks?: { StackName?: string }[] };
      const at = sentAt;
      return {
        ...answer,
        Stacks: answer.Stacks?.map((s) => (s.StackName === stack ? { ...s, LastUpdatedTime: at } : s)),
      };
    }
    if (
      call.service !== "cloudformation" ||
      call.action !== "ExecuteChangeSet" ||
      stackOf(call.input) !== stack ||
      call.door !== "approved"
    )
      return next();
    n += 1;
    if (stacksUpdate(w, stack)) sentAt = new Date(w.h.now());
    if (!when(n, call.input)) return next();
    const { stacks, events } = w.h.estate;
    const before = stacks.get(stack);
    const held = before === undefined ? undefined : { ...before, parameters: { ...before.parameters } };
    const answer = await next();
    const now = stacks.get(stack);
    if (now === undefined) return answer;
    w.executed.set(String(call.input.ChangeSetName), "EXECUTE_FAILED");
    const token =
      call.input.ClientRequestToken === undefined ? {} : { ClientRequestToken: String(call.input.ClientRequestToken) };
    const updating = status.startsWith("UPDATE");
    const own = (ResourceStatus: string) => ({
      LogicalResourceId: stack,
      ResourceType: "AWS::CloudFormation::Stack",
      ResourceStatus,
      ...token,
    });
    const log = events.get(stack) ?? [];
    log.pop();
    log.push(
      own(updating ? "UPDATE_IN_PROGRESS" : "CREATE_IN_PROGRESS"),
      {
        LogicalResourceId: cause.id,
        ResourceType: cause.type,
        ResourceStatus: "CREATE_FAILED",
        ResourceStatusReason: cause.reason,
        ...token,
      },
      own(updating ? "UPDATE_ROLLBACK_IN_PROGRESS" : "ROLLBACK_IN_PROGRESS"),
      ...kept.map((k) => ({
        LogicalResourceId: k.id,
        ResourceType: k.type,
        ResourceStatus: "DELETE_SKIPPED",
        ...token,
      })),
      own(status),
    );
    events.set(stack, log);
    if (updating && held !== undefined) {
      stacks.set(stack, { ...now, ...held, outputs: held.outputs, status });
    } else {
      stacks.set(stack, {
        ...now,
        status,
        outputs: undefined as unknown as Record<string, string>,
        resources: Object.fromEntries(
          kept.map((k) => [k.id, { type: k.type, physical: k.physical, status: "DELETE_SKIPPED" }]),
        ),
      });
    }
    return answer;
  });
}

/** Whether the stack exists already, so that the next execute on it is an update. */
const stacksUpdate = (w: RollbackWorld, stack: string) =>
  ["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(
    w.h.estate.stacks.get(stack)?.status ?? "",
  );

/** CloudFormation's events and resource lists, read from the simulated account on every door. */
export function realStackReads(w: RollbackWorld) {
  // After an update that AWS put back, each resource is CREATE_COMPLETE or UPDATE_COMPLETE again. Only the stack says
  // UPDATE_ROLLBACK_COMPLETE; the shared fixture repeats the stack's status on every resource.
  w.faults.push(async (call, next) => {
    if (call.service !== "cloudformation" || call.action !== "DescribeStackResources") return next();
    const answer = (await next()) as { StackResources?: { ResourceType?: string; ResourceStatus?: string }[] };
    return {
      ...answer,
      StackResources: answer.StackResources?.map((r) =>
        r.ResourceStatus === "UPDATE_ROLLBACK_COMPLETE" && r.ResourceType !== "AWS::CloudFormation::Stack"
          ? { ...r, ResourceStatus: "UPDATE_COMPLETE" }
          : r,
      ),
    };
  });
  w.faults.push((call, next) => {
    if (call.service !== "cloudformation" || call.door === "approved" || call.door === "source") return next();
    const name = stackOf(call.input);
    const held = w.h.estate.stacks.get(name);
    if (call.action === "DescribeStackEvents" && held !== undefined) {
      const at = Date.now() + 60_000;
      const list = w.h.estate.events.get(name) ?? [];
      const id = String(call.input.StackName).startsWith("arn:")
        ? String(call.input.StackName)
        : `arn:aws:cloudformation:eu-central-1:111122223333:stack/${name}/00000000-0000-0000-0000-000000000001`;
      return {
        StackEvents: list
          .map((e, i) => ({
            StackId: id,
            StackName: name,
            EventId: `${name}-${i}`,
            Timestamp: new Date(Math.max(at, w.h.now()) + i * 1000),
            ...(e.ResourceType === "AWS::CloudFormation::Stack" ? { PhysicalResourceId: id } : {}),
            ...e,
          }))
          .reverse(),
      };
    }
    if (
      call.action === "DescribeStackResources" &&
      held !== undefined &&
      ["ROLLBACK_COMPLETE", "ROLLBACK_FAILED"].includes(held.status)
    )
      return {
        StackResources: Object.entries(held.resources ?? {}).map(([LogicalResourceId, r]) => ({
          LogicalResourceId,
          ResourceType: r.type,
          PhysicalResourceId: r.physical,
          ResourceStatus: r.status,
        })),
      };
    return next();
  });
}

/**
 * `aws cloudformation delete-stack` by hand: the stack is gone by name, its change sets are gone with it, and it answers
 * DELETE_COMPLETE by its ID. A later stack of the same name gets an ID of its own.
 */
export function deleteByHand(w: RollbackWorld, stack: string) {
  const { stacks, events, changeSets, stackUuids, stackIdOf } = w.h.estate;
  const held = stacks.get(stack);
  if (held === undefined) return;
  w.deleted.set(stackIdOf(stack), { name: stack, role: held.role ?? null });
  stacks.delete(stack);
  events.delete(stack);
  for (const [id, set] of changeSets) if (set.stack === stack) changeSets.delete(id);
  stackUuids.set(stack, "00000000-0000-0000-0000-000000000002");
}
