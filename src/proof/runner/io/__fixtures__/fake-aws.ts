import { createHash } from "node:crypto";
import type { KubeObject } from "../../../cluster/rbac.js";
import type { CreateEventDataStoreInput } from "../../../lake.js";
import type { MemberPlan } from "../../../member.js";
import { RUN_SESSION_ROLE, type RunSessionInput, runSessionRoleArn, type Session } from "../../session.js";
import type {
  ClusterAt,
  ClusterPort,
  CreateStackInput,
  KubeAnswer,
  OneShotSchedule,
  RunnerPorts,
  ScheduleSeen,
  SessionPorts,
  StackInstanceSeen,
  StoreSeen,
} from "../ports.js";

// A fake AWS estate and its clusters for the arm and deploy actuators. Its STS answers only an assume of R1b with the
// run's source identity and the session policy the test expects, byte for byte; every other port is reachable only
// through a session that STS issued, so a call made with any other credentials fails the test. Every call is logged
// in order. Nothing here reaches a network.

export interface FakeOptions {
  readonly hub: string;
  readonly run: string;
  /** The exact session policy text the order renders (session.ts). */
  readonly policy: string;
}

export const sha = (b: string | Uint8Array): string => createHash("sha256").update(b).digest("hex");

const objKey = (o: KubeObject): string => `${o.kind}/${o.metadata.namespace ?? ""}/${o.metadata.name}`;

export class FakeAws implements RunnerPorts {
  readonly calls: string[] = [];
  readonly assumes: RunSessionInput[] = [];
  readonly schedules = new Map<string, OneShotSchedule>();
  /** Reads of a just-made schedule that still answer "not found" (Scheduler is eventually consistent). */
  scheduleLag = 0;
  readonly objects = new Map<string, Uint8Array>();
  /** When set, the bucket answers these bytes for the template instead of what was put. */
  tamper: Uint8Array | null = null;
  readonly stacks = new Map<string, { input: CreateStackInput; status: string }>();
  readonly physical = new Map<string, string>();
  readonly stackSets = new Map<string, { input: MemberPlan["createStackSet"]; auto: boolean }>();
  readonly instances = new Map<string, StackInstanceSeen[]>();
  readonly instanceCalls: NonNullable<MemberPlan["createStackInstances"]>[] = [];
  readonly stores = new Map<string, { input: CreateEventDataStoreInput; seen: StoreSeen }>();
  readonly entries = new Map<string, string[]>();
  readonly kube = new Map<string, KubeObject>();
  /** An object the cluster's admission refuses (by name). */
  refuse: string | null = null;
  readonly #issued = new WeakSet<object>();

  constructor(readonly o: FakeOptions) {}

  readonly sts = {
    assumeRole: (input: RunSessionInput) => {
      this.calls.push("sts.assumeRole");
      this.assumes.push(input);
      if (input.roleArn !== runSessionRoleArn(this.o.hub))
        return Promise.reject(new Error(`fake STS: assume of ${input.roleArn}`));
      if (input.sourceIdentity !== `wdr-${this.o.run}`)
        return Promise.reject(new Error("fake STS: not the run's source identity"));
      if (input.policy !== this.o.policy) return Promise.reject(new Error("fake STS: not the order's session policy"));
      const credentials = { accessKeyId: "ASIAFAKE", secretAccessKey: "fake", sessionToken: "fake" };
      this.#issued.add(credentials);
      return Promise.resolve({
        credentials,
        assumedRoleArn: `arn:aws:sts::${this.o.hub}:assumed-role/${RUN_SESSION_ROLE}/${input.roleSessionName}`,
        sourceIdentity: input.sourceIdentity,
      });
    },
  };

  as(s: Session): SessionPorts {
    if (!this.#issued.has(s.credentials)) throw new Error("fake: a port asked for with credentials STS never issued");
    if (!s.arn.startsWith(`arn:aws:sts::${this.o.hub}:assumed-role/${RUN_SESSION_ROLE}/wdr-${this.o.run}`))
      throw new Error("fake: a port asked for with a session that is not R1b for this run");
    const log = (c: string) => this.calls.push(c);
    return {
      schedules: {
        get: (name): Promise<ScheduleSeen | null> => {
          log("scheduler.get");
          const s = this.schedules.get(name);
          if (s === undefined) return Promise.resolve(null);
          if (this.scheduleLag > 0) {
            this.scheduleLag -= 1;
            return Promise.resolve(null);
          }
          return Promise.resolve({
            name: s.Name,
            state: s.State,
            scheduleExpression: s.ScheduleExpression,
            scheduleExpressionTimezone: s.ScheduleExpressionTimezone,
            endDate: s.EndDate ?? null,
            target: { arn: s.Target.Arn, roleArn: s.Target.RoleArn, input: s.Target.Input },
          });
        },
        create: (s) => {
          log("scheduler.create");
          if (this.schedules.has(s.Name)) return Promise.resolve("exists" as const);
          this.schedules.set(s.Name, s);
          return Promise.resolve("created" as const);
        },
      },
      objects: {
        get: (bucket, key) => {
          log("s3.get");
          const b = this.objects.get(`${bucket}/${key}`);
          return Promise.resolve(b === undefined ? null : (this.tamper ?? b));
        },
        put: (bucket, key, body) => {
          log("s3.put");
          this.objects.set(`${bucket}/${key}`, new TextEncoder().encode(body));
          return Promise.resolve();
        },
      },
      stacks: {
        status: (name) => {
          log("cfn.status");
          return Promise.resolve(this.stacks.get(name)?.status ?? null);
        },
        create: (input) => {
          log("cfn.createStack");
          this.stacks.set(input.StackName, { input, status: "CREATE_IN_PROGRESS" });
          return Promise.resolve();
        },
        physicalId: (account, stack, logical) => {
          log("cfn.physicalId");
          return Promise.resolve(this.physical.get(`${account} ${stack} ${logical}`) ?? null);
        },
      },
      stackSets: {
        describe: (name) => {
          log("cfn.describeStackSet");
          const s = this.stackSets.get(name);
          return Promise.resolve(s === undefined ? null : { autoDeployment: s.auto });
        },
        create: (input) => {
          log("cfn.createStackSet");
          const auto = (input.AutoDeployment as { Enabled: boolean }).Enabled;
          this.stackSets.set(input.StackSetName, { input, auto });
          return Promise.resolve();
        },
        instances: (name) => {
          log("cfn.listStackInstances");
          return Promise.resolve(this.instances.get(name) ?? []);
        },
        createInstances: (input) => {
          log("cfn.createStackInstances");
          this.instanceCalls.push(input);
          const regions = input.Regions;
          this.instances.set(
            input.StackSetName,
            input.DeploymentTargets.Accounts.flatMap((account) =>
              regions.map((region) => ({ account, region, status: "OUTDATED", detailed: "PENDING" })),
            ),
          );
          return Promise.resolve();
        },
      },
      lake: {
        find: (account, _region, name) => {
          log("lake.find");
          const s = this.stores.get(account);
          return Promise.resolve(s === undefined || s.input.Name !== name ? null : s.seen);
        },
        create: (account, _region, input) => {
          log("lake.create");
          this.stores.set(account, {
            input,
            seen: {
              arn: `arn:aws:cloudtrail:us-east-1:${account}:eventdatastore/${input.Name}`,
              status: "CREATED",
              terminationProtection: input.TerminationProtectionEnabled,
            },
          });
          return Promise.resolve();
        },
      },
      cluster: (at: ClusterAt): ClusterPort => {
        const c = `${at.account}/${at.region}/${at.cluster}`;
        return {
          hasAccessEntry: (principal) => {
            log("eks.hasAccessEntry");
            return Promise.resolve(this.entries.has(`${c} ${principal}`));
          },
          createAccessEntry: (principal, groups) => {
            log("eks.createAccessEntry");
            this.entries.set(`${c} ${principal}`, [...groups]);
            return Promise.resolve();
          },
          exists: (obj) => {
            log("kube.exists");
            return Promise.resolve(this.kube.has(`${c} ${objKey(obj)}`));
          },
          apply: (obj, dryRun): Promise<KubeAnswer> => {
            log(dryRun ? "kube.dryRun" : "kube.apply");
            if (this.refuse === obj.metadata.name)
              return Promise.resolve({ ok: false, why: "denied by the operator clamp" });
            if (!dryRun) this.kube.set(`${c} ${objKey(obj)}`, obj);
            return Promise.resolve({ ok: true });
          },
        };
      },
    };
  }

  /** AWS finishes everything in flight: stacks complete, instances succeed, stores start ingesting. */
  settle(o: { sg?: { account: string; stack: string; logical: string; id: string } } = {}): void {
    for (const s of this.stacks.values()) if (s.status === "CREATE_IN_PROGRESS") s.status = "CREATE_COMPLETE";
    for (const [k, list] of this.instances)
      this.instances.set(
        k,
        list.map((i) => (i.detailed === "PENDING" ? { ...i, status: "CURRENT", detailed: "SUCCEEDED" } : i)),
      );
    for (const s of this.stores.values()) if (s.seen.status === "CREATED") s.seen = { ...s.seen, status: "ENABLED" };
    if (o.sg !== undefined) this.physical.set(`${o.sg.account} ${o.sg.stack} ${o.sg.logical}`, o.sg.id);
  }

  /** Every write the estate saw, in order. */
  writes(): string[] {
    return this.calls.filter((c) => /create|put|apply$/i.test(c) && c !== "sts.assumeRole");
  }
}
