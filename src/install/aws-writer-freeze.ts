import { z } from "zod";
import { readSbomReportState, SBOM_REPORT_STATE_KEY, sbomReportSettled } from "../advisories/sbom/report-state.js";
import { AwsError } from "../awslite/http.js";
import { isThrottled } from "../awslite/protocol.js";
import { restJsonClient, restPath } from "../awslite/restjson.js";
import { list, opt, req, str, struct } from "../awslite/shape.js";
import { clientOptions } from "../awslite/svc/service.js";
import { AttemptRefusal, type ExportReport, WRITER_CLASSES } from "../gate/retire/freeze-attempt.js";
import { AWS_RETRY, AwsCallError, type AwsCaller, callAllListed, callAllPages, isThrottleCode } from "./aws-call.js";
import { APPLIER_STACK, STACK_NAMES } from "./contract.js";
import { inProgress } from "./deploy-window.js";
import { FUSE_CLOCK_FUNCTION } from "./deploy-window-fuse.js";
import { freezeGateSchedule, type ScannerStop } from "./ecs-scanner-stop.js";
import { memberAuditNames } from "./regional-audit.js";
import {
  AwsWriterUnverified,
  changedStackResource,
  FunctionDrainChanged,
  type RemovalEvidence,
  RemovalWindowEnded,
  stackEvidence,
} from "./removal-evidence.js";
import { pollRemoval } from "./removal-reconcile.js";
import type { RemovalScope, RemovalTargets } from "./removal-target.js";
import { signedClientOf } from "./retained.js";
import { readRemovalStack, removalResources } from "./stack-removal.js";
import { WRITER_FREEZE_MS } from "./writer-freeze-limit.js";

const GATE_SCHEDULES = {
  SweepSchedule: { name: "wardensec-gate-sweep", group: "wardensec-gate", groupId: "SweepScheduleGroup" },
  BellSchedule: { name: "wardensec-gate-reconcile", group: "wardensec-gate-bell", groupId: "BellScheduleGroup" },
} as const;

// The hub decoy rule uses the default bus.
const TRAIL_RULES = new Set([
  "LaneInRule",
  "LaneReconInRule",
  "LaneEcrInRule",
  "LanePriorityInRule",
  "StackSetWatcherRule",
  "StackSetAdminRoleWatcherRule",
  "StackCallWatcherRule",
  "TrailRule",
  "IntakeRule",
  "OrderRule",
  "OrderWideRule",
  "ActedPageRule",
  "SpokeWatcherRule",
]);
const RETIRE_FUNCTIONS = new Set(["wardensec-gate-retire", "wardensec-gate-retire-kube"]);

const REPORT_MS = 15_000;
const VERSIONS = z.object({
  Versions: z.array(
    z.object({
      FunctionArn: z.string(),
      Version: z.string(),
      Timeout: z.number().int().positive(),
      RevisionId: z.string().min(1).optional(),
    }),
  ),
  NextMarker: z.string().optional(),
});
const RULE = struct({
  Arn: req(str()),
  Name: req(str()),
  State: req(str({ pattern: /^DISABLED$|^ENABLED(?:_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS)?$/ })),
});
const CONCURRENCY = z.object({ ReservedConcurrentExecutions: z.number().int().nonnegative() });

export { AwsWriterUnverified } from "./removal-evidence.js";

export async function freezeAwsWriters(
  x: ScannerStop & { readonly renewAttempt?: (check: () => void) => Promise<void> },
  scope: RemovalScope,
  targets: RemovalTargets,
  evidence: Pick<RemovalEvidence, "stacks">,
  otherWorkloads: (deadline: number, controls: ScannerStop) => Promise<void>,
  stopWorkloadSchedules?: (controls: ScannerStop) => Promise<void>,
  inventory = {
    caller: (_name: string): AwsCaller => x.admin,
    stack: (
      name: string,
      id?: string,
    ): Promise<{
      StackId: string;
      StackStatus?: string;
      Parameters?: readonly { ParameterKey?: string; ParameterValue?: string }[];
    } | null> => readRemovalStack(x.admin, scope, name, id),
  },
  resumedStack?: (name: string, id: string, status: "DELETE_IN_PROGRESS" | "DELETE_COMPLETE") => Promise<boolean>,
  observeOnly = false,
  stopped?: {
    readonly preview?: (writers: readonly string[]) => void;
    readonly waitForDrain?: true;
    /** The original approval stays fixed while earlier stacks disappear from the live inventory. */
    readonly fenceTargets?: RemovalTargets;
  },
): Promise<void> {
  let deadline = x.now() + WRITER_FREEZE_MS;
  const rules: { name: string; region: string; bus: string }[] = [];
  const functions: { name: string; arn: string; region: string; stack: string; id: string; logical: string }[] = [];
  const alarms: { name: string; arn: string; region: string }[] = [];
  const schedules: { name: string; group: string }[] = [];
  const workloads: string[] = [];
  const standing: [string, string][] = [];
  const absent: string[] = [];
  const members = async (name: string, id: string) => {
    const { StackResourceSummaries: rows = [] } = await removalResources(inventory.caller(name), scope, id);
    const approved = evidence.stacks[name];
    if (!approved) throw new AwsWriterUnverified(name);
    const live = await stackEvidence(() =>
      Promise.resolve({
        items: rows.map((r) => ({
          logicalId: r.LogicalResourceId,
          resourceType: r.ResourceType,
          physicalId: r.PhysicalResourceId ?? null,
        })),
        next: null,
      }),
    );
    const changed = changedStackResource(approved, live);
    if (changed !== undefined)
      throw new AwsWriterUnverified(
        name,
        `${name} was kept. Resource ${changed} changed since approval. A fresh uninstall approval is needed.`,
      );
    return rows.filter((r) => r.ResourceStatus !== "DELETE_COMPLETE");
  };
  let sbom: { bucket: string; enabled: boolean; delegated: string; checker?: string } | undefined;
  let exportReport: ExportReport = { state: "none" };
  const settledSbom = async (beforeCheck?: () => void): Promise<boolean> => {
    if (!sbom) return true;
    const opts = { region: scope.region };
    try {
      const got = await x.admin.call(
        "s3",
        "GetObject",
        {
          Bucket: sbom.bucket,
          Key: SBOM_REPORT_STATE_KEY,
          ExpectedBucketOwner: scope.account,
        },
        z.object({
          ContentLength: z.number().int().nonnegative().max(4096),
          Metadata: z.record(z.string(), z.string()).optional(),
          Body: z.custom<{ transformToByteArray(): Promise<Uint8Array> }>(),
        }),
        opts,
      );
      if (sbom.delegated) {
        const report = readSbomReportState(await got.Body.transformToByteArray());
        if (report.state !== "started") return false;
        // Only the hub's export role can write this object or assume its peer in the
        // Inspector account. Older exporters ignore client context, so never invoke
        // one unless the report itself advertises support for status checks.
        const meta = got.Metadata;
        if (meta?.["sbom-admin"] !== sbom.delegated) throw new AwsWriterUnverified("the SBOM export");
        const status = meta["sbom-status"];
        if (status !== undefined) {
          if (meta["sbom-report"] !== report.reportId || !sbomReportSettled(status))
            throw new AwsWriterUnverified("the SBOM export");
          exportReport = { state: "settled", reportId: report.reportId, status };
          return true;
        }
        if (!beforeCheck || !sbom.checker) return false;
        const creds = await x.credentials();
        const client = restJsonClient(
          clientOptions("lambda", {
            region: scope.region,
            credentials: () => creds,
            transport: x.transport,
          }),
        );
        beforeCheck();
        const reply = await client.call(
          "Invoke",
          {
            method: "POST",
            path: restPath("/2015-03-31/functions/{FunctionName}/invocations", { FunctionName: sbom.checker }),
            headers: {
              "x-amz-client-context": Buffer.from(JSON.stringify({ custom: { check: "sbom" } })).toString("base64"),
            },
            body: {},
          },
          struct({ outcome: req(str()) }),
          { maxResponseBytes: 4096 },
        );
        if (reply.headers["x-amz-function-error"] !== undefined || reply.value.outcome !== "checked")
          throw new AwsWriterUnverified("the SBOM export");
        return settledSbom();
      }
      const report = readSbomReportState(await got.Body.transformToByteArray());
      // A retryable submission without an id is not proof that Inspector has stopped writing.
      if (report.state !== "started") return false;
      const status = await x.admin.call(
        "inspector2",
        "GetSbomExport",
        { reportId: report.reportId },
        z.object({ reportId: z.literal(report.reportId), status: z.string() }),
        opts,
      );
      if (!sbomReportSettled(status.status)) return false;
      exportReport = { state: "settled", reportId: report.reportId, status: status.status };
      return true;
    } catch (error) {
      if (
        error instanceof RemovalWindowEnded ||
        error instanceof AttemptRefusal ||
        error instanceof AwsWriterUnverified
      )
        throw error;
      if (
        error instanceof AwsCallError &&
        error.service === "s3" &&
        error.action === "GetObject" &&
        error.code === "NoSuchKey" &&
        error.httpStatus === 404
      ) {
        exportReport = { state: "none" };
        return !sbom.enabled;
      }
      throw new AwsWriterUnverified("the SBOM export");
    }
  };
  let writer = "the approved stacks";
  let timedOut = false;
  let polling = false;
  // The bounded wait for running functions has said when it ends, so it is not repeated every 15 seconds.
  let draining = false;
  let watchdog: ReturnType<typeof setTimeout> | undefined;
  let armWatchdog: () => void;
  const run = async () => {
    try {
      if (!observeOnly && !stopped?.preview) {
        if (!x.beforeWrite) throw new AwsWriterUnverified("the signed removal");
        x.beforeWrite();
      }
      for (const [name, id] of Object.entries(targets)) {
        writer = name;
        const read = () => inventory.stack(name);
        const initial = await read();
        const active = (stack: typeof initial) =>
          stack !== null &&
          stack.StackId === id &&
          stack.StackStatus !== "DELETE_IN_PROGRESS" &&
          inProgress(stack.StackStatus ?? "");
        const current =
          !observeOnly && !stopped?.preview && active(initial)
            ? await pollRemoval({
                now: x.now,
                sleep: x.sleep,
                waitMs: Math.max(0, deadline - x.now()),
                intervalMs: 5000,
                observe: async () => {
                  const stack = await read();
                  return timedOut || !active(stack) ? stack : undefined;
                },
              })
            : initial;
        if (timedOut || current === undefined) throw new AwsWriterUnverified(name);
        if (current === null) {
          if (id !== null) {
            const original = await inventory.stack(name, id);
            if (original?.StackStatus !== "DELETE_COMPLETE" || !(await resumedStack?.(name, id, "DELETE_COMPLETE")))
              throw new AwsWriterUnverified(name);
          }
          absent.push(name);
          continue;
        }
        if (id === null || current.StackId !== id) throw new AwsWriterUnverified(name);
        if (name === STACK_NAMES.hub) {
          const regional = memberAuditNames(
            current.Parameters?.find((p) => p.ParameterKey === "RegionalAuditRegions")?.ParameterValue,
          );
          const unbound = regional.find((stack) => !Object.hasOwn(targets, stack));
          if (unbound) throw new AwsWriterUnverified(unbound);
        }
        // A resumed delete cannot be frozen again while its resources are disappearing.
        if (current.StackStatus === "DELETE_IN_PROGRESS" && (await resumedStack?.(name, id, "DELETE_IN_PROGRESS")))
          continue;
        if (inProgress(current.StackStatus ?? "")) throw new AwsWriterUnverified(name);
        standing.push([name, id]);
        const region = id.split(":")[3] ?? scope.region;
        const resources = await members(name, id);
        if (name === STACK_NAMES.hub) {
          const bucket = resources.find(
            (r) => r.LogicalResourceId === "AdvisoriesBucket" && r.ResourceType === "AWS::S3::Bucket",
          )?.PhysicalResourceId;
          const enabled =
            current.Parameters?.some((p) => p.ParameterKey === "SbomExport" && p.ParameterValue === "yes") ?? false;
          const admins = current.Parameters?.filter((p) => p.ParameterKey === "SbomAdminAccount") ?? [];
          const account = admins.length === 0 ? "" : admins[0]?.ParameterValue;
          if (admins.length > 1 || account === undefined || (account && !/^[0-9]{12}$/.test(account)))
            throw new AwsWriterUnverified("the SBOM export");
          const delegated = account === scope.account ? "" : account;
          if (bucket) sbom = { bucket, enabled, delegated };
          else if (enabled) throw new AwsWriterUnverified("the SBOM export");
          if (sbom?.delegated && enabled) {
            const arn = `arn:${scope.partition}:lambda:${scope.region}:${scope.account}:function:wardensec-sbom`;
            const fn = resources.find(
              (r) => r.LogicalResourceId === "SbomFunction" && r.ResourceType === "AWS::Lambda::Function",
            );
            if (fn?.PhysicalResourceId === "wardensec-sbom" || fn?.PhysicalResourceId === arn) sbom.checker = arn;
          }
        }
        for (const row of resources) {
          const physical = row.PhysicalResourceId ?? "";
          switch (row.ResourceType) {
            case "AWS::Lambda::Function": {
              const prefix = `arn:${scope.partition}:lambda:${region}:${scope.account}:function:`;
              const fn = physical.startsWith(prefix) ? physical.slice(prefix.length) : physical;
              if (!/^wardensec-[a-z0-9-]{1,54}$/.test(fn)) throw new AwsWriterUnverified(row.LogicalResourceId);
              // Signed retirement still needs the bounded fuse clock to open stack deletion windows after the drain.
              if (
                !stopped &&
                name === APPLIER_STACK &&
                row.LogicalResourceId === "FuseClockFunction" &&
                fn === FUSE_CLOCK_FUNCTION
              )
                break;
              if (name !== STACK_NAMES.gate || !RETIRE_FUNCTIONS.has(fn))
                functions.push({ name: fn, arn: prefix + fn, region, stack: name, id, logical: row.LogicalResourceId });
              break;
            }
            case "AWS::Events::Rule": {
              const bus = TRAIL_RULES.has(row.LogicalResourceId) ? "wardensec-trail" : "default";
              const prefix = `arn:${scope.partition}:events:${region}:${scope.account}:rule/${bus === "default" ? "" : `${bus}/`}`;
              // CloudFormation names a rule on a custom bus "<bus>|<name>".
              const barred = `${bus}|`;
              const rule = physical.startsWith(prefix)
                ? physical.slice(prefix.length)
                : bus !== "default" && physical.startsWith(barred)
                  ? physical.slice(barred.length)
                  : physical;
              if (!/^wardensec-[a-z0-9-]{1,54}$/.test(rule)) throw new AwsWriterUnverified(row.LogicalResourceId);
              rules.push({ name: rule, region, bus });
              break;
            }
            case "AWS::Scheduler::Schedule": {
              if (name === STACK_NAMES.runtime && row.LogicalResourceId === "ScannerSchedule") {
                workloads.push(physical);
                break;
              }
              const schedule = GATE_SCHEDULES[row.LogicalResourceId as keyof typeof GATE_SCHEDULES];
              const prefix = `arn:${scope.partition}:scheduler:${region}:${scope.account}:`;
              if (
                name !== STACK_NAMES.gate ||
                !schedule ||
                ![schedule.name, `${prefix}schedule/${schedule.group}/${schedule.name}`].includes(physical) ||
                !resources.some(
                  (r) =>
                    r.LogicalResourceId === schedule.groupId &&
                    r.ResourceType === "AWS::Scheduler::ScheduleGroup" &&
                    [schedule.group, `${prefix}schedule-group/${schedule.group}`].includes(r.PhysicalResourceId ?? ""),
                )
              )
                throw new AwsWriterUnverified(row.LogicalResourceId);
              schedules.push(schedule);
              break;
            }
            case "AWS::CloudWatch::Alarm":
            case "AWS::CloudWatch::CompositeAlarm": {
              const prefix = `arn:${scope.partition}:cloudwatch:${region}:${scope.account}:alarm:`;
              const alarm = physical.startsWith(prefix) ? physical.slice(prefix.length) : physical;
              if (!/^[A-Za-z0-9._-]{1,255}$/.test(alarm)) throw new AwsWriterUnverified(row.LogicalResourceId);
              alarms.push({ name: alarm, arn: prefix + alarm, region });
              break;
            }
            case "AWS::ECS::Service":
              if (name === STACK_NAMES.runtime) workloads.push(physical);
              break;
            case "AWS::CloudFormation::Stack":
            case "AWS::CloudFormation::StackSet":
              throw new AwsWriterUnverified(row.LogicalResourceId);
          }
        }
      }

      if (stopped?.preview) {
        stopped.preview([
          ...schedules.map(({ group, name }) => `${group}/${name}`),
          ...rules.map(({ region, bus, name }) => `${region} ${bus}/${name}`),
          ...functions.map(({ region, name }) => `${region} ${name}`),
          ...alarms.map(({ region, name }) => `${region} ${name}`),
          ...workloads,
        ]);
        return;
      }

      const beforeWrite = () => {
        if (timedOut || x.now() >= deadline || !x.beforeWrite) throw new AwsWriterUnverified(writer);
        x.beforeWrite();
      };
      const controls = { ...x, beforeWrite: observeOnly ? undefined : beforeWrite };
      if (!observeOnly) {
        beforeWrite();
        x.markRemovalStarted?.();
      }
      await stopWorkloadSchedules?.(controls);
      for (const schedule of schedules) {
        writer = schedule.name;
        await freezeGateSchedule(controls, scope, schedule.name, schedule.group);
      }

      // AWS throttles these control calls at a few a second. A throttled call was not acted on, and each one sent here
      // (a read, or turning a rule or an alarm's actions off) changes nothing when sent twice, so it is sent again.
      const againIfThrottled = async <T>(send: () => Promise<T>): Promise<T> => {
        for (let attempt = 1; ; attempt++) {
          try {
            return await send();
          } catch (e) {
            const throttled = (e instanceof AwsCallError && isThrottleCode(e.code)) || isThrottled(e);
            if (!throttled || attempt >= AWS_RETRY.maxAttempts) throw e;
            await x.sleep(Math.min(AWS_RETRY.capMs, AWS_RETRY.baseMs * 2 ** attempt));
          }
        }
      };
      const checkAlarm = async (alarm: (typeof alarms)[number], write?: () => void) => {
        writer = alarm.name;
        const opts = { region: alarm.region };
        const row = z.object({
          AlarmName: z.literal(alarm.name),
          AlarmArn: z.literal(alarm.arn),
          ActionsEnabled: z.boolean(),
        });
        const actionsEnabled = async () => {
          const pages = await callAllPages(
            x.admin,
            "cloudwatch",
            "DescribeAlarms",
            {
              AlarmNames: [alarm.name],
              AlarmTypes: ["CompositeAlarm", "MetricAlarm"],
            },
            z.object({
              MetricAlarms: z.array(row).optional(),
              CompositeAlarms: z.array(row).optional(),
              NextToken: z.string().optional(),
            }),
            { ...opts, maxPages: 2 },
          );
          const rows = pages.flatMap((page) => [...(page.MetricAlarms ?? []), ...(page.CompositeAlarms ?? [])]);
          if (rows.length !== 1 || !rows[0]) throw new AwsWriterUnverified(alarm.name);
          return rows[0].ActionsEnabled;
        };
        if (await actionsEnabled()) {
          if (!write) throw new AwsWriterUnverified(alarm.name);
          write();
          await againIfThrottled(() =>
            x.admin.call("cloudwatch", "DisableAlarmActions", { AlarmNames: [alarm.name] }, z.object({}), {
              ...opts,
              beforeSend: write,
              singleAttempt: true,
            }),
          );
        }
        if (await actionsEnabled()) throw new AwsWriterUnverified(alarm.name);
      };
      if (stopped) for (const alarm of alarms) await checkAlarm(alarm, observeOnly ? undefined : beforeWrite);
      const allRules = await Promise.all(
        rules.map(async (rule) => {
          const client = await signedClientOf(controls)("events", "AWSEvents", rule.region);
          const args = { Name: rule.name, EventBusName: rule.bus };
          const path = rule.bus === "default" ? rule.name : `${rule.bus}/${rule.name}`;
          const isStopped = async () => {
            const { value } = await againIfThrottled(() => client.call("DescribeRule", args, RULE));
            if (
              value.Name !== rule.name ||
              value.Arn !== `arn:${scope.partition}:events:${rule.region}:${scope.account}:rule/${path}`
            )
              throw new AwsWriterUnverified(rule.name);
            return value.State === "DISABLED";
          };
          const targets = await againIfThrottled(() =>
            client.call(
              "ListTargetsByRule",
              { Rule: rule.name, EventBusName: rule.bus },
              struct({ Targets: req(list(struct({ Arn: req(str()) }))), NextToken: opt(str()) }),
            ),
          );
          if (targets.value.NextToken) throw new AwsWriterUnverified(rule.name);
          const delivers = targets.value.Targets.some(({ Arn }) => /^arn:aws[a-z-]*:sns:/.test(Arn));
          const freeze = async () => {
            if (await isStopped()) return;
            if (observeOnly) throw new AwsWriterUnverified(rule.name);
            beforeWrite();
            await againIfThrottled(() => client.call("DisableRule", args, struct({})));
          };
          if (!delivers || stopped) await freeze();
          return { name: rule.name, stopped: isStopped, verify: isStopped, delivers, freeze };
        }),
      );

      const ruleReads = allRules.filter((rule) => !rule.delivers || stopped);

      // Once concurrency is zero the exporter cannot perform another delegated read.
      // Disable its schedule first, then require a durable terminal answer before fencing it.
      if (sbom?.delegated && !observeOnly) {
        writer = "the SBOM export";
        const verified = await pollRemoval({
          now: x.now,
          sleep: x.sleep,
          intervalMs: REPORT_MS,
          waitMs: Math.max(0, deadline - x.now()),
          observe: async () => ((await settledSbom(beforeWrite)) ? true : undefined),
        });
        if (!verified) throw new AwsWriterUnverified(writer);
      }
      const fenceTargets = Object.entries(stopped?.fenceTargets ?? targets).sort();
      const readers = await Promise.all(
        functions.map(async (fn) => {
          try {
            const args = { FunctionName: fn.arn };
            const opts = { region: fn.region };
            const identity = JSON.stringify([
              fn.arn,
              fenceTargets,
              Object.entries(evidence.stacks)
                .map(([name, item]) => [name, item.digest])
                .sort(),
            ]);
            const invalidate = () => x.writerFence?.(identity, "", 0, true);
            const closed = async () => {
              try {
                const result = await x.admin.call(
                  "lambda",
                  "GetFunctionConcurrency",
                  args,
                  CONCURRENCY.partial(),
                  opts,
                );
                if (result.ReservedConcurrentExecutions === 0) return true;
              } catch (error) {
                invalidate();
                throw error;
              }
              invalidate();
              return false;
            };
            const changed = !(await closed());
            if (changed) {
              if (observeOnly) throw new FunctionDrainChanged(fn.name, "concurrency");
              beforeWrite();
              await x.admin.call(
                "lambda",
                "PutFunctionConcurrency",
                { ...args, ReservedConcurrentExecutions: 0 },
                CONCURRENCY,
                { ...opts, beforeSend: beforeWrite, singleAttempt: true },
              );
            }
            if (!(await closed())) throw new FunctionDrainChanged(fn.name, "concurrency");
            const fenced = x.now();
            const readVersions = async () => {
              const { Versions } = await callAllListed(
                x.admin,
                "lambda",
                "ListVersionsByFunction",
                args,
                VERSIONS,
                "Versions",
                { ...opts, maxPages: 20 },
              );
              if (
                !Versions.some((v) => v.Version === "$LATEST") ||
                Versions.some(
                  (v) => v.Timeout > 900 || (v.FunctionArn !== fn.arn && v.FunctionArn !== `${fn.arn}:${v.Version}`),
                )
              )
                throw new AwsWriterUnverified(fn.name);
              return {
                key: JSON.stringify(
                  Versions.map(({ Version, Timeout, RevisionId }) => [Version, Timeout, RevisionId]).sort(),
                ),
                hasRevisions: Versions.every((v) => v.RevisionId !== undefined),
                timeout: Math.max(...Versions.map((v) => v.Timeout)) * 1_000,
              };
            };
            const fingerprint = () =>
              readVersions().catch((error: unknown) => {
                invalidate();
                throw error;
              });
            let versions = await fingerprint();
            if (!versions.hasRevisions) invalidate();
            const observed = versions.hasRevisions
              ? (x.writerFence?.(identity, versions.key, fenced, changed) ?? fenced)
              : fenced;
            let drainedAt = observed + versions.timeout;
            const stopped = async (at: number) => {
              if (!(await closed())) throw new FunctionDrainChanged(fn.name, "concurrency");
              return at >= drainedAt;
            };
            return {
              name: fn.name,
              get drainedAt() {
                return drainedAt;
              },
              stopped,
              async verify() {
                if (!(await closed())) return new FunctionDrainChanged(fn.name, "concurrency");
                if ((await fingerprint()).key !== versions.key) {
                  invalidate();
                  return new FunctionDrainChanged(fn.name, "revision");
                }
                // The provider wait or the short polling loop already proved the interval.
                return null;
              },
              async restart() {
                const stack = await inventory.stack(fn.stack);
                if (
                  stack?.StackId !== fn.id ||
                  !stack.StackStatus ||
                  inProgress(stack.StackStatus) ||
                  !(await members(fn.stack, fn.id)).some((row) => row.LogicalResourceId === fn.logical)
                )
                  throw new AwsWriterUnverified(fn.name);
                versions = await fingerprint();
                if (!(await closed())) throw new FunctionDrainChanged(fn.name, "concurrency");
                const fresh = x.now();
                if (versions.hasRevisions) x.writerFence?.(identity, versions.key, fresh, true);
                drainedAt = fresh + versions.timeout;
              },
            };
          } catch (error) {
            if (error instanceof RemovalWindowEnded || error instanceof AwsWriterUnverified) throw error;
            if (stopped && error instanceof AwsCallError)
              throw new AwsWriterUnverified(
                fn.name,
                `${error.service}:${error.action} answered ${error.code} for ${fn.name}; run warden uninstall after restoring access.`,
              );
            throw new AwsWriterUnverified(fn.name);
          }
        }),
      );

      const canDrain = !observeOnly && (!stopped || stopped.waitForDrain);
      const drainDeadline = () => Math.max(0, ...readers.map((item) => item.drainedAt));
      const drain = async (drainUntil: number) => {
        beforeWrite();
        // The provider's bounded invocation drain is distinct from the control/readback watchdog. No write runs here.
        clearTimeout(watchdog);
        writer = "Warden's running functions";
        // One line that says when the wait ends, to the minute after it. The wait is as long as it was computed.
        const until = new Date(Math.ceil(drainUntil / 60_000) * 60_000).toISOString().slice(11, 16);
        x.report?.(`Waiting until ${until} UTC for Warden's running functions to finish.`);
        draining = true;
        try {
          // Timers can wake just short of their target. Never credit time the clock did not observe.
          for (let wake = 0; wake < 3; wake++) {
            const remaining = drainUntil - x.now();
            if (remaining <= 0) break;
            await x.sleep(remaining);
          }
        } finally {
          draining = false;
        }
        if (x.now() < drainUntil) throw new AwsWriterUnverified(writer);
        deadline = x.now() + WRITER_FREEZE_MS;
        armWatchdog();
        beforeWrite();
        await x.renewAttempt?.(beforeWrite);
        beforeWrite();
      };
      let restarted = false;
      const verifyFunctions = async (recheck?: () => Promise<void>) => {
        for (;;) {
          await recheck?.();
          const checks = await Promise.all(readers.map(async (reader) => ({ reader, change: await reader.verify() })));
          const changed = checks.filter((check) => check.change);
          const reason = changed[0]?.change;
          if (!reason) return;
          if (!canDrain || restarted) throw reason;
          restarted = true;
          beforeWrite();
          await Promise.all(changed.map(({ reader }) => reader.restart()));
          x.report?.(`${reason.reason} Reserved concurrency is now zero. Restarting the drain.`);
          await drain(drainDeadline());
        }
      };
      if (canDrain && drainDeadline() >= deadline) {
        await drain(drainDeadline());
        await verifyFunctions();
      }

      let workloadsRunning = true;
      let workloadAt = 0;
      const workloadResult = otherWorkloads(observeOnly ? x.now() : deadline, controls).then(
        () => {
          workloadAt = x.now();
          workloadsRunning = false;
          return null;
        },
        (error: unknown) => {
          workloadsRunning = false;
          return { error };
        },
      );
      polling = true;
      let at = x.now();
      for (;;) {
        const checks = await Promise.all(
          [...readers, ...ruleReads].map(async (item) => ((await item.stopped(at)) ? null : item.name)),
        );
        const pending = checks.filter((name) => name !== null);
        // Read only after the submitting function has drained, so a late report ID cannot be missed.
        if (!pending.includes("wardensec-sbom") && !(await settledSbom())) pending.push("the SBOM export");
        if (observeOnly && pending.length) throw new AwsWriterUnverified(pending[0] ?? writer);
        if (!pending.length && workloadsRunning) {
          writer = "Warden workloads";
          polling = false;
          break;
        }
        if (workloadsRunning) pending.push("Warden workloads");
        else {
          const outcome = await workloadResult;
          if (outcome) throw outcome.error;
        }
        if (!pending.length) break;
        writer = pending.join(", ");
        if (at >= deadline) {
          if (!workloadsRunning) {
            const outcome = await workloadResult;
            if (outcome) throw outcome.error;
          }
          throw new AwsWriterUnverified(writer);
        }
        x.report?.(`Still waiting for ${pending.join(", ")} to stop.`);
        const delay = Math.min(REPORT_MS, deadline - at);
        await x.sleep(delay);
        at = Math.max(x.now(), at + delay);
      }
      const outcome = await workloadResult;
      if (outcome) throw outcome.error;
      let schedulesAt = 0;
      await verifyFunctions(async () => {
        for (const [name, id] of standing) {
          writer = name;
          const stack = await inventory.stack(name);
          if (stack?.StackId !== id || !stack.StackStatus || inProgress(stack.StackStatus))
            throw new AwsWriterUnverified(name);
          await members(name, id);
        }
        for (const name of absent) {
          writer = name;
          if ((await inventory.stack(name)) !== null) throw new AwsWriterUnverified(name);
        }
        const verify = { ...controls, beforeWrite: undefined };
        await stopWorkloadSchedules?.(verify);
        if (stopped) await otherWorkloads(x.now(), verify);
        for (const schedule of schedules) {
          writer = schedule.name;
          await freezeGateSchedule(verify, scope, schedule.name, schedule.group);
        }
        schedulesAt = x.now();
      });
      await Promise.all(
        ruleReads.map(async (item) => {
          if (!(await item.verify())) throw new AwsWriterUnverified(item.name);
        }),
      );
      const functionsAt = x.now();
      if (!(await settledSbom())) throw new AwsWriterUnverified("the SBOM export");
      const exportAt = x.now();
      if (!observeOnly && x.announceEnding) {
        beforeWrite();
        await x.announceEnding(beforeWrite);
      }
      await Promise.all(
        allRules
          .filter((rule) => rule.delivers && !stopped)
          .map(async (rule) => {
            await rule.freeze();
            if (!(await rule.verify())) throw new AwsWriterUnverified(rule.name);
          }),
      );
      const rulesAt = x.now();
      for (const alarm of alarms) await checkAlarm(alarm, stopped || observeOnly ? undefined : beforeWrite);
      if (timedOut || x.now() > deadline) throw new AwsWriterUnverified(writer);
      if (!stopped) x.beforeWrite?.();
      const alarmsAt = x.now();
      const checked: Record<(typeof WRITER_CLASSES)[number], number> = {
        scanner: workloadAt,
        gate: functionsAt,
        console: workloadAt,
        "reader writes": workloadAt,
        Defend: functionsAt,
        schedules: schedulesAt,
        "regional forwarders": rulesAt,
        feed: functionsAt,
        mail: alarmsAt,
        alarms: alarmsAt,
        "Lambda functions": functionsAt,
        "ECS workloads": workloadAt,
        "Kubernetes workloads": workloadAt,
        "event rules": rulesAt,
      };
      await x.confirmedWriters?.({
        writers: Object.fromEntries(
          WRITER_CLASSES.map((name) => [name, { state: "stopped" as const, at: checked[name] }]),
        ),
        export: { ...exportReport, at: exportAt },
      });
    } catch (error) {
      if (
        error instanceof RemovalWindowEnded ||
        error instanceof AwsWriterUnverified ||
        error instanceof AttemptRefusal
      )
        throw error;
      const action =
        error instanceof AwsCallError
          ? `${error.service}:${error.action} answered ${error.code}`
          : error instanceof AwsError
            ? `${error.service}:${error.operation} answered ${error.code}`
            : null;
      if (stopped && action !== null)
        throw new AwsWriterUnverified(
          writer,
          `${action} while checking ${writer}; run warden uninstall after correcting the cause.`,
        );
      throw new AwsWriterUnverified(writer);
    }
  };
  const expiry = new Promise<never>((_resolve, reject) => {
    armWatchdog = () => {
      watchdog = setTimeout(() => {
        timedOut = true;
        reject(new AwsWriterUnverified(writer));
      }, WRITER_FREEZE_MS);
    };
    armWatchdog();
  });
  const heartbeat = setInterval(() => {
    if (!polling && !draining) x.report?.(`Still checking ${writer}.`);
  }, REPORT_MS);
  try {
    await Promise.race([run(), expiry]);
  } finally {
    timedOut = true;
    clearTimeout(watchdog);
    clearInterval(heartbeat);
  }
}
