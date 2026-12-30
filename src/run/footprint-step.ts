import { isIPv4 } from "node:net";
import { systemClock } from "../aws/ratelimit.js";
import { AwsError } from "../awslite/http.js";
import { collectPages } from "../awslite/protocol.js";
import type { Credentials } from "../awslite/sigv4.js";
import { costExplorerClient } from "../awslite/svc/ce.js";
import { cloudFormationClient } from "../awslite/svc/cloudformation.js";
import { ec2Client } from "../awslite/svc/ec2.js";
import type { ServiceOptions } from "../awslite/svc/service.js";
import { taggingClient } from "../awslite/svc/tagging.js";
import { type ExpectedRow, expectedFromListing, templateOfStack } from "../footprint/expected.js";
import { installTagArns } from "../footprint/install-tags.js";
import {
  buildInventory,
  driftSignals,
  type InstallInventory,
  type WriteOnceStore,
  writeInventory,
} from "../footprint/inventory.js";
import {
  type LiveGap,
  type LivePorts,
  parseArn,
  readLive,
  type StackResource,
  type TaggedResource,
} from "../footprint/live.js";
import { type AwsPlace, CENSUS_DEADLINE } from "../footprint/record.js";
import { BASE_DEPLOY_STACK, STACK_NAMES } from "../install/contract.js";
import { type FootprintSize, footprintSizeOf } from "../install/footprint-size.js";
import type { AccountId, CollectorReceipt, Region } from "../model/index.js";
import { errorInfo } from "../obs/errors.js";
import { isStateError } from "../state/errors.js";
import { VERSION } from "../version.js";
import { awsliteCredentialsFor } from "./awslite-creds.js";
import { assertCollecting, compositionOf, degrade } from "./composition.js";
import { worstState } from "./exit.js";
import { footprintNodeGroups, footprintOwners } from "./footprint-owners.js";
import type { Stage, StepContext } from "./lifecycle.js";
import {
  absentReadReceipt,
  failedReadReceipt,
  recordReadReceipt,
  type ScanReadId,
  scanRead,
  scanReadPass,
} from "./scan-read.js";
import { runStateStore } from "./state-store.js";
import type { StageDeps } from "./steps/common.js";

// The install inventory, written by the full sweep: which Warden stacks exist in every account and region, what
// each one holds, and what carries the install's tag; matched against what the release declares for each stack
// (src/footprint/why.ts is the catalogue), written once to `footprint/<run_id>.json` and read by the console, the CLI
// and the uninstall plan.

const STATE_BUCKET = /^wardensec-state-[0-9]{12}-([a-z2-7]{8})$/;
const PAGES = { maxPages: 50, maxItems: 5000 };
const CONCURRENCY = 4;
/** What the step leaves for the collection step's own end. */
export const FOOTPRINT_MARGIN_MS = 5_000;

interface EcsRuntimeFacts {
  readonly egressCidr?: string;
  readonly footprint: FootprintSize | null;
}

export interface FootprintSources {
  /** The names of the stacks that exist in one account and region; throws when they could not be listed. */
  stacks(place: AwsPlace): Promise<readonly string[]>;
  /** Every resource of one stack; null when the stack does not exist. Throws when it could not be read. */
  resources(stack: string, place: AwsPlace): Promise<readonly StackResource[] | null>;
  /** Every resource carrying the install's tag in one account and region. Throws when it could not be read. */
  tagSearch(
    place: AwsPlace,
    installId: string,
    onOwnerFailure?: (api: string, error: unknown) => void,
  ): Promise<readonly TaggedResource[]>;
  /** The state store's write-once put for `footprint/<run_id>.json`. */
  store: WriteOnceStore;
  billedLast30d?: (hub: AwsPlace, installId: string, at: string) => Promise<number>;
  nodeGroup?: ReturnType<typeof footprintNodeGroups>;
  ecsRuntimeFacts?: (place: AwsPlace, installId: string) => Promise<EcsRuntimeFacts | undefined>;
  /** Only EC2's explicit not-found answer can retire a stale tag listing. */
  subnetPresent?: (place: AwsPlace, id: string) => Promise<boolean>;
}

export interface FootprintInput {
  sources: FootprintSources;
  install_id: string;
  run_id: string;
  at: string;
  billingHub?: AwsPlace;
  managementAccountId?: string | null;
  places: readonly AwsPlace[];
  signal: AbortSignal;
  remaining?: () => number;
  roleOf?: (account: string) => string | null;
  // Asked right before the record is written: throws when the run went on without this read.
  assertOpen?: () => void;
}

export interface FootprintResult {
  inventory: InstallInventory;
  receipts: readonly CollectorReceipt[];
  signals: ReturnType<typeof driftSignals>;
  written: "written" | "exists";
}

async function pool<T>(items: readonly T[], work: (item: T) => Promise<void>, signal: AbortSignal): Promise<number> {
  let next = 0;
  const run = async (): Promise<void> => {
    while (next < items.length && !signal.aborted) {
      const item = items[next++] as T;
      await work(item);
    }
  };
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, items.length) }, run));
  return next;
}

function stageDeadline() {
  return { name: "TimeoutError", code: "StageDeadlineReached" };
}

const samePlace = (a: AwsPlace, b: AwsPlace | undefined) => a.account === b?.account && a.region === b.region;
const NETWORK_GROUPS = new Set(["NodeGroup", "HandsGroup", "ConsoleGroup", "AlbGroup", "ChecksGroup", "VerifierGroup"]);

/** The inventory of one sweep: the census of stacks, the live read, the build, the write-once record. */
export async function runFootprint(i: FootprintInput): Promise<FootprintResult> {
  const receipts: CollectorReceipt[] = [];
  const captureRead = async <T>(
    id: ScanReadId,
    api: string,
    subject: string,
    place: AwsPlace,
    read: () => Promise<T>,
  ): Promise<T> => {
    const res = await scanRead(id, read, {
      api,
      retry: { clock: systemClock, signal: i.signal, remaining: i.remaining ?? (() => 0), canRetry: () => false },
    });
    if (res.kind === "gap") {
      receipts.push(
        failedReadReceipt("selfcheck", place, api, i.signal.aborted ? stageDeadline() : res.gap.error, {
          subject,
          role: i.roleOf?.(place.account) ?? null,
        }),
      );
      throw res.gap.error;
    }
    if (res.kind === "absent") throw new Error(`unexpected absent result for ${id}`);
    return res.value;
  };
  const stacks: { stack: string; place: AwsPlace }[] = [];
  const network = `wardensec-eks-network-${i.install_id}`;
  const gaps: LiveGap[] = [];
  const started = await pool(
    i.places,
    async (place) => {
      try {
        for (const name of await captureRead(
          "footprint_list_stacks",
          "cloudformation:ListStacks",
          "stack_inventory",
          place,
          () => i.sources.stacks(place),
        )) {
          if (templateOfStack(name) !== null || (name === network && samePlace(place, i.billingHub))) {
            stacks.push({ stack: name, place });
          }
        }
      } catch {
        gaps.push({ source: "stack", stack: i.signal.aborted ? CENSUS_DEADLINE : "census", place });
      }
    },
    i.signal,
  );
  for (const place of i.places.slice(started)) {
    gaps.push({ source: "stack", stack: CENSUS_DEADLINE, place });
    receipts.push(
      failedReadReceipt("selfcheck", place, "cloudformation:ListStacks", stageDeadline(), {
        subject: "stack_inventory",
      }),
    );
  }
  stacks.sort((a, b) =>
    `${a.place.account}/${a.place.region}/${a.stack}`.localeCompare(`${b.place.account}/${b.place.region}/${b.stack}`),
  );
  const ports: LivePorts = {
    listStackResources: (stack, place) =>
      captureRead("footprint_list_stack_resources", "cloudformation:ListStackResources", "stack_resources", place, () =>
        i.sources.resources(stack, place),
      ),
    listLabelled: () => Promise.resolve([]),
    tagSearch: (place, id) =>
      captureRead("footprint_tag_search", "tag:GetResources", "tag_inventory", place, () =>
        i.sources.tagSearch(place, id, (api, error) => {
          receipts.push(
            failedReadReceipt("selfcheck", place, api, i.signal.aborted ? stageDeadline() : error, {
              subject: "tag_ownership",
              role: i.roleOf?.(place.account) ?? null,
            }),
          );
        }),
      ),
  };
  // A census gap leaves that place's stacks unread; the live read adds its own gaps for what it could not list.
  const read = await readLive(ports, {
    install_id: i.install_id,
    stacks,
    // The chart is not read: its expected rows come from the release's rendered plan, so labelled objects are not asked.
    clusters: [],
    places: i.signal.aborted ? [] : i.places,
  });
  // The administrator owns this separate stack. Its groups are dependencies, never targets of
  // the product's uninstall plan. Require a live stack binding for each exact tagged group.
  const gate = read.stacks.get(STACK_NAMES.gate);
  const administrator = read.stacks.get(network);
  const productStacks = new Map(read.stacks);
  productStacks.delete(network);
  const groups = new Set<string>();
  if (
    administrator?.resources &&
    gate?.resources &&
    samePlace(gate.place, administrator.place) &&
    gate.resources.some(
      (r) =>
        r.type === "AWS::EKS::AccessEntry" && r.logical_id === "HandsAccessEntry" && r.status !== "DELETE_COMPLETE",
    )
  ) {
    for (const r of administrator.resources) {
      if (
        r.type === "AWS::EC2::SecurityGroup" &&
        NETWORK_GROUPS.has(r.logical_id) &&
        ["CREATE_COMPLETE", "UPDATE_COMPLETE", "IMPORT_COMPLETE"].includes(r.status) &&
        r.physical_id &&
        /^sg-(?:[a-f0-9]{8}|[a-f0-9]{17})$/.test(r.physical_id)
      )
        groups.add(r.physical_id);
    }
  }
  const runtime = read.stacks.get(STACK_NAMES.runtime);
  const declaredSubnets = new Set<string>();
  for (const name of [STACK_NAMES.runtime, STACK_NAMES.edge]) {
    const stack = read.stacks.get(name);
    if (!stack?.resources || !samePlace(stack.place, runtime?.place)) continue;
    for (const r of stack.resources)
      if (r.type === "AWS::EC2::Subnet" && r.status !== "DELETE_COMPLETE" && r.physical_id)
        declaredSubnets.add(r.physical_id);
  }
  const tagged = [];
  for (const { place, resources } of read.tagged) {
    const kept: TaggedResource[] = [];
    for (const row of resources) {
      const arn = parseArn(row.arn);
      if (arn?.service === "ec2" && arn.account === place.account && arn.region === place.region) {
        const group = /^security-group\/(sg-[a-f0-9]+)$/.exec(arn.resource)?.[1];
        if (group && groups.has(group) && samePlace(place, gate?.place)) continue;
        const subnet = /^subnet\/(subnet-(?:[0-9a-f]{8}|[0-9a-f]{17}))$/.exec(arn.resource)?.[1];
        const confirm = i.sources.subnetPresent;
        if (
          subnet &&
          confirm &&
          runtime?.resources &&
          samePlace(place, runtime.place) &&
          !declaredSubnets.has(subnet)
        ) {
          try {
            const present = await captureRead(
              "footprint_ec2_subnet",
              "ec2:DescribeSubnets",
              "tag_ownership",
              place,
              () => confirm(place, subnet),
            );
            if (present === false) continue;
          } catch {
            gaps.push({ source: "tag", place });
            continue;
          }
        }
      }
      kept.push(row);
    }
    tagged.push({ place, resources: kept });
  }
  const live = { ...read, stacks: productStacks, tagged, gaps: [...read.gaps, ...gaps] };
  const readOptional = async <T>(
    id: ScanReadId,
    api: string,
    subject: string,
    place: AwsPlace | undefined,
    read: () => Promise<T>,
    absent: (value: T) => boolean,
  ): Promise<T | undefined> => {
    const res = await scanRead(id, read, {
      api,
      isAbsent: absent,
      retry: { clock: systemClock, signal: i.signal, remaining: i.remaining ?? (() => 0) },
    });
    if (res.kind === "ok") return res.value;
    if (res.kind === "absent") {
      if (place !== undefined) receipts.push(absentReadReceipt(place, subject));
      return undefined;
    }
    if (place !== undefined) {
      receipts.push(
        failedReadReceipt("selfcheck", place, api, res.gap.error, {
          subject,
          role: i.roleOf?.(place.account) ?? null,
        }),
      );
    }
    return undefined;
  };
  const readRuntime = i.sources.ecsRuntimeFacts;
  const runtimeFacts =
    runtime?.resources != null && readRuntime !== undefined
      ? await readOptional(
          "ecs_egress_output",
          "cloudformation:DescribeStacks",
          "ecs_egress_cidr",
          runtime.place,
          () => readRuntime(runtime.place, i.install_id),
          (value) => value === undefined,
        )
      : undefined;
  const expected: ExpectedRow[] = [];
  for (const [stack, { place, resources }] of live.stacks) {
    // Both deployment templates use the same stack name. The preview boundary belongs only to ECS.
    const template =
      stack === BASE_DEPLOY_STACK &&
      runtime?.resources &&
      samePlace(place, runtime.place) &&
      resources?.some(
        (r) =>
          r.logical_id === "EcsPreviewBoundary" &&
          r.type === "AWS::IAM::ManagedPolicy" &&
          r.physical_id === `arn:aws:iam::${place.account}:policy/Wardensec-Boundary-EcsPreview`,
      )
        ? "base-deploy-ecs"
        : templateOfStack(stack);
    if (template === null || resources === null) continue;
    const group =
      template === "cluster"
        ? resources.find(
            (r) => r.logical_id === "NodeGroup" && r.type === "AWS::EKS::Nodegroup" && r.status !== "DELETE_COMPLETE",
          )?.physical_id
        : undefined;
    const readGroup = i.sources.nodeGroup;
    const nodes =
      group && readGroup
        ? await readOptional(
            "footprint_eks_nodegroup",
            "eks:DescribeNodegroup",
            "eks_node_count",
            place,
            async () => (await readGroup(place, group))?.scalingConfig?.desiredSize,
            (size) => size === undefined,
          )
        : undefined;
    expected.push(
      ...expectedFromListing({
        template,
        stack,
        place,
        resources,
        ecsFootprint: runtimeFacts?.footprint ?? null,
        nodeCount: nodes ?? null,
      }),
    );
  }
  const managementAccount = i.billingHub !== undefined && i.managementAccountId === i.billingHub.account;
  const billed_last_30d =
    i.sources.billedLast30d !== undefined && !managementAccount && i.billingHub !== undefined
      ? await i.sources.billedLast30d(i.billingHub, i.install_id, i.at).catch(() => null)
      : null;
  const built = buildInventory({
    install_id: i.install_id,
    at: i.at,
    release: `v${VERSION}`,
    expected,
    live,
    billed_last_30d,
    managementAccount,
  });
  const cidr = runtimeFacts?.egressCidr;
  if (runtime !== undefined && runtimeFacts !== undefined && cidr === undefined)
    receipts.push(absentReadReceipt(runtime.place, "ecs_egress_cidr"));
  const egressUnread = receipts.some((receipt) =>
    receipt.read_observations?.some((read) => read.subject === "ecs_egress_cidr" && read.status === "unread"),
  );
  const inventory = {
    ...built.inventory,
    ...(cidr === undefined ? {} : { ecs_egress_cidr: cidr }),
    unread:
      egressUnread && runtime !== undefined
        ? [...built.inventory.unread, { source: "stack" as const, stack: STACK_NAMES.runtime, place: runtime.place }]
        : built.inventory.unread,
  };
  if (started === 0 && inventory.unread.length === 0) throw new Error("No inventory places were read");
  i.assertOpen?.();
  const written = await writeInventory(i.sources.store, i.run_id, inventory);
  return { inventory, receipts, signals: driftSignals(inventory, null), written };
}

/**
 * The inventory inside the collection step's wall, after the collectors and the lane's checks: the broker holds every
 * member's session.
 */
export function footprintAfter(inner: Stage, deps: StageDeps): Stage {
  return async (ctx, a) => {
    const outcome = await inner(ctx, a);
    const plan = a.plan;
    const config = ctx.run.config.config;
    if (deps.footprint === undefined || plan === undefined || !config.aws.enabled || config.scan.profile !== "full") {
      return outcome;
    }
    const installId = STATE_BUCKET.exec(config.state.bucket)?.[1];
    if (installId === undefined) return outcome;
    const c = compositionOf(a);
    const budget = ctx.deadline.remaining() - FOOTPRINT_MARGIN_MS;
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), Math.max(0, budget));
    timer.unref?.();
    const onRun = () => stop.abort();
    if (budget <= 0 || ctx.signal.aborted) stop.abort();
    else ctx.signal.addEventListener("abort", onRun, { once: true });
    try {
      const sources = await deps.footprint(ctx, { account: plan.hub_account, region: plan.home_region });
      if (sources === null) return outcome;
      const places = plan.accounts
        .filter((p) => p.status === "OK")
        .flatMap((p) =>
          (plan.regions_by_account[p.account] ?? p.regions).map((region) => ({ account: p.account, region })),
        );
      const { org } = plan;
      const result = await runFootprint({
        sources,
        install_id: installId,
        run_id: ctx.run.run_id,
        at: new Date(ctx.run.clock.now()).toISOString(),
        places,
        managementAccountId: org.management_account,
        ...(org.management_account !== null || (org.api_calls > 0 && org.errors.length === 0)
          ? { billingHub: { account: plan.hub_account, region: plan.home_region } }
          : {}),
        signal: stop.signal,
        remaining: () => ctx.deadline.remaining() - FOOTPRINT_MARGIN_MS,
        assertOpen: () => assertCollecting(c),
        roleOf: (account) =>
          account === plan.hub_account
            ? (a.hub?.role_arn ?? null)
            : (ctx.broker.results().get(account)?.role_arn ?? null),
      });
      assertCollecting(c);
      // The hub's own record keeps its account on the signals that belong to no place.
      const signals = driftSignals(result.inventory, plan.hub_account);
      c.inventory = result.inventory;
      for (const receipt of result.receipts) recordReadReceipt(a.receipts, receipt);
      const partial = result.receipts.some((receipt) => receipt.status !== "OK");
      if (partial) degrade(c, "PARTIAL", "COLLECT_PARTIAL");
      c.signals.push(...signals);
      ctx.log.info("footprint.written", {
        rows: result.inventory.rows.length,
        unexpected: result.inventory.drift.unexpected.length,
        missing: result.inventory.drift.missing.length,
        unread: result.inventory.unread.length,
        written: result.written,
      });
      if (partial) {
        return { state: worstState(outcome.state ?? "COMPLETE", "PARTIAL"), note: outcome.note ?? "COLLECT_PARTIAL" };
      }
    } catch (e) {
      assertCollecting(c);
      // No record this sweep: the console keeps showing the last, with its own time, and nothing is claimed.
      ctx.log.warn("footprint.failed", { error: errorInfo(e) });
    } finally {
      clearTimeout(timer);
      ctx.signal.removeEventListener("abort", onRun);
    }
    return outcome;
  };
}

/** The sources over awslite, with each account's own session; `options` is the test seam for the transport and clock. */
export function footprintSources(o: {
  credentials: (account: string) => Promise<Credentials | null>;
  store: WriteOnceStore;
  nodeGroup?: ReturnType<typeof footprintNodeGroups>;
  owners?: (
    place: AwsPlace,
    arns: readonly string[],
    onFailure?: (api: string, error: unknown) => void,
  ) => Promise<TaggedResource[]>;
  options?: Pick<ServiceOptions, "transport" | "now">;
}): FootprintSources {
  const creds = async (account: string): Promise<Credentials> => {
    const c = await o.credentials(account);
    if (c === null) throw new Error("no session for the account");
    return c;
  };
  const at = (region: string, c: Credentials): ServiceOptions => ({ region, credentials: () => c, ...o.options });
  return {
    ...(o.nodeGroup ? { nodeGroup: o.nodeGroup } : {}),
    stacks: async (place) => {
      const cfn = cloudFormationClient(at(place.region, await creds(place.account)));
      return (await scanReadPass("footprint_list_stacks", () => collectPages((t) => cfn.listStacks(t), PAGES))).map(
        (s) => s.stackName,
      );
    },
    resources: async (stack, place) => {
      const cfn = cloudFormationClient(at(place.region, await creds(place.account)));
      const res = await scanRead("footprint_list_stack_resources", () =>
        collectPages((t) => cfn.listStackResources(stack, t), PAGES),
      );
      if (res.kind === "gap") {
        // A stack that is gone between the census and the read does not exist; any other refusal is a gap.
        if (res.gap.error instanceof AwsError && res.gap.error.code === "ValidationError") return null;
        throw res.gap.error;
      }
      if (res.kind !== "ok") return null;
      return res.value.map((r) => ({
        logical_id: r.logicalResourceId,
        ...(r.physicalResourceId === null ? {} : { physical_id: r.physicalResourceId }),
        type: r.resourceType,
        status: r.resourceStatus,
      }));
    },
    tagSearch: async (place, installId, onFailure) => {
      const tags = taggingClient(at(place.region, await creds(place.account)));
      const arns = await scanReadPass("footprint_tag_search", () => installTagArns(tags, installId, PAGES));
      return o.owners ? o.owners(place, arns, onFailure) : arns.map((arn) => ({ arn }));
    },
    subnetPresent: async (place, id) => {
      const ec2 = ec2Client(at(place.region, await creds(place.account)));
      try {
        const result = await scanReadPass("footprint_ec2_subnet", () =>
          collectPages((token) => ec2.describeSubnets({ ids: [id] }, token), { maxPages: 1, maxItems: 1 }),
        );
        if (result.length !== 1 || result[0]?.subnetId !== id) throw new Error("Incomplete subnet read");
        return true;
      } catch (e) {
        if (e instanceof AwsError && e.code === "InvalidSubnetID.NotFound") return false;
        throw e;
      }
    },
    ecsRuntimeFacts: async (place, installId) => {
      const cfn = cloudFormationClient(at(place.region, await creds(place.account)));
      const items = await scanReadPass("ecs_egress_output", () =>
        collectPages((token) => cfn.describeStacks(STACK_NAMES.runtime, token), PAGES),
      );
      const stack = items[0];
      if (
        items.length !== 1 ||
        stack?.stackName !== STACK_NAMES.runtime ||
        !stack.parameters.some((entry) => entry.key === "InstallId" && entry.value === installId)
      )
        return undefined;
      const cidr = stack.outputs.find((entry) => entry.key === "NatEgressCidrs")?.value;
      const size = stack.parameters.find((entry) => entry.key === "FootprintSize")?.value;
      return {
        ...(cidr?.endsWith("/32") && isIPv4(cidr.slice(0, -3)) ? { egressCidr: cidr } : {}),
        footprint: footprintSizeOf(size ?? undefined),
      };
    },
    billedLast30d: async (place, installId, atIso) => {
      const endMs = Date.parse(atIso);
      if (!Number.isFinite(endMs)) throw new Error("The billing period could not be determined.");
      const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);
      const ce = costExplorerClient(at(place.region, await creds(place.account)));
      return ce.billedForInstall(place.account, installId, day(endMs - 30 * 86_400_000), day(endMs));
    },
    store: o.store,
  };
}

/** The deployed sources: awslite clients with each account's own session, and the state store's write-once put. */
export function awsliteFootprint(
  ctx: StepContext,
  hub: { account: AccountId; region: Region },
): FootprintSources | null {
  const hubScope = ctx.broker.scope(hub.account, hub.region);
  if (hubScope === null) return null;
  const state = runStateStore(ctx, ctx.clients.client("s3", hubScope));
  const nodeGroup = footprintNodeGroups((place) => {
    const scope = ctx.broker.scope(place.account, place.region);
    if (!scope) throw new Error("no session for the account");
    return ctx.clients.client("eks", scope);
  });
  return footprintSources({
    nodeGroup,
    owners: (place, arns, onFailure) => {
      const scope = ctx.broker.scope(place.account, place.region);
      if (!scope) throw new Error("no session for the account");
      return footprintOwners(
        place,
        arns,
        {
          ec2: () => ctx.clients.client("ec2", scope),
          ecs: () => ctx.clients.client("ecs", scope),
          eks: () => ctx.clients.client("eks", scope),
          nodeGroup,
        },
        onFailure,
      );
    },
    credentials: awsliteCredentialsFor({
      broker: ctx.broker,
      clients: ctx.clients,
      hub_account: hub.account,
      home_region: hub.region,
    }),
    store: {
      async putIfAbsent(key, body, metadata) {
        try {
          return await state.putBytesOnce(`${state.prefix}/${key}`, body, "application/json", undefined, metadata);
        } catch (e) {
          // The key holds another record: a second write for the run is refused by the store, never overwritten.
          if (isStateError(e, "STATE_OVERWRITE_REFUSED")) return "exists";
          throw e;
        }
      },
    },
  });
}
