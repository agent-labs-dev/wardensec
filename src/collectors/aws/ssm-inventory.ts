import {
  DescribeInstanceInformationCommand,
  DescribeInstancePatchesCommand,
  DescribeInstancePatchStatesCommand,
  GetInventoryCommand,
  type SSMClient,
} from "@aws-sdk/client-ssm";
import { z } from "zod";
import type { AccountId, IamAction, IsoDateTime, Region } from "../../model/primitives.js";
import { type BudgetOptions, PER_RESOURCE_MAX, planReads, type ReadPlan, RUN_MAX } from "../../vulns/budget.js";
import { type PackageRaw, packageRaw } from "../../vulns/inventory.js";
import type { ResourceReads } from "../../vulns/knowledge.js";
import { distroToken, type Ecosystem, type OsEcosystem } from "../../vulns/purl.js";
import { ReceiptBuilder } from "../receipt.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  FANOUT_HALTING,
  paginate,
  SCOPE_HALTING,
  type StopReason,
} from "./paginate.js";
import type { CollectorResult, ScopeContext } from "./types.js";

// ssm collector, vulnerability scanner: the OS package list of every managed EC2 instance, installed Windows updates,
// and Patch Manager's missing patches with their CVE ids.

export const INVENTORY_TYPES = ["AWS:Application", "AWS:InstanceInformation", "AWS:WindowsUpdate"] as const;
export type InventoryType = (typeof INVENTORY_TYPES)[number];

export const DESCRIBE_PAGE = 50;
export const PATCH_STATES_BATCH = 50;
export const PATCHES_PAGE = 50;
// Per instance: patches read and CVE ids kept per patch. A host naming more is cut and the cut is counted.
export const MISSING_PATCHES_MAX = 2_000;
export const CVES_PER_PATCH_MAX = 100;
// Per-instance package estimate for hosts the previous run did not see (only orders the reads).
export const DEFAULT_ESTIMATE = 1_000;

export interface SsmClientFactory {
  ssm(account: AccountId, region: Region): SSMClient;
}

export interface SsmDeps {
  clients: SsmClientFactory;
}

// What the previous run knew about one instance: its package list's ContentHash and size, and (optionally) the rows
// themselves, reused untouched when the hash has not changed.
export interface PreviousInstance {
  content_hash?: string | undefined;
  reported?: number | undefined;
  rows?: readonly PackageRaw[] | undefined;
}

export interface SsmInput {
  // Instances the previous run ranked internet-facing or as having high-impact access: read first.
  priority?: ReadonlySet<string> | undefined;
  previous?: ReadonlyMap<string, PreviousInstance> | undefined;
  // EC2 instances the ec2 collector listed in this region; one absent from SSM is "unmanaged".
  known_instances?: readonly string[] | undefined;
  budget?: BudgetOptions | undefined;
}

export type SsmRead = NonNullable<ResourceReads["ssm"]>["read"];

export interface InstanceRead {
  instance: string;
  read: SsmRead;
  ecosystem?: OsEcosystem | undefined;
  windows?: boolean | undefined;
  captured_at?: IsoDateTime | undefined;
  content_hash?: string | undefined;
  reported: number;
  admitted: number;
  // The hash matched the previous run's: its rows were reused and nothing was parsed again.
  unchanged: boolean;
  refused_rows: number;
  snaps: number;
}

export const PATCH_SEVERITIES = ["Critical", "Important", "Medium", "Low", "Unspecified"] as const;
export type PatchSeverity = (typeof PATCH_SEVERITIES)[number];

export interface MissingPatch {
  instance: string;
  // Token-shaped KB or advisory id as Patch Manager reports it; absent when it is not token-shaped.
  patch_id?: string | undefined;
  severity: PatchSeverity;
  // Strict CVE-YYYY-NNNN... ids only, sorted.
  cve_ids: string[];
}

export interface PatchState {
  instance: string;
  missing_count: number;
  failed_count: number;
}

export interface SsmCounts {
  described: number;
  read: number;
  stale: number;
  unmanaged: number;
  unknown_os: number;
  non_ec2: number;
  budget_unread: number;
  rows_reported: number;
  rows_admitted: number;
  rows_refused: number;
  // Snap packages the instance listed among its deb packages.
  snaps: number;
  patches_cut: number;
}

export interface SsmResult extends CollectorResult {
  instances: InstanceRead[];
  packages: PackageRaw[];
  patch_states: PatchState[];
  missing_patches: MissingPatch[];
  plan: ReadPlan;
  // The order the heavy reads were made in (fair order, 2.4).
  read_order: string[];
  counts: SsmCounts;
}

// ---- the one place a GetInventory request is built ----

export function inventoryAttributes(types: readonly string[]): { TypeName: InventoryType }[] {
  const out: { TypeName: InventoryType }[] = [];
  for (const t of types) {
    if (!(INVENTORY_TYPES as readonly string[]).includes(t))
      throw new RangeError("inventory type is outside AWS:Application, AWS:InstanceInformation and AWS:WindowsUpdate");
    out.push({ TypeName: t as InventoryType });
  }
  return out;
}

// ---- identifiers and closed vocabularies ----

function isAlnum(c: number): boolean {
  return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
}

// i-0123456789abcdef0 (EC2). Managed on-premises "mi-" ids are not EC2 and are counted apart.
export function isEc2InstanceId(s: unknown): s is string {
  if (typeof s !== "string" || !s.startsWith("i-") || s.length < 10 || s.length > 21) return false;
  for (let i = 2; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66))) return false;
  }
  return true;
}

// CVE-2024-12345: strict, by loop. Anything else a patch lists is dropped.
export function isCveId(s: string): boolean {
  if (s.length < 13 || s.length > 24 || !s.startsWith("CVE-")) return false;
  for (let i = 4; i < 8; i++) if (s.charCodeAt(i) < 0x30 || s.charCodeAt(i) > 0x39) return false;
  if (s.charCodeAt(8) !== 0x2d) return false;
  for (let i = 9; i < s.length; i++) if (s.charCodeAt(i) < 0x30 || s.charCodeAt(i) > 0x39) return false;
  return true;
}

function isPatchToken(s: string): boolean {
  if (s.length === 0 || s.length > 64) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (!(isAlnum(c) || c === 0x2d || c === 0x2e || c === 0x5f || c === 0x3a)) return false;
  }
  return true;
}

// PlatformName (AWS:InstanceInformation) to the os-release ID and the package manager.
const LINUX_PLATFORMS: Readonly<Record<string, { id: string; eco: Exclude<OsEcosystem, "windows"> }>> = {
  "Amazon Linux": { id: "amzn", eco: "rpm" },
  "Amazon Linux AMI": { id: "amzn", eco: "rpm" },
  Ubuntu: { id: "ubuntu", eco: "deb" },
  "Debian GNU/Linux": { id: "debian", eco: "deb" },
  "Raspbian GNU/Linux": { id: "raspbian", eco: "deb" },
  "Red Hat Enterprise Linux": { id: "rhel", eco: "rpm" },
  "CentOS Linux": { id: "centos", eco: "rpm" },
  "Rocky Linux": { id: "rocky", eco: "rpm" },
  AlmaLinux: { id: "almalinux", eco: "rpm" },
  "Oracle Linux Server": { id: "ol", eco: "rpm" },
  SLES: { id: "sles", eco: "rpm" },
  "Fedora Linux": { id: "fedora", eco: "rpm" },
  "Alpine Linux": { id: "alpine", eco: "apk" },
};

export interface Platform {
  eco?: OsEcosystem | undefined;
  windows: boolean;
  distro?: string | undefined;
}

export function platformOf(type: unknown, name: unknown, version: unknown): Platform {
  if (type === "Windows") return { eco: "windows", windows: true };
  if (type !== "Linux" || typeof name !== "string" || !Object.hasOwn(LINUX_PLATFORMS, name)) return { windows: false };
  const p = LINUX_PLATFORMS[name] as { id: string; eco: Exclude<OsEcosystem, "windows"> };
  const v = typeof version === "string" ? distroToken(p.id, version) : undefined;
  return { eco: p.eco, windows: false, ...(v === undefined ? {} : { distro: v }) };
}

// ---- boundary schemas: loose where the collector only counts ----

const Described = z.looseObject({
  InstanceInformationList: z
    .array(
      z.looseObject({
        InstanceId: z.string().optional(),
        PingStatus: z.string().optional(),
        PlatformType: z.string().optional(),
        PlatformName: z.string().optional(),
        PlatformVersion: z.string().optional(),
        ResourceType: z.string().optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});
type Described = z.infer<typeof Described>;

const InventoryPage = z.looseObject({
  Entities: z
    .array(
      z.looseObject({
        Id: z.string().optional(),
        Data: z
          .record(
            z.string(),
            z.looseObject({
              ContentHash: z.string().optional(),
              CaptureTime: z.string().optional(),
              Content: z.array(z.unknown()).optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});
type InventoryPage = z.infer<typeof InventoryPage>;

const PatchStatesPage = z.looseObject({
  InstancePatchStates: z
    .array(
      z.looseObject({
        InstanceId: z.string().optional(),
        MissingCount: z.number().optional(),
        FailedCount: z.number().optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});
type PatchStatesPage = z.infer<typeof PatchStatesPage>;

const PatchesPage = z.looseObject({
  Patches: z
    .array(
      z.looseObject({
        KBId: z.string().optional(),
        Severity: z.string().optional(),
        State: z.string().optional(),
        CVEIds: z.string().optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});
type PatchesPage = z.infer<typeof PatchesPage>;

type Row = Record<string, unknown>;
function asRow(v: unknown): Row | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Row) : undefined;
}
function text(row: Row, key: string): string {
  const v = row[key];
  return typeof v === "string" ? v : "";
}

// rpm and deb: [epoch:]version[-release]. SSM writes the epoch as a number-like string, "0" or empty for none.
function evr(row: Row): string {
  const epoch = text(row, "Epoch");
  const version = text(row, "Version");
  const release = text(row, "Release");
  if (version === "") return "";
  const e = epoch !== "" && epoch !== "0" ? `${epoch}:` : "";
  return `${e}${version}${release === "" ? "" : `-${release}`}`;
}

function isoOf(s: string | undefined): IsoDateTime | undefined {
  if (s === undefined) return undefined;
  const ms = Date.parse(s);
  return Number.isNaN(ms) ? undefined : (new Date(ms).toISOString() as IsoDateTime);
}

interface Described1 {
  id: string;
  online: boolean;
  platform: Platform;
}

const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

export async function collectSsm(ctx: ScopeContext, deps: SsmDeps, input: SsmInput = {}): Promise<SsmResult> {
  if (ctx.region === "global") throw new RangeError("ssm collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const client = deps.clients.ssm(ctx.account, region);
  const receipt = new ReceiptBuilder("ssm", { account: ctx.account, region }, ctx.clock);
  const bucket = `ssm/${ctx.account}/${region}`;
  const counts: SsmCounts = {
    described: 0,
    read: 0,
    stale: 0,
    unmanaged: 0,
    unknown_os: 0,
    non_ec2: 0,
    budget_unread: 0,
    rows_reported: 0,
    rows_admitted: 0,
    rows_refused: 0,
    snaps: 0,
    patches_cut: 0,
  };
  const empty = (): SsmResult => ({
    receipt: receipt.finish(),
    instances: [],
    packages: [],
    patch_states: [],
    missing_patches: [],
    plan: planReads([], input.budget),
    read_order: [],
    counts,
  });

  // 1. Who is managed. The primary read: nothing fetched means FAILED and nothing else is attempted.
  const managed = new Map<string, Described1>();
  const described = await paginate<Described>(
    ctx,
    receipt,
    {
      api: "ssm:DescribeInstanceInformation",
      bucket,
      request: { MaxResults: DESCRIBE_PAGE },
      send: async (t) =>
        Described.parse(
          await client.send(new DescribeInstanceInformationCommand({ MaxResults: DESCRIBE_PAGE, NextToken: t })),
        ),
      nextToken: (o) => o.NextToken,
      items: (o) => o.InstanceInformationList?.length ?? 0,
      // Only counts are kept: the page itself is not evidence.
      body: (o) => ({ items: o.InstanceInformationList?.length ?? 0 }),
    },
    (env) => {
      for (const i of env.out.InstanceInformationList ?? []) {
        if (i.ResourceType !== undefined && i.ResourceType !== "EC2Instance") {
          counts.non_ec2 += 1;
          continue;
        }
        if (!isEc2InstanceId(i.InstanceId)) {
          counts.non_ec2 += 1;
          continue;
        }
        managed.set(i.InstanceId, {
          id: i.InstanceId,
          online: i.PingStatus === "Online",
          platform: platformOf(i.PlatformType, i.PlatformName, i.PlatformVersion),
        });
      }
    },
  );
  absorb(receipt, described, { primary: true, action: "ssm:DescribeInstanceInformation" as IamAction });
  counts.described = managed.size;
  if (receipt.isFailed) return empty();
  const listed = described.exhausted;

  const reads = new Map<string, InstanceRead>();
  const blank = (instance: string, read: SsmRead): InstanceRead => ({
    instance,
    read,
    reported: 0,
    admitted: 0,
    unchanged: false,
    refused_rows: 0,
    snaps: 0,
  });
  // Instances EC2 lists but SSM does not: unmanaged, only when SSM's own listing was complete.
  for (const id of input.known_instances ?? [])
    if (!managed.has(id) && isEc2InstanceId(id)) {
      reads.set(id, blank(id, listed ? "unmanaged" : "unfinished"));
      if (listed) counts.unmanaged += 1;
    }

  // 2. Which to read, and in what order: previous ranking first, then fair shares, outliers last.
  const candidates: Described1[] = [];
  for (const m of [...managed.values()].sort((a, b) => byteOrder(a.id, b.id))) {
    if (!m.online) {
      reads.set(m.id, {
        ...blank(m.id, "stale"),
        ecosystem: m.platform.eco === "windows" ? undefined : m.platform.eco,
      });
      counts.stale += 1;
    } else if (m.platform.eco === undefined) {
      reads.set(m.id, { ...blank(m.id, "complete"), unchanged: false });
      counts.unknown_os += 1;
    } else candidates.push(m);
  }
  const previous = input.previous ?? new Map<string, PreviousInstance>();
  const estimate = planReads(
    candidates.map((c) => {
      const p = previous.get(c.id);
      return {
        resource: c.id,
        reported: p?.reported ?? DEFAULT_ESTIMATE,
        priority: input.priority?.has(c.id) === true,
        family: `${c.platform.eco}\u0000${c.platform.distro ?? ""}`,
        content_hash: p?.content_hash,
      };
    }),
    input.budget,
  );
  // Within a tier the smaller (by the previous run's count) is read first, so a host that floods can never stand
  // between a small host and its read; the planner already put the ones it called outliers last.
  const order = [...estimate.resources]
    .sort((a, b) => a.tier - b.tier || a.reported - b.reported || byteOrder(a.resource, b.resource))
    .map((r) => r.resource);

  // 3. The heavy reads, one instance at a time, in that order.
  const perMax = input.budget?.perResourceMax ?? PER_RESOURCE_MAX;
  const readCeiling = 2 * (input.budget?.runMax ?? RUN_MAX);
  const seenHashes = new Set<string>();
  let spent = 0;
  let halted: StopReason | undefined;
  const raw = new Map<string, PackageRaw[]>();
  const readOrder: string[] = [];
  const byId = new Map(candidates.map((c) => [c.id, c]));

  for (const [i, id] of order.entries()) {
    const m = byId.get(id) as Described1;
    const unread = (read: SsmRead): void => {
      reads.set(id, { ...blank(id, read), ecosystem: m.platform.eco === "windows" ? undefined : m.platform.eco });
    };
    if (halted !== undefined) {
      unread(halted === "AccessDenied" ? "denied" : "unfinished");
      receipt.pagesSkipped(1);
      continue;
    }
    if (spent >= readCeiling) {
      unread("budget");
      counts.budget_unread += 1;
      receipt.partial("BudgetExhausted");
      receipt.undrained();
      continue;
    }
    if (ctx.budget.api_calls.remaining === 0) {
      halted = "ApiBudget";
      receipt.partial("BudgetExhausted");
      receipt.undrained();
      unread("unfinished");
      receipt.pagesSkipped(order.length - i - 1);
      continue;
    }
    const types: InventoryType[] = ["AWS:InstanceInformation", "AWS:Application"];
    if (m.platform.windows) types.push("AWS:WindowsUpdate");
    const r = await callOnce<InventoryPage>(ctx, receipt, {
      api: "ssm:GetInventory",
      bucket,
      request: { MaxResults: 1 },
      send: async () =>
        InventoryPage.parse(
          await client.send(
            new GetInventoryCommand({
              Filters: [{ Key: "AWS:InstanceInformation.InstanceId", Values: [id], Type: "Equal" }],
              ResultAttributes: inventoryAttributes(types),
              MaxResults: 1,
            }),
          ),
        ),
      // The package list is not evidence and is never hashed into a page: sizes only.
      body: (o) => ({ rows: rowCount(o) }),
      items: (o) => rowCount(o),
    });
    readOrder.push(id);
    if (!r.ok) {
      absorbSingle(receipt, r, { action: "ssm:GetInventory" as IamAction });
      const denied = r.stop === "AccessDenied";
      unread(denied ? "denied" : "unfinished");
      if (denied || FANOUT_HALTING.has(r.stop)) {
        halted = denied ? "AccessDenied" : r.stop;
        receipt.pagesSkipped(order.length - i - 1);
      }
      continue;
    }
    const read = readInstance(r.env.out, m, previous.get(id));
    const rowsHere = Math.min(read.rows.length, perMax);
    const hash = read.read.content_hash;
    if (hash === undefined || !seenHashes.has(hash)) spent += rowsHere;
    if (hash !== undefined) seenHashes.add(hash);
    reads.set(id, read.read);
    raw.set(id, read.rows);
    counts.read += 1;
    counts.rows_refused += read.read.refused_rows;
    counts.snaps += read.read.snaps;
  }

  // 4. The final plan over what the instances really reported, then the rows it admits.
  const plan = planReads(
    [...raw.keys()].map((id) => {
      const r = reads.get(id) as InstanceRead;
      const c = byId.get(id) as Described1;
      return {
        resource: id,
        reported: r.reported,
        priority: input.priority?.has(id) === true,
        family: `${c.platform.eco}\u0000${c.platform.distro ?? ""}`,
        content_hash: r.content_hash,
      };
    }),
    input.budget,
  );
  const packages: PackageRaw[] = [];
  for (const p of plan.resources) {
    const r = reads.get(p.resource) as InstanceRead;
    const rows = (raw.get(p.resource) as PackageRaw[]).slice(0, p.admitted);
    r.admitted = rows.length;
    if (p.partial) {
      // Read, but only part of the list is held: never `packages`, and the receipt says so.
      r.read = "budget";
      receipt.partial("BudgetExhausted");
      receipt.undrained();
    }
    counts.rows_reported += r.reported;
    counts.rows_admitted += rows.length;
    for (const row of rows) packages.push(row);
  }

  // 5. Patch Manager: counts for every read instance, the missing patches for those that have any.
  const patch = await readPatches(ctx, receipt, client, bucket, readOrder, counts, halted);

  const instances = [...reads.values()].sort((a, b) => byteOrder(a.instance, b.instance));
  return {
    receipt: receipt.finish(),
    instances,
    packages,
    patch_states: patch.states,
    missing_patches: patch.missing,
    plan,
    read_order: readOrder,
    counts,
  };
}

function rowCount(o: InventoryPage): number {
  let n = 0;
  for (const e of o.Entities ?? [])
    for (const t of [...Object.keys(e.Data ?? {})])
      if (t === "AWS:Application" || t === "AWS:WindowsUpdate") n += e.Data?.[t]?.Content?.length ?? 0;
  return n;
}

function readInstance(
  page: InventoryPage,
  m: Described1,
  prev: PreviousInstance | undefined,
): { read: InstanceRead; rows: PackageRaw[] } {
  const data = page.Entities?.[0]?.Data ?? {};
  const app = data["AWS:Application"];
  const win = data["AWS:WindowsUpdate"];
  const info = asRow(data["AWS:InstanceInformation"]?.Content?.[0]);
  // The instance's own report of its OS wins over the describe call when it names one.
  const platform =
    info === undefined
      ? m.platform
      : platformOf(
          m.platform.windows ? "Windows" : "Linux",
          text(info, "PlatformName") || undefined,
          text(info, "PlatformVersion") || undefined,
        );
  const eco = platform.eco ?? m.platform.eco;
  const base = {
    instance: m.id,
    ecosystem: eco === "windows" ? undefined : eco,
    windows: platform.windows || undefined,
  };
  if (app === undefined || eco === undefined) {
    return {
      read: { ...base, read: "unfinished", reported: 0, admitted: 0, unchanged: false, refused_rows: 0, snaps: 0 },
      rows: [],
    };
  }
  const captured = isoOf(app.CaptureTime);
  // One hash for what the instance sent: the Application list's, joined with the update list's on Windows.
  const hash = win?.ContentHash === undefined ? app.ContentHash : `${app.ContentHash ?? ""}+${win.ContentHash}`;
  // SSM lists snaps with the deb packages. A snap is not one: no distro advisory describes it and its version does not
  // compare.
  const listed = app.Content ?? [];
  const appRows = listed.filter((e) => !text(asRow(e) ?? {}, "PackageId").startsWith("pkg:snap/"));
  const snaps = listed.length - appRows.length;
  const winRows = win?.Content ?? [];
  const reported = appRows.length + winRows.length;
  if (hash !== undefined && prev?.content_hash === hash && prev.rows !== undefined) {
    return {
      read: {
        ...base,
        read: captured === undefined ? "unfinished" : "complete",
        captured_at: captured,
        content_hash: hash,
        reported: prev.rows.length,
        admitted: 0,
        unchanged: true,
        refused_rows: 0,
        snaps,
      },
      rows: [...prev.rows],
    };
  }
  const when = (captured ?? new Date(0).toISOString()) as IsoDateTime;
  const seen = new Set<string>();
  const rows: PackageRaw[] = [];
  let refused = 0;
  const take = (ecosystem: Ecosystem, name: string, version: string): void => {
    const p = packageRaw({
      resource: m.id,
      ecosystem,
      ...(ecosystem === "windows" || platform.distro === undefined ? {} : { distro: platform.distro }),
      name,
      version,
      source: "ssm",
      captured_at: when,
      reported_by: "instance",
    });
    if (p === null) refused += 1;
    else if (!seen.has(p.key)) {
      seen.add(p.key);
      rows.push(p);
    }
  };
  for (const e of appRows) {
    const row = asRow(e);
    if (row === undefined) refused += 1;
    else take(eco, text(row, "Name"), eco === "windows" ? text(row, "Version") : evr(row));
  }
  for (const e of winRows) {
    const row = asRow(e);
    // An installed update is a package named by its KB id; "installed" is the version, since Windows dates it, not
    // numbers it.
    if (row === undefined) refused += 1;
    else take("windows", text(row, "HotFixId"), "installed");
  }
  // Deterministic order: the cut at the budget must not depend on the order the instance listed its packages in.
  rows.sort((a, b) => byteOrder(a.key, b.key));
  return {
    read: {
      ...base,
      read: captured === undefined ? "unfinished" : "complete",
      captured_at: captured,
      content_hash: hash,
      reported,
      admitted: 0,
      unchanged: false,
      refused_rows: refused,
      snaps,
    },
    rows,
  };
}

async function readPatches(
  ctx: ScopeContext,
  receipt: ReceiptBuilder,
  client: SSMClient,
  bucket: string,
  instances: readonly string[],
  counts: SsmCounts,
  halted: StopReason | undefined,
): Promise<{ states: PatchState[]; missing: MissingPatch[] }> {
  const states: PatchState[] = [];
  const missing: MissingPatch[] = [];
  if (instances.length === 0 || halted === "ApiBudget" || (halted !== undefined && SCOPE_HALTING.has(halted)))
    return { states, missing };
  let stop: StopReason | undefined;
  for (let at = 0; at < instances.length && stop === undefined; at += PATCH_STATES_BATCH) {
    const batch = instances.slice(at, at + PATCH_STATES_BATCH);
    const out = await paginate<PatchStatesPage>(
      ctx,
      receipt,
      {
        api: "ssm:DescribeInstancePatchStates",
        bucket,
        request: { MaxResults: PATCH_STATES_BATCH },
        send: async (t) =>
          PatchStatesPage.parse(
            await client.send(
              new DescribeInstancePatchStatesCommand({
                InstanceIds: [...batch],
                MaxResults: PATCH_STATES_BATCH,
                NextToken: t,
              }),
            ),
          ),
        nextToken: (o) => o.NextToken,
        items: (o) => o.InstancePatchStates?.length ?? 0,
        body: (o) => ({ items: o.InstancePatchStates?.length ?? 0 }),
      },
      (env) => {
        for (const s of env.out.InstancePatchStates ?? [])
          if (isEc2InstanceId(s.InstanceId) && batch.includes(s.InstanceId))
            states.push({
              instance: s.InstanceId,
              missing_count: Math.max(0, Math.floor(s.MissingCount ?? 0)),
              failed_count: Math.max(0, Math.floor(s.FailedCount ?? 0)),
            });
      },
    );
    absorb(receipt, out, { action: "ssm:DescribeInstancePatchStates" as IamAction });
    if (out.stop !== undefined && FANOUT_HALTING.has(out.stop)) stop = out.stop;
    else if (out.stop === "AccessDenied") stop = out.stop;
  }
  states.sort((a, b) => byteOrder(a.instance, b.instance));
  for (const s of states) {
    if (stop !== undefined || s.missing_count === 0) continue;
    if (ctx.budget.api_calls.remaining === 0) {
      receipt.partial("BudgetExhausted");
      receipt.undrained();
      break;
    }
    let kept = 0;
    const out = await paginate<PatchesPage>(
      ctx,
      receipt,
      {
        api: "ssm:DescribeInstancePatches",
        bucket,
        request: { MaxResults: PATCHES_PAGE },
        send: async (t) =>
          PatchesPage.parse(
            await client.send(
              new DescribeInstancePatchesCommand({
                InstanceId: s.instance,
                Filters: [{ Key: "State", Values: ["Missing"] }],
                MaxResults: PATCHES_PAGE,
                NextToken: t,
              }),
            ),
          ),
        nextToken: (o) => (kept >= MISSING_PATCHES_MAX ? undefined : o.NextToken),
        items: (o) => o.Patches?.length ?? 0,
        // Titles and descriptions are third-party text and never kept; ids and CVEs only.
        body: (o) => ({ items: o.Patches?.length ?? 0 }),
      },
      (env) => {
        for (const p of env.out.Patches ?? []) {
          if (p.State !== undefined && p.State !== "Missing") continue;
          if (kept >= MISSING_PATCHES_MAX) {
            counts.patches_cut += 1;
            continue;
          }
          kept += 1;
          const cves = new Set<string>();
          for (const c of (p.CVEIds ?? "").split(",")) {
            const id = c.trim();
            if (!isCveId(id)) continue;
            if (cves.size >= CVES_PER_PATCH_MAX) break;
            cves.add(id);
          }
          const kb = p.KBId !== undefined && isPatchToken(p.KBId) ? p.KBId : undefined;
          missing.push({
            instance: s.instance,
            ...(kb === undefined ? {} : { patch_id: kb }),
            severity: (PATCH_SEVERITIES as readonly string[]).includes(p.Severity ?? "")
              ? (p.Severity as PatchSeverity)
              : "Unspecified",
            cve_ids: [...cves].sort(byteOrder),
          });
        }
      },
    );
    absorb(receipt, out, { action: "ssm:DescribeInstancePatches" as IamAction });
    if (kept >= MISSING_PATCHES_MAX) receipt.partial("BudgetExhausted");
    if (out.stop === "AccessDenied" || (out.stop !== undefined && FANOUT_HALTING.has(out.stop))) break;
  }
  return { states, missing };
}
