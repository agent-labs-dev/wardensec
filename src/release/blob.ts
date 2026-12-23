import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import type { ChartFiles } from "../chart/render-lite.js";
import { checkEcsChart, ECS_WORKLOADS_FILE } from "./ecs-chart.js";
import { readTar, TarError } from "./tar.js";
import type { ReleaseText } from "./text.js";
import type { VerifiedRelease } from "./verify.js";

// The release's chart archive, read with bounds.

export class ChartArchiveError extends Error {}

/** The archive as published: the gate reads no larger one. */
export const MAX_CHART_BYTES = 4 * 1024 * 1024;
/** What the archive may unpack to: a gzip that inflates past this is refused, not read. */
export const MAX_CHART_UNPACKED = 32 * 1024 * 1024;
const MAX_ENTRIES = 4096;
const CHART_PREFIX = "wardensec/";

export const ECS_NETWORK_FILE = "runtime/ecs-network-v1.yaml";
const TEMPLATE = /^templates\/[A-Za-z0-9][A-Za-z0-9._-]*$/;

const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

function untar(tgz: Uint8Array) {
  const bytes = Buffer.from(tgz);
  let tar: Buffer;
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) {
    try {
      tar = gunzipSync(bytes, { maxOutputLength: MAX_CHART_UNPACKED });
    } catch {
      throw new ChartArchiveError("the chart archive does not inflate within the bound");
    }
  } else {
    tar = bytes;
  }
  if (tar.length > MAX_CHART_UNPACKED) throw new ChartArchiveError("the chart archive unpacks past the bound");
  try {
    const entries = readTar(tar);
    if (entries.length > MAX_ENTRIES) throw new ChartArchiveError("the chart archive holds too many entries");
    return entries;
  } catch (e) {
    if (e instanceof TarError) throw new ChartArchiveError(`the chart archive is not read: ${e.message}`);
    throw e;
  }
}

/** Read one opaque regular member without changing the files Helm renders. */
export function chartMemberOf(tgz: Uint8Array, tgzSha256: string, path: string): Buffer | null {
  const entries = verifiedChartEntries(tgz, tgzSha256).filter((entry) => entry.path === `${CHART_PREFIX}${path}`);
  if (entries.length > 1 || entries.some((entry) => entry.type !== "file")) {
    throw new ChartArchiveError("the chart member is ambiguous or is not a regular file");
  }
  return entries[0]?.data ?? null;
}

function verifiedChartEntries(tgz: Uint8Array, tgzSha256: string) {
  if (tgz.length > MAX_CHART_BYTES)
    throw new ChartArchiveError("the chart archive is larger than the install service reads");
  if (sha256(tgz) !== tgzSha256) throw new ChartArchiveError("the archive is not the release's chart");
  return untar(tgz);
}

/**
 * The chart files of the archive the release names, and only of it: the bytes must hash to the release's chart line,
 * and the archive must hold Chart.yaml, values.yaml, values.schema.json and regular files directly under templates/.
 */
function readChart(tgz: Uint8Array, tgzSha256: string) {
  const files = new Map<string, Buffer>();
  for (const e of verifiedChartEntries(tgz, tgzSha256)) {
    if (!e.path.startsWith(CHART_PREFIX)) continue;
    const name = e.path.slice(CHART_PREFIX.length);
    if (e.type !== "file") {
      if (TEMPLATE.test(name)) throw new ChartArchiveError(`${name}: not a regular file`);
      continue;
    }
    if (files.has(name)) throw new ChartArchiveError(`${name}: duplicate chart entry`);
    files.set(name, e.data);
  }
  const need = (name: string): string => {
    const f = files.get(name);
    if (f === undefined) throw new ChartArchiveError(`${name} missing from the chart`);
    return f.toString("utf8");
  };
  const templates = new Map<string, string>();
  for (const [name, text] of [...files].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (TEMPLATE.test(name)) templates.set(name.slice("templates/".length), text.toString("utf8"));
  }
  if (templates.size === 0) throw new ChartArchiveError("the chart holds no templates");
  const chart = {
    chartYaml: need("Chart.yaml"),
    valuesYaml: need("values.yaml"),
    schemaJson: need("values.schema.json"),
    templates,
  };
  return { chart, workloads: files.get(ECS_WORKLOADS_FILE)?.toString("utf8"), network: files.get(ECS_NETWORK_FILE) };
}

export function chartFilesOf(tgz: Uint8Array, tgzSha256: string, image?: ReleaseText["image"]): ChartFiles {
  const { chart, workloads } = readChart(tgz, tgzSha256);
  checkEcsChart(chart, workloads, image);
  return chart;
}

/** The chart archive's file name in a release: `warden-<chart version>.tgz`. */
export function chartArchiveName(version: string): string {
  if (!/^[0-9A-Za-z.+-]{1,64}$/.test(version)) throw new ChartArchiveError("not a chart version");
  return `warden-${version}.tgz`;
}

/** ECS adapters must use actual signed chart bytes and the already verified release, never a loose JSON file.
 * This is a prerequisite contract only; it does not authorize task execution. */
export function requireEcsWorkloads(tgz: Uint8Array, release: VerifiedRelease): Buffer {
  const { chart, workloads } = readChart(tgz, release.text.chart.tgz_sha256);
  const checked = checkEcsChart(chart, workloads, release.text.image);
  if (!checked) throw new ChartArchiveError("ECS workload manifest missing");
  return checked;
}

/** The network is an opaque chart member to older verifiers and EKS renders. */
export function requireEcsNetworkTemplate(tgz: Uint8Array, release: VerifiedRelease): Buffer {
  const { network } = readChart(tgz, release.text.chart.tgz_sha256);
  if (!network) throw new ChartArchiveError("ECS owned network template missing from the verified release chart");
  return network;
}
