import { z } from "zod";
import type { JsonValue } from "../../model/primitives.js";
import { isImageDigest, type PackageRaw, packageRaw } from "../../vulns/inventory.js";
import type { Listed, ServiceSpec } from "./resource-policies.js";

// ECR reads (for V-023;: extends this file with the registry, image and scan reads).

export const ECR_LIST_LIMIT = 1000;

const opt = z.string().optional();
const nonEmpty = (v: string | undefined): v is string => typeof v === "string" && v !== "";
const loose = <T extends z.ZodRawShape>(shape: T) => z.looseObject(shape);
const Repositories = loose({
  repositories: z
    .array(
      loose({
        repositoryArn: opt,
        repositoryName: opt,
        registryId: opt,
        imageTagMutability: opt,
        imageScanningConfiguration: loose({ scanOnPush: z.boolean().optional() }).optional(),
        createdAt: z.union([z.date(), z.string()]).optional(),
      }),
    )
    .optional(),
  nextToken: opt,
});
const EcrPolicy = loose({ policyText: opt });

export const ECR_POLICY_SPEC: ServiceSpec = {
  collector: "ecr",
  subject: "repositories",
  list: {
    api: "ecr:DescribeRepositories",
    action: "ecr:DescribeRepositories",
    request: { maxResults: ECR_LIST_LIMIT },
  },
  policy: { api: "ecr:GetRepositoryPolicy", action: "ecr:GetRepositoryPolicy", request: {} },
  listed(out) {
    const o = Repositories.parse(out);
    const items = (o.repositories ?? []).flatMap((r): Listed[] => {
      if (!nonEmpty(r.repositoryArn) || !nonEmpty(r.repositoryName)) return [];
      const fields: Record<string, JsonValue> = {};
      if (nonEmpty(r.registryId)) fields.RegistryId = r.registryId;
      if (nonEmpty(r.imageTagMutability)) fields.ImageTagMutability = r.imageTagMutability;
      const scan = r.imageScanningConfiguration?.scanOnPush;
      if (scan !== undefined) fields.ScanOnPush = scan;
      if (r.createdAt !== undefined)
        fields.CreatedAt = r.createdAt instanceof Date ? r.createdAt.toISOString() : r.createdAt;
      return [{ arn: r.repositoryArn, target: r.repositoryName, name: r.repositoryName, fields }];
    });
    return { items, next: o.nextToken };
  },
  policyOf: (out) => EcrPolicy.parse(out).policyText ?? null,
  absentCodes: new Set(["RepositoryPolicyNotFoundException"]),
};

// ----: the registry, image and scan reads ----
//
// The tick never reads repository by repository: it reads the repositories ECR push events named (ecr-events.ts), each
// image by digest.

export const ECR_IMAGE_IDS_MAX = 100;
export const ECR_TAGS_MAX = 8;
export const ECR_FINDINGS_MAX = 2000;

export interface EcrReads {
  describeRegistry(): Promise<unknown>;
  getRegistryScanningConfiguration(): Promise<unknown>;
  describeRepositories(token: string | undefined): Promise<unknown>;
  // `digests` narrows the call (the tick); undefined lists the repository (the sweep).
  describeImages(
    repository: string,
    digests: readonly string[] | undefined,
    token: string | undefined,
  ): Promise<unknown>;
  describeImageScanFindings(repository: string, digest: string, token: string | undefined): Promise<unknown>;
  describePullThroughCacheRules(token: string | undefined): Promise<unknown>;
}

export type EcrScanType = "BASIC" | "ENHANCED";

export interface EcrRegistry {
  registryId?: string;
  scanType?: EcrScanType;
}

export interface EcrRepository {
  name: string;
  registryId: string;
  scanOnPush: boolean;
}

export interface EcrPtcRule {
  prefix: string;
  upstream: string;
}

export interface EcrImage {
  repository: string;
  registryId: string;
  digest: string;
  tags: string[];
  pushedAt?: string;
  lastPull?: string;
  scanStatus?: string;
  scanCompletedAt?: string;
  severityCounts: Record<string, number>;
  // Whether the registry scans this repository: absent when it was not read (a tick in a BASIC registry never lists
  // repositories, so it never learns scan-on-push), never a guessed false.
  scanning?: boolean;
}

export interface EcrFinding {
  // Validated advisory name (a token), else absent.
  id?: string;
  severity: string;
  // Untrusted: the package and version the finding names.
  package?: string;
  version?: string;
  // the OS package manager the finding's advisory page names, by its exact host (ADVISORY_HOSTS); absent when the host
  // is not one of them.
  ecosystem?: BasicEcosystem;
  distro?: string;
}

export type BasicEcosystem = "deb" | "rpm" | "apk";

// The advisory hosts basic scanning links its OS findings to, compared label for label after lower-casing the host.
export const ADVISORY_HOSTS: Readonly<Record<string, BasicEcosystem>> = {
  "security-tracker.debian.org": "deb",
  "ubuntu.com": "deb",
  "people.canonical.com": "deb",
  "alas.aws.amazon.com": "rpm",
  "access.redhat.com": "rpm",
  "security.alpinelinux.org": "apk",
};

// The host of an https URI, lower-cased: a loop over code units, never a pattern over the third party's text.
export function uriHost(uri: unknown): string | undefined {
  if (typeof uri !== "string" || uri.length > 512) return undefined;
  const scheme = "https://";
  if (uri.slice(0, scheme.length).toLowerCase() !== scheme) return undefined;
  let host = "";
  for (let i = scheme.length; i < uri.length; i++) {
    const c = uri.charCodeAt(i);
    if (c === 0x2f || c === 0x3f || c === 0x23) break;
    const lower = c >= 0x41 && c <= 0x5a ? c + 0x20 : c;
    const ok = (lower >= 0x61 && lower <= 0x7a) || (lower >= 0x30 && lower <= 0x39) || lower === 0x2e || lower === 0x2d;
    if (!ok) return undefined;
    host += String.fromCharCode(lower);
  }
  return host.length === 0 ? undefined : host;
}

export type EcrGapReason =
  | "budget"
  | "denied"
  | "error"
  | "no_scan"
  | "repository_gone"
  | "findings_truncated"
  // DescribeImageScanFindings answered, but not with a readable, COMPLETE, basic-scan page: nothing was read.
  | "findings_unread";

export interface EcrGap {
  reason: EcrGapReason;
  count: number;
}

export interface EcrRead {
  mode: "tick" | "sweep";
  registry: EcrRegistry;
  ptc: EcrPtcRule[];
  repositories: EcrRepository[];
  images: EcrImage[];
  findings: Map<string, { rows: EcrFinding[]; completedAt: string | undefined }>;
  gaps: EcrGap[];
  // True when the read finished with nothing cut, denied or failed.
  complete: boolean;
  calls: number;
}

const SCAN_STATUSES = new Set([
  "IN_PROGRESS",
  "COMPLETE",
  "FAILED",
  "UNSUPPORTED_IMAGE",
  "ACTIVE",
  "PENDING",
  "SCAN_ELIGIBILITY_EXPIRED",
  "FINDINGS_UNAVAILABLE",
]);
const SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNDEFINED"]);

function iso(v: unknown): string | undefined {
  const d = v instanceof Date ? v : typeof v === "string" || typeof v === "number" ? new Date(v) : undefined;
  return d !== undefined && !Number.isNaN(d.getTime()) ? d.toISOString() : undefined;
}

function isToken(s: unknown, max: number): s is string {
  if (typeof s !== "string" || s.length === 0 || s.length > max) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const ok =
      (c >= 0x30 && c <= 0x39) ||
      (c >= 0x41 && c <= 0x5a) ||
      (c >= 0x61 && c <= 0x7a) ||
      c === 0x2e ||
      c === 0x5f ||
      c === 0x2d ||
      c === 0x3a;
    if (!ok) return false;
  }
  return true;
}

const Registry = loose({ registryId: opt });
const ScanConfig = loose({ scanningConfiguration: loose({ scanType: opt }).optional(), registryId: opt });
const PtcRules = loose({
  pullThroughCacheRules: z.array(loose({ ecrRepositoryPrefix: opt, upstreamRegistryUrl: opt })).optional(),
  nextToken: opt,
});
const ImageDetails = loose({
  imageDetails: z
    .array(
      loose({
        registryId: opt,
        repositoryName: opt,
        imageDigest: opt,
        imageTags: z.array(z.string()).optional(),
        imagePushedAt: z.unknown().optional(),
        lastRecordedPullTime: z.unknown().optional(),
        imageScanStatus: loose({ status: opt }).optional(),
        imageScanFindingsSummary: loose({
          imageScanCompletedAt: z.unknown().optional(),
          findingSeverityCounts: z.record(z.string(), z.number()).optional(),
        }).optional(),
      }),
    )
    .optional(),
  nextToken: opt,
});
const ScanFindings = loose({
  imageScanStatus: loose({ status: opt }).optional(),
  imageScanFindings: loose({
    findings: z
      .array(
        loose({
          name: opt,
          severity: opt,
          uri: opt,
          attributes: z.array(loose({ key: opt, value: opt })).optional(),
        }),
      )
      .optional(),
    enhancedFindings: z.unknown().optional(),
    imageScanCompletedAt: z.unknown().optional(),
  }).optional(),
  nextToken: opt,
});

export function projectScanType(out: unknown): EcrScanType | undefined {
  const t = ScanConfig.safeParse(out);
  const v = t.success ? t.data.scanningConfiguration?.scanType : undefined;
  return v === "BASIC" || v === "ENHANCED" ? v : undefined;
}

export function projectPtcRules(out: unknown): { rules: EcrPtcRule[]; next: string | undefined } {
  const t = PtcRules.safeParse(out);
  if (!t.success) return { rules: [], next: undefined };
  const rules = (t.data.pullThroughCacheRules ?? []).flatMap((r): EcrPtcRule[] =>
    nonEmpty(r.ecrRepositoryPrefix) && nonEmpty(r.upstreamRegistryUrl)
      ? [{ prefix: r.ecrRepositoryPrefix, upstream: r.upstreamRegistryUrl }]
      : [],
  );
  return { rules, next: t.data.nextToken };
}

export function projectImages(
  out: unknown,
  scanning: (repository: string) => boolean | undefined,
): { images: EcrImage[]; next: string | undefined } {
  const t = ImageDetails.safeParse(out);
  if (!t.success) return { images: [], next: undefined };
  const images = (t.data.imageDetails ?? []).flatMap((d): EcrImage[] => {
    if (!nonEmpty(d.repositoryName) || !isImageDigest(d.imageDigest) || !nonEmpty(d.registryId)) return [];
    const status = d.imageScanStatus?.status;
    const counts: Record<string, number> = {};
    for (const [k, n] of Object.entries(d.imageScanFindingsSummary?.findingSeverityCounts ?? {}))
      if (SEVERITIES.has(k) && Number.isSafeInteger(n) && n >= 0) counts[k] = n;
    const pushed = iso(d.imagePushedAt);
    const pull = iso(d.lastRecordedPullTime);
    const done = iso(d.imageScanFindingsSummary?.imageScanCompletedAt);
    return [
      {
        repository: d.repositoryName,
        registryId: d.registryId,
        digest: d.imageDigest,
        tags: (d.imageTags ?? [])
          .filter((x) => x.length > 0 && x.length <= 128)
          .slice(0, ECR_TAGS_MAX)
          .sort(),
        ...(pushed !== undefined ? { pushedAt: pushed } : {}),
        ...(pull !== undefined ? { lastPull: pull } : {}),
        ...(status !== undefined && SCAN_STATUSES.has(status) ? { scanStatus: status } : {}),
        ...(done !== undefined ? { scanCompletedAt: done } : {}),
        severityCounts: counts,
        ...((): { scanning?: boolean } => {
          const v = scanning(d.repositoryName);
          return v === undefined ? {} : { scanning: v };
        })(),
      },
    ];
  });
  return { images, next: t.data.nextToken };
}

export function projectFindings(out: unknown): {
  // False when the page failed the schema: its findings were not read, so it must never stand for "none".
  parsed: boolean;
  // True when the page carries enhanced-scan results, which this projection does not read.
  enhanced: boolean;
  findings: EcrFinding[];
  status: string | undefined;
  completedAt?: string;
  next: string | undefined;
} {
  const t = ScanFindings.safeParse(out);
  if (!t.success) return { parsed: false, enhanced: false, findings: [], status: undefined, next: undefined };
  const findings = (t.data.imageScanFindings?.findings ?? []).map((f): EcrFinding => {
    const attr = (k: string): string | undefined => {
      const v = f.attributes?.find((a) => a.key === k)?.value;
      return typeof v === "string" && v.length > 0 && v.length <= 128 ? v : undefined;
    };
    const pkg = attr("package_name");
    const ver = attr("package_version");
    const host = uriHost(f.uri);
    const eco = host !== undefined && Object.hasOwn(ADVISORY_HOSTS, host) ? ADVISORY_HOSTS[host] : undefined;
    // A Debian update revision identifies the package build, not the image's distribution.
    const release =
      host === "security-tracker.debian.org" && ver !== undefined
        ? /^[0-9][0-9a-z.+:~]*-[0-9a-z.+~]*[+~]deb([1-9][0-9]?)u[0-9]+$/.exec(ver)?.[1]
        : undefined;
    return {
      ...(release === undefined ? {} : { distro: `debian-${release}` }),
      ...(isToken(f.name, 64) ? { id: f.name } : {}),
      severity: f.severity !== undefined && SEVERITIES.has(f.severity) ? f.severity : "UNDEFINED",
      ...(pkg !== undefined ? { package: pkg } : {}),
      ...(ver !== undefined ? { version: ver } : {}),
      ...(eco !== undefined ? { ecosystem: eco } : {}),
    };
  });
  const completedAt = iso(t.data.imageScanFindings?.imageScanCompletedAt);
  return {
    ...(completedAt === undefined ? {} : { completedAt }),
    parsed: t.data.imageScanFindings?.findings !== undefined,
    enhanced: t.data.imageScanFindings?.enhancedFindings !== undefined,
    findings,
    status: t.data.imageScanStatus?.status,
    next: t.data.nextToken,
  };
}

function projectRepositories(out: unknown): { repos: EcrRepository[]; next: string | undefined } {
  const t = Repositories.safeParse(out);
  if (!t.success) return { repos: [], next: undefined };
  const repos = (t.data.repositories ?? []).flatMap((r): EcrRepository[] =>
    nonEmpty(r.repositoryName) && nonEmpty(r.registryId)
      ? [
          {
            name: r.repositoryName,
            registryId: r.registryId,
            scanOnPush: r.imageScanningConfiguration?.scanOnPush === true,
          },
        ]
      : [],
  );
  return { repos, next: t.data.nextToken };
}

export type EcrReadRequest =
  | {
      mode: "tick";
      // Repository to the digests its push events named (ecr-events.ts PushPlan.repositories).
      pushed: ReadonlyMap<string, ReadonlySet<string>>;
      // Digests something runs: findings are read only for these.
      running: ReadonlySet<string>;
      maxCalls: number;
    }
  | {
      mode: "sweep";
      running: ReadonlySet<string>;
      // Repository to the digests that run from it. They and their findings are read first, so a large registry never
      // uses up the calls or the time before the images that serve something.
      runningIn?: ReadonlyMap<string, ReadonlySet<string>>;
      maxCalls: number;
      // Where given, each listed repository raises maxCalls by ECR_REPOSITORY_CALLS, up to this ceiling.
      callCeiling?: number;
    };

// The calls one more repository adds to a sweep that may grow: its image list, and one further page.
const ECR_REPOSITORY_CALLS = 2;
// Reads in the air at once within one registry.
const ECR_READS_AT_ONCE = 4;

const NOT_FOUND: ReadonlySet<string> = new Set([
  "RepositoryNotFoundException",
  "ScanNotFoundException",
  "ImageNotFoundException",
]);
// The account's signed call budget is spent, or the step's time ended the call (aws/ratelimit.ts): not a failed read.
const BUDGET_SPENT: ReadonlySet<string> = new Set(["BudgetExhaustedError", "AbortError"]);

/** Runs `read` over the items, `ECR_READS_AT_ONCE` at a time, and answers in the items' order. */
async function side<T, R>(items: readonly T[], read: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const lane = async (): Promise<void> => {
    for (let i = next++; i < items.length; i = next++) out[i] = await read(items[i] as T);
  };
  await Promise.all(Array.from({ length: Math.min(ECR_READS_AT_ONCE, items.length) }, lane));
  return out;
}

function errName(e: unknown): string {
  return typeof e === "object" && e !== null && typeof (e as { name?: unknown }).name === "string"
    ? (e as { name: string }).name
    : "";
}

/** `expired` says the reading time is over: no further call is made, and the gap says `budget`. */
export async function readEcr(
  reads: EcrReads,
  req: EcrReadRequest,
  expired: () => boolean = () => false,
): Promise<EcrRead> {
  const gaps = new Map<EcrGapReason, number>();
  const gap = (r: EcrGapReason, n = 1): void => {
    gaps.set(r, (gaps.get(r) ?? 0) + n);
  };
  let calls = 0;
  let denied = false;
  let maxCalls = req.maxCalls;
  const take = (): boolean => {
    if (calls >= maxCalls || expired()) return false;
    calls += 1;
    return true;
  };
  // Runs one call; undefined means it was not made or failed (the gap is recorded).
  const call = async <T>(f: () => Promise<T>, notFound?: EcrGapReason): Promise<T | undefined> => {
    if (denied) return undefined;
    if (!take()) {
      gap("budget");
      return undefined;
    }
    try {
      return await f();
    } catch (e) {
      const n = errName(e);
      if (n === "AccessDeniedException") {
        if (!denied) gap("denied");
        denied = true;
      } else if (notFound !== undefined && NOT_FOUND.has(n)) gap(notFound);
      else gap(BUDGET_SPENT.has(n) ? "budget" : "error");
      return undefined;
    }
  };

  const registry: EcrRegistry = {};
  if (req.mode === "sweep") {
    const r = await call(() => reads.describeRegistry());
    const p = Registry.safeParse(r);
    if (p.success && nonEmpty(p.data.registryId)) registry.registryId = p.data.registryId;
  }
  const sc = await call(() => reads.getRegistryScanningConfiguration());
  const scanType = projectScanType(sc);
  if (scanType !== undefined) registry.scanType = scanType;

  const ptc: EcrPtcRule[] = [];
  let tok: string | undefined;
  do {
    const out = await call(() => reads.describePullThroughCacheRules(tok));
    if (out === undefined) break;
    const p = projectPtcRules(out);
    ptc.push(...p.rules);
    tok = p.next;
  } while (tok !== undefined);

  const repositories: EcrRepository[] = [];
  if (req.mode === "sweep") {
    tok = undefined;
    do {
      const out = await call(() => reads.describeRepositories(tok));
      if (out === undefined) break;
      const p = projectRepositories(out);
      repositories.push(...p.repos);
      tok = p.next;
    } while (tok !== undefined);
    if (req.callCeiling !== undefined)
      maxCalls = Math.max(maxCalls, Math.min(req.callCeiling, maxCalls + ECR_REPOSITORY_CALLS * repositories.length));
  }
  const scanOnPush = new Map(repositories.map((r) => [r.name, r.scanOnPush]));
  // Stated only from what was read: ENHANCED scans every repository; otherwise the repository's own scan-on-push
  // setting, which only the sweep lists.
  const scanning = (repo: string): boolean | undefined => {
    if (registry.scanType === "ENHANCED" || scanOnPush.get(repo) === true) return true;
    if (registry.scanType === "BASIC" && scanOnPush.has(repo)) return false;
    return undefined;
  };

  const images: EcrImage[] = [];
  const held = new Set<string>();
  const keyOf = (i: EcrImage): string => `${i.repository}@${i.digest}`;
  const keep = (found: readonly EcrImage[]): void => {
    for (const i of found) {
      if (held.has(keyOf(i))) continue;
      held.add(keyOf(i));
      images.push(i);
    }
  };
  const readImages = async (repo: string, digests: readonly string[] | undefined): Promise<EcrImage[]> => {
    const found: EcrImage[] = [];
    let t: string | undefined;
    do {
      const out = await call(() => reads.describeImages(repo, digests, t), "repository_gone");
      if (out === undefined) return found;
      const p = projectImages(out, scanning);
      found.push(...p.images);
      t = p.next;
    } while (t !== undefined);
    return found;
  };
  // ECR refuses a whole list that names one deleted image, so a refused list is halved until the rest answers. An image
  // deleted from its repository while it runs has nothing left here to read.
  const readRunning = async (repo: string, digests: readonly string[]): Promise<EcrImage[]> => {
    const out = await call(() =>
      reads.describeImages(repo, digests, undefined).catch((e: unknown) => {
        if (NOT_FOUND.has(errName(e))) return null;
        throw e;
      }),
    );
    if (out === undefined) return [];
    if (out !== null) return projectImages(out, scanning).images;
    if (digests.length < 2) return [];
    const half = Math.ceil(digests.length / 2);
    return [...(await readRunning(repo, digests.slice(0, half))), ...(await readRunning(repo, digests.slice(half)))];
  };

  const findings: EcrRead["findings"] = new Map();
  // One image's findings; null when they were not all read (the gap is recorded).
  const readScan = async (img: EcrImage): Promise<{ list: EcrFinding[]; completedAt: string | undefined } | null> => {
    const list: EcrFinding[] = [];
    let t: string | undefined;
    let completedAt: string | undefined;
    do {
      const out = await call(() => reads.describeImageScanFindings(img.repository, img.digest, t), "no_scan");
      if (out === undefined) return null;
      const p = projectFindings(out);
      // Principle 7: a page that failed the schema, a scan not COMPLETE, or results in enhancedFindings are findings
      // never read; recording an empty list here would claim the scanner reports none.
      if (!p.parsed || p.status !== "COMPLETE" || p.enhanced) {
        gap("findings_unread");
        return null;
      }
      completedAt ??= p.completedAt;
      t = p.next;
      const size = list.length + p.findings.length;
      if (size > ECR_FINDINGS_MAX || (size === ECR_FINDINGS_MAX && t !== undefined)) {
        gap("findings_truncated");
        return null;
      }
      list.push(...p.findings);
    } while (t !== undefined);
    return { list, completedAt };
  };
  const asked = new Set<string>();
  const readFindings = async (): Promise<void> => {
    // Basic registries may omit scan metadata from DescribeImages. Ask for the scan by running digest.
    // An ENHANCED registry's findings are Inspector's (its source reads them); asking basic scanning for them answers
    // enhancedFindings, which is never read here, so every running image would be a gap that is not one.
    if (registry.scanType === "ENHANCED") return;
    const wanted = images.filter(
      (i) =>
        req.running.has(i.digest) &&
        !asked.has(keyOf(i)) &&
        (registry.scanType === "BASIC" || i.scanStatus === "COMPLETE"),
    );
    for (const i of wanted) asked.add(keyOf(i));
    const scans = await side(wanted, readScan);
    for (const [n, img] of wanted.entries()) {
      const scan = scans[n] ?? null;
      if (scan === null) continue;
      img.scanStatus = "COMPLETE";
      if (scan.completedAt !== undefined) img.scanCompletedAt = scan.completedAt;
      const prior = findings.get(img.digest);
      if (prior === undefined || (img.scanCompletedAt ?? "") > (prior.completedAt ?? ""))
        findings.set(img.digest, { rows: scan.list, completedAt: img.scanCompletedAt });
    }
  };

  const named = req.mode === "tick" ? req.pushed : (req.runningIn ?? new Map<string, ReadonlySet<string>>());
  const lists = [...named]
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .flatMap(([repo, set]) => {
      const all = [...set].sort();
      const parts: { repo: string; digests: string[] }[] = [];
      for (let i = 0; i < all.length; i += ECR_IMAGE_IDS_MAX)
        parts.push({ repo, digests: all.slice(i, i + ECR_IMAGE_IDS_MAX) });
      return parts;
    });
  const first = await side(lists, ({ repo, digests }) =>
    req.mode === "tick" ? readImages(repo, digests) : readRunning(repo, digests),
  );
  for (const found of first) keep(found);
  await readFindings();
  if (req.mode === "sweep") {
    for (const found of await side(repositories, (r) => readImages(r.name, undefined))) keep(found);
    await readFindings();
  }

  const list = [...gaps].map(([reason, count]) => ({ reason, count }));
  return {
    mode: req.mode,
    registry,
    ptc,
    repositories,
    images,
    findings,
    gaps: list,
    complete: list.length === 0,
    calls,
  };
}

/**
 * basic scanning's findings as package rows of the images they were read for ("basic-scanning findings (OS packages)
 * where Inspector is off").
 */
export function ecrBasicPackages(read: Pick<EcrRead, "findings">): {
  rows: PackageRaw[];
  unusable: number;
} {
  const rows = new Map<string, PackageRaw>();
  let unusable = 0;
  for (const [digest, scan] of [...read.findings].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const at = scan.completedAt;
    for (const f of scan.rows) {
      if (f.package === undefined || f.version === undefined || f.ecosystem === undefined || at === undefined) {
        unusable += 1;
        continue;
      }
      const row = packageRaw({
        resource: digest,
        ecosystem: f.ecosystem,
        distro: f.distro,
        name: f.package,
        version: f.version,
        source: "ecr_basic",
        captured_at: at as PackageRaw["captured_at"],
        reported_by: "scanner",
      });
      if (row === null || f.distro === undefined) unusable += 1;
      if (row !== null) rows.set(row.key, row);
    }
  }
  return { rows: [...rows.values()], unusable };
}
