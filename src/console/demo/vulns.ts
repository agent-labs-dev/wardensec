import { createHash } from "node:crypto";
import type { Advisory } from "../../advisories/format.js";
import { identityOf } from "../../advisories/format.js";
import type { KnowledgeRecord } from "../../model/knowledge.js";
import { computeAnswers } from "../../vulns/answers-view.js";
import { advisoryModelFromRun, productsFromRun, resourceModelFromRun, whereFromRun } from "../../vulns/detail.js";
import type { ResourceReads } from "../../vulns/knowledge.js";
import { type Basis, CONFIDENCE_OF, type Target } from "../../vulns/match/confidence.js";
import type { FeedRecord } from "../../vulns/match/index.js";
import type { VulnMatch } from "../../vulns/match/shape.js";
import type { OpenState } from "../../vulns/open.js";
import { vulnPageModel } from "../../vulns/page-model.js";
import type { VulnInventoryDoc, VulnViewDoc } from "../../vulns/read.js";
import type { VulnFacts, VulnItem, VulnLifeFact, VulnUpdate } from "../../vulns/view.js";
import { CLUSTERS } from "../__fixtures__/big-board.js";
import { demoInstanceId, demoUlid, PROD, PROD_ALIAS, sha } from "../__fixtures__/demo-plans.js";
import type { AdvisoryPageModel, ResourcePageModel, VulnDetailReader, WhereAnswer } from "../model/vuln-detail.js";
import type { LongTailRow, VulnPageModel, VulnUnitView } from "../model/vulns.js";

// The public demo's vulnerability set: a small estate with a finding in every band and an answer of every kind, built
// the way a run builds one. A public advisory's facts are copied from the release baseline, never written from memory .

const DAY = 86_400_000;
// The attack account, under the alias every other page gives it.
const ACCOUNT = PROD;
const [, REGION, CLUSTER] = CLUSTERS[2];
const OTHER_REGION = "ap-southeast-2";
const RUN_ID = demoUlid(Date.UTC(2026, 9, 30, 6), "demo-vulns-run");
const SHA = sha("demo-vulns-feed-head");
const instanceId = demoInstanceId;
const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const hash = (s: string): Buffer => createHash("sha256").update(s).digest();
/** A stable evidence id for a demo resource: `e/` and twelve base58 characters taken from the key's hash. */
export function demoEid(key: string): string {
  const b = hash(`demo-resource:${key}`);
  return `e/${Array.from({ length: 12 }, (_, i) => BASE58[(b[i] ?? 0) % 58]).join("")}`;
}

const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const day = (ms: number): string => iso(ms).slice(0, 10);

export const DEMO_FICTIONAL = "WD-DEMO-0001";

interface AdvDef {
  id: string;
  /** The picker that chooses a baseline record for this slot; absent for an item with no public counterpart. */
  pick?: (a: Advisory) => boolean;
  title: string;
  /** The feed identity the matches stand on, and the version that fixes it. */
  identity: string;
  fixed: string;
  /** Hours before "now" that the group reached the feed. */
  fed_ago_h: number;
  kev_days_ago?: number;
  curated?: "active" | "poc";
  epss?: number;
  refs?: "metasploit" | "nuclei" | "exploitdb" | "curated";
  impact?: Advisory["impact"];
  kind?: Advisory["kind"];
  sources?: Advisory["affects"][number]["fixed_sources"];
  aliases?: readonly string[];
}

const titleMatch =
  (...words: string[]) =>
  (a: Advisory): boolean =>
    words.every((w) => a.title.toLowerCase().includes(w));

const SLOTS: readonly AdvDef[] = [
  {
    id: "WD-DEMO-0002",
    pick: (a) =>
      a.kind === "vuln" && titleMatch("ingress")(a) && a.impact === "takeover" && a.exploitation.refs.length > 0,
    title: "Remote code execution in the example ingress controller",
    identity: "image:platform/ingress-controller",
    fixed: "1.9.5",
    fed_ago_h: 52,
    impact: "takeover",
    epss: 640,
    refs: "metasploit",
    sources: ["osv", "ghsa"],
  },
  {
    id: DEMO_FICTIONAL,
    title: "Code execution in the PHP image's bundled interpreter",
    identity: "cpe:php:php",
    fixed: "8.3.9",
    fed_ago_h: 5,
    curated: "active",
    impact: "takeover",
    sources: ["curated"],
  },
  {
    id: "WD-DEMO-0003",
    pick: (a) =>
      a.kind === "vuln" &&
      a.exploitation.kev !== undefined &&
      a.affects.some((x) => "purl" in x.target && x.target.purl.startsWith("pkg:maven/")) &&
      titleMatch("log")(a),
    title: "Remote code execution in a Java logging library",
    identity: "purl:pkg:maven/org.example.logging:logging-core",
    fixed: "2.17.1",
    fed_ago_h: 24 * 40,
    kev_days_ago: 2,
    impact: "takeover",
    epss: 880,
    sources: ["osv", "ghsa"],
    aliases: ["GHSA-c9fj-m2q7-wrvx"],
  },
  {
    id: "WD-DEMO-0004",
    pick: (a) => a.kind === "malicious" && a.affects.some((x) => (x.artefacts?.length ?? 0) > 0),
    title: "Malicious code in an npm package version",
    identity: "purl:pkg:npm/sample-formatter",
    fixed: "3.2.1",
    fed_ago_h: 30,
    kind: "malicious",
    impact: "takeover",
    sources: ["osv"],
  },
  {
    id: "WD-DEMO-0005",
    title: "Kubernetes control plane version in extended support",
    identity: "k8s:kube-apiserver",
    fixed: "1.32.0",
    fed_ago_h: 24 * 60,
    kind: "lifecycle",
    sources: ["aws_lifecycle"],
  },
  {
    id: "WD-DEMO-0006",
    title: "PostgreSQL minor version with pending security fixes",
    identity: "aws_engine:rds/postgres",
    fixed: "16.4",
    fed_ago_h: 24 * 20,
    sources: ["aws_bulletin"],
  },
  {
    id: "WD-DEMO-0007",
    title: "ElastiCache security service update",
    identity: "aws_engine:elasticache/redis",
    fixed: "7.1.4",
    fed_ago_h: 24 * 15,
    sources: ["aws_bulletin"],
  },
  {
    id: "WD-DEMO-0008",
    title: "Lambda runtime past its deprecation date",
    identity: "cpe:lambda:python3.9",
    fixed: "3.12",
    fed_ago_h: 24 * 90,
    kind: "lifecycle",
    sources: ["aws_lifecycle"],
  },
  {
    id: "WD-DEMO-0009",
    title: "Machine image older than 400 days",
    identity: "os:ubuntu/22.04",
    fixed: "22.04.5",
    fed_ago_h: 24 * 100,
    kind: "lifecycle",
    sources: ["endoflife"],
  },
  {
    id: "WD-DEMO-0010",
    title: "Malicious code in an npm package with the name of a private package",
    identity: "purl:pkg:npm/@storefront/build-tools",
    fixed: "4.2.7",
    fed_ago_h: 70,
    kind: "malicious",
    impact: "takeover",
    sources: ["osv"],
  },
  {
    id: "WD-DEMO-0011",
    title: "Heap overflow in an OS package, fixed in the distribution's update",
    identity: "purl:pkg:deb/ubuntu/libexample?distro=ubuntu-24.04",
    fixed: "2.4-1ubuntu1.2",
    fed_ago_h: 24 * 12,
    impact: "partial",
    sources: ["ubuntu"],
  },
];

const LONG_TAIL_ADVISORIES = 45;
const LONG_TAIL_ECO = ["npm", "pypi", "golang", "gem"] as const;
const ltId = (i: number): string => `WD-DEMO-${String(100 + i).padStart(4, "0")}`;
// Invented package names, one list per ecosystem, and the kinds of flaw a lower-priority advisory names: each advisory
// reads as its own, and none names a real package.
const LT_PACKAGES: Readonly<Record<(typeof LONG_TAIL_ECO)[number], readonly string[]>> = {
  npm: ["form-parse-lite", "tiny-yaml-loader", "url-joiner", "date-pick-core", "deep-merge-x", "csv-stream-kit"],
  pypi: ["pdfslicer", "markup-clean", "tarpit-utils", "jsonpath-lite", "imgthumb", "cron-expr"],
  golang: ["httpmux-extra", "tomlwire", "zipwalk", "slogfmt", "retryhttp", "certpin"],
  gem: ["sanitize-lite", "yaml-safe-load", "rack-tinycache", "csv-importer", "mail-header", "zip-stream"],
};
const LT_FLAWS = [
  "path traversal in archive extraction",
  "regular-expression denial of service",
  "prototype pollution through merged options",
  "unbounded memory use on a crafted input",
  "header injection through unescaped newlines",
  "open redirect in a URL helper",
  "cross-site scripting in an error page",
  "timing leak in a token comparison",
  "XML external entity read",
] as const;
const ltPackage = (i: number): string => {
  const eco = LONG_TAIL_ECO[i % 4] ?? "npm";
  const names = LT_PACKAGES[eco];
  return names[Math.floor(i / 4) % names.length] as string;
};
const ltDef = (i: number): AdvDef => ({
  id: ltId(i),
  title: `${ltPackage(i)}: ${LT_FLAWS[i % LT_FLAWS.length]}`,
  identity: `purl:pkg:${LONG_TAIL_ECO[i % 4]}/${ltPackage(i)}`,
  fixed: `1.${i % 9}.${(i % 5) + 1}`,
  fed_ago_h: 24 * (30 + i),
  impact: "partial",
  sources: ["osv"],
});

type Exposure = VulnFacts["exposure"];
type Power = VulnFacts["power"];
type Running = VulnFacts["running"];

interface ResDef {
  key: string;
  resource: string;
  digest?: string;
  exposure: Exposure;
  power: Power;
  running: Running;
  read: "scanner" | "ssm" | "platform" | "none";
}

const arn = (service: string, rest: string, region: string = REGION): string =>
  `arn:aws:${service}:${region}:${ACCOUNT}:${rest}`;
const digest = (n: number): string => `sha256:${n.toString(16).padStart(2, "0").repeat(32)}`;

const RES: readonly ResDef[] = [
  {
    key: "ingress",
    resource: arn("ecr", "repository/ingress-controller"),
    digest: digest(0xa1),
    exposure: "internet",
    power: "admin_or_jewel",
    running: "running",
    read: "scanner",
  },
  {
    key: "php",
    resource: arn("ecr", "repository/storefront-php"),
    digest: digest(0xa2),
    exposure: "internet",
    power: "data",
    running: "running",
    read: "scanner",
  },
  {
    key: "cron",
    resource: arn("ecr", "repository/storefront-cron"),
    digest: digest(0xa3),
    exposure: "inside",
    power: "little",
    running: "running",
    read: "scanner",
  },
  {
    key: "batch",
    resource: arn("ecr", "repository/batch-reports"),
    digest: digest(0xa4),
    exposure: "inside",
    power: "data",
    running: "running",
    read: "scanner",
  },
  {
    key: "ssmhost",
    resource: instanceId("ssmhost"),
    exposure: "inside",
    power: "little",
    running: "running",
    read: "ssm",
  },
  { key: "ami", resource: instanceId("ami"), exposure: "inside", power: "little", running: "running", read: "ssm" },
  {
    key: "podimg",
    resource: arn("ecr", "repository/checkout-web"),
    digest: digest(0xa5),
    exposure: "internet",
    power: "data",
    running: "running",
    read: "scanner",
  },
  {
    key: "buildimg",
    resource: arn("ecr", "repository/build-tools"),
    digest: digest(0xa6),
    exposure: "not_running",
    power: "little",
    running: "registry_only",
    read: "scanner",
  },
  {
    key: "private",
    resource: arn("ecr", "repository/storefront-tooling"),
    digest: digest(0xa7),
    exposure: "inside",
    power: "little",
    running: "running",
    read: "scanner",
  },
  {
    key: "eks",
    resource: arn("eks", `cluster/${CLUSTER}`),
    exposure: "inside",
    power: "admin_or_jewel",
    running: "running",
    read: "platform",
  },
  {
    key: "rds",
    resource: arn("rds", "db:orders-db"),
    exposure: "inside",
    power: "data",
    running: "running",
    read: "platform",
  },
  {
    key: "cache",
    resource: arn("elasticache", "cluster:sessions"),
    exposure: "inside",
    power: "little",
    running: "running",
    read: "platform",
  },
  {
    key: "lambda",
    resource: arn("lambda", "function:thumbnailer"),
    exposure: "inside",
    power: "little",
    running: "running",
    read: "scanner",
  },
  {
    key: "dark",
    resource: arn("lambda", "function:edge-router", OTHER_REGION),
    exposure: "unknown",
    power: "little",
    running: "running",
    read: "none",
  },
  ...Array.from(
    { length: 12 },
    (_, i): ResDef => ({
      key: `lt${i}`,
      resource: arn("ecr", `repository/service-${String.fromCharCode(97 + i)}`),
      digest: digest(0xb0 + i),
      exposure: "inside",
      power: "little",
      running: "running",
      read: "scanner",
    }),
  ),
];

interface MatchDef {
  res: string;
  adv: string;
  basis: Basis;
  target: Target;
  installed: string;
  reported_by: VulnMatch["reported_by"];
  source: VulnMatch["source"];
  exploited?: VulnFacts["exploited"];
  strength?: VulnFacts["strength"];
  impact?: VulnFacts["impact"];
  malicious?: VulnFacts["malicious"];
  life?: VulnItem["life"];
  epss?: number;
}

const MATCHES: readonly MatchDef[] = [
  {
    res: "ingress",
    adv: "WD-DEMO-0002",
    basis: "ecosystem_advisory",
    target: "image",
    installed: "1.9.4",
    reported_by: "scanner",
    source: "inspector",
    exploited: "public",
    strength: "public",
    impact: "takeover",
    epss: 640,
  },
  {
    res: "php",
    adv: DEMO_FICTIONAL,
    basis: "declared_image",
    target: "image",
    installed: "8.3.1",
    reported_by: "scanner",
    source: "declared",
    exploited: "wild",
    strength: "curated",
    impact: "takeover",
  },
  {
    res: "batch",
    adv: "WD-DEMO-0003",
    basis: "ecosystem_advisory",
    target: "package",
    installed: "2.14.1",
    reported_by: "scanner",
    source: "inspector",
    exploited: "wild",
    strength: "kev",
    impact: "takeover",
    epss: 880,
  },
  {
    res: "podimg",
    adv: "WD-DEMO-0004",
    basis: "malicious_artefact_hash",
    target: "package",
    installed: "3.2.0",
    reported_by: "scanner",
    source: "sbom",
    malicious: "artefact",
    impact: "takeover",
  },
  {
    res: "buildimg",
    adv: "WD-DEMO-0004",
    basis: "malicious_artefact_hash",
    target: "package",
    installed: "3.2.0",
    reported_by: "scanner",
    source: "sbom",
    malicious: "artefact",
    impact: "takeover",
  },
  {
    res: "private",
    adv: "WD-DEMO-0010",
    basis: "malicious_name_only",
    target: "package",
    installed: "9.9.8",
    reported_by: "scanner",
    source: "sbom",
    malicious: "name_only",
    impact: "takeover",
  },
  {
    res: "eks",
    adv: "WD-DEMO-0005",
    basis: "k8s_advisory",
    target: "k8s",
    installed: "1.29",
    reported_by: "aws",
    source: "platform",
    life: { eos_soon_or_past: true },
  },
  {
    res: "rds",
    adv: "WD-DEMO-0006",
    basis: "aws_engine_advisory",
    target: "engine",
    installed: "16.2",
    reported_by: "aws",
    source: "platform",
    life: { aws_update_waiting: true },
  },
  {
    res: "cache",
    adv: "WD-DEMO-0007",
    basis: "aws_engine_advisory",
    target: "engine",
    installed: "7.1.2",
    reported_by: "aws",
    source: "platform",
    life: { aws_update_waiting: true },
  },
  {
    res: "lambda",
    adv: "WD-DEMO-0008",
    basis: "ecosystem_advisory",
    target: "package",
    installed: "3.9",
    reported_by: "aws",
    source: "platform",
    life: { eos_soon_or_past: true },
  },
  {
    res: "ami",
    adv: "WD-DEMO-0009",
    basis: "distro_advisory",
    target: "package",
    installed: "22.04.1",
    reported_by: "instance",
    source: "ssm",
    life: { eos_soon_or_past: true },
  },
  {
    res: "ssmhost",
    adv: "WD-DEMO-0011",
    basis: "distro_advisory",
    target: "package",
    installed: "2.4-1ubuntu1.1",
    reported_by: "instance",
    source: "ssm",
    impact: "partial",
  },
  // The long tail: twenty-five of the forty-five low advisories on each of twelve images, three hundred rows.
  ...Array.from({ length: 12 }, (_, r) =>
    Array.from({ length: 25 }, (_, k): MatchDef => {
      const i = (r * 7 + k) % LONG_TAIL_ADVISORIES;
      return {
        res: `lt${r}`,
        adv: ltId(i),
        basis: "ecosystem_advisory",
        target: "package",
        installed: `1.${i % 9}.0`,
        reported_by: "scanner",
        source: "inspector",
        impact: "partial",
      };
    }),
  ).flat(),
];

// The same pair twice is one match: the stride above can land twice on one advisory for one image.
const uniqueMatches = (): MatchDef[] => {
  const seen = new Set<string>();
  return MATCHES.filter((m) => {
    const k = `${m.res}\u0000${m.adv}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
};

export interface DemoOptions {
  readonly now_ms: number;
  /** Records of the release baseline: a slot with a picker takes the first record its picker chooses. */
  readonly baseline?: readonly Advisory[];
}

interface Resolved {
  def: AdvDef;
  /** The id a page shows: the baseline record's, or the slot's fictional id. */
  id: string;
  title: string;
  fixed: string;
  identity: string;
  real: boolean;
  kev_added: string | null;
  epss: number | null;
  refs: Advisory["exploitation"]["refs"];
  aliases: Advisory["aliases"];
  published: string;
  first_in_feed: string;
  fixed_sources: readonly string[];
  impact: Advisory["impact"];
  kind: Advisory["kind"];
}

function resolveSlot(def: AdvDef, o: DemoOptions): Resolved {
  const fed = iso(o.now_ms - def.fed_ago_h * 3_600_000);
  const fictional: Resolved = {
    def,
    id: def.id,
    title: def.title,
    fixed: def.fixed,
    identity: def.identity,
    real: false,
    kev_added: def.kev_days_ago === undefined ? null : day(o.now_ms - def.kev_days_ago * DAY),
    epss: def.epss ?? null,
    refs: def.refs === undefined ? [] : [{ source: def.refs, date: day(o.now_ms - 2 * DAY) }],
    aliases: (def.aliases ?? []).map((id) => ({ id, edge: "github_reviewed" as const })),
    published: fed,
    first_in_feed: fed,
    fixed_sources: def.sources ?? [],
    impact: def.impact ?? "unknown",
    kind: def.kind ?? "vuln",
  };
  const picked = def.pick === undefined ? undefined : o.baseline?.find(def.pick);
  if (picked === undefined) return fictional;
  const affect = picked.affects[0];
  const fixedVersion = affect?.ranges.find((r) => r.fixed !== undefined)?.fixed;
  return {
    ...fictional,
    id: picked.id,
    title: picked.title,
    real: true,
    identity: affect === undefined ? def.identity : identityOf(affect.target),
    fixed: fixedVersion ?? def.fixed,
    kev_added: picked.exploitation.kev?.added ?? null,
    epss: picked.epss?.score ?? null,
    refs: picked.exploitation.refs,
    aliases: picked.aliases,
    published: picked.published,
    first_in_feed: picked.first_in_feed,
    fixed_sources: affect?.fixed_sources ?? [],
    impact: picked.impact,
    kind: picked.kind,
  };
}

export interface DemoVulns {
  readonly page: VulnPageModel;
  readonly reader: VulnDetailReader;
  /** Every advisory id the set shows, and how many of them came from the baseline. */
  readonly advisories: readonly string[];
  readonly real: number;
  readonly handles: readonly string[];
}

function inventoryOf(r: ResDef, matches: readonly MatchDef[], adv: ReadonlyMap<string, Resolved>): InventoryRow {
  const packages: InventoryRow["packages"][number][] = [];
  const platforms: InventoryRow["platforms"][number][] = [];
  for (const m of matches.filter((x) => x.res === r.key)) {
    const a = adv.get(m.adv);
    if (a === undefined) continue;
    const id = a.identity;
    if (id.startsWith("purl:pkg:")) {
      const rest = id.slice("purl:pkg:".length);
      const slash = rest.indexOf("/");
      const ecosystem = rest.slice(0, slash) as "npm" | "pypi" | "maven" | "golang" | "gem" | "deb";
      const name = rest.slice(slash + 1).split("?")[0] ?? "";
      packages.push({
        kind: "package",
        purl: {
          ecosystem,
          name: ecosystem === "deb" ? name.split("/").slice(1).join("/") : name,
          version: m.installed,
          ...(ecosystem === "deb" ? { distro: "ubuntu-24.04" } : {}),
        },
        source: m.source === "ssm" ? "ssm" : "inspector",
        reported_by: m.reported_by === "instance" ? "instance" : "scanner",
      });
    } else if (id.startsWith("cpe:")) {
      packages.push({
        kind: "binary",
        cpe: id.slice(4),
        version: m.installed,
        source: "inspector",
        reported_by: "scanner",
      });
    } else {
      const [cls, name] = id.split(":") as [string, string];
      platforms.push({
        resource: r.resource,
        identity_class: cls === "aws_engine" ? "aws_engine" : cls === "k8s" ? "k8s" : cls === "os" ? "os" : "cpe",
        name,
        version: m.installed,
        reported_by: "aws",
      });
    }
  }
  // Every image also holds what it is made of, so "Where do we run ...?" has more than the vulnerable component.
  if (r.read === "scanner" && r.digest !== undefined && r.key.startsWith("lt")) {
    packages.push({
      kind: "package",
      purl: { ecosystem: "npm", name: "left-pad", version: "1.3.0" },
      source: "inspector",
      reported_by: "scanner",
    });
  }
  // A host that sent its complete package list has one: the release it names is what lets that list say "not affected".
  if (r.read === "ssm") {
    packages.push({
      kind: "package",
      purl: { ecosystem: "deb", distro: "ubuntu-24.04", name: "base-files", version: "13ubuntu10" },
      source: "ssm",
      reported_by: "instance",
    });
  }
  if (r.key === "cron" || r.key === "php") {
    if (!packages.some((p) => p.kind === "binary" && p.cpe === "php:php")) {
      packages.push({
        kind: "binary",
        cpe: "php:php",
        version: r.key === "cron" ? "8.3.9" : "8.3.1",
        source: "inspector",
        reported_by: "scanner",
      });
    }
  }
  return {
    resource: r.resource,
    ...(r.digest === undefined ? {} : { digest: r.digest }),
    receipt: SHA,
    packages,
    platforms,
  };
}

function readsOf(r: ResDef, now_ms: number): ResourceReads {
  const base = { resource: r.resource, region_read: r.read !== "none" };
  const kind =
    r.key === "eks"
      ? "cluster"
      : r.key === "rds" || r.key === "cache"
        ? "engine"
        : r.key === "lambda"
          ? "lambda"
          : r.digest !== undefined
            ? "image"
            : "instance";
  switch (r.read) {
    case "ssm":
      return { ...base, kind, ssm: { read: "complete", ecosystem: "deb", captured_at: iso(now_ms - 3 * 3_600_000) } };
    case "platform":
      return {
        ...base,
        kind,
        versions: [{ identity_class: r.key === "eks" ? "k8s" : "aws_engine", read: "complete", from: "aws" }],
      };
    case "scanner":
      return {
        ...base,
        kind,
        scanners: [
          {
            source: "inspector",
            read: "complete",
            status: "ACTIVE",
            last_scanned_at: iso(now_ms - (r.key === "cron" ? 1 : 6) * 3_600_000),
          },
        ],
      };
    default:
      return { ...base, kind };
  }
}

export function demoVulns(o: DemoOptions): DemoVulns {
  const resolved = new Map<string, Resolved>();
  for (const def of [...SLOTS, ...Array.from({ length: LONG_TAIL_ADVISORIES }, (_, i) => ltDef(i))]) {
    resolved.set(def.id, resolveSlot(def, o));
  }
  const matches = uniqueMatches();
  const resByKey = new Map(RES.map((r) => [r.key, r]));
  const eid = (key: string): string => demoEid(key);

  const factsOf = (m: MatchDef, r: ResDef): VulnFacts => ({
    exploited: m.exploited ?? "none",
    strength: m.strength ?? "none",
    exposure: r.exposure,
    power: r.power,
    impact: m.impact ?? "unknown",
    running: r.running,
    network_vector: true,
    epss: m.epss ?? 0,
    malicious: m.malicious ?? null,
    here: [],
    path: r.exposure === "internet" ? [eid("alb-front")] : [],
  });

  const matchOf = (m: MatchDef, r: ResDef): VulnMatch => {
    const a = resolved.get(m.adv) as Resolved;
    return {
      kind: "vuln.match",
      resource: r.resource,
      ...(r.digest === undefined ? {} : { digest: r.digest }),
      advisory: a.id,
      identity: a.identity,
      target: m.target,
      status: "affected",
      confidence: CONFIDENCE_OF[m.basis],
      basis: m.basis,
      reported_by: m.reported_by,
      source: m.source,
      installed: m.installed,
      fixed: a.fixed,
      citations: [{ file_sha256: SHA, index: 0 }],
      receipt: SHA,
    };
  };

  const items: VulnItem[] = matches.map((m) => {
    const r = resByKey.get(m.res) as ResDef;
    const a = resolved.get(m.adv) as Resolved;
    return {
      match: matchOf(m, r),
      eid: eid(r.key),
      facts: factsOf(m, r),
      ...(m.life === undefined ? {} : { life: m.life }),
      group: a.id,
      first_in_feed: a.first_in_feed,
      held: false,
      corroborated: false,
      fix_available: true,
    };
  });

  const at = iso(o.now_ms);
  const lifecycle: VulnLifeFact[] = [
    {
      eid: eid("eks"),
      check: "EKS_SUPPORT",
      product: "eks",
      source: "aws",
      support_ends: day(o.now_ms - 40 * DAY),
      extended_ends: day(o.now_ms + 300 * DAY),
      in_extended: true,
      exposure: "inside",
    },
    {
      eid: eid("lambda"),
      check: "RUNTIME_DEPRECATED",
      product: "lambda",
      source: "aws",
      support_ends: day(o.now_ms - 60 * DAY),
      deprecated: true,
      exposure: "inside",
    },
    {
      eid: eid("ami"),
      check: "AMI_OLD",
      product: "ami",
      source: "aws",
      since: iso(o.now_ms - 400 * DAY),
      exposure: "inside",
    },
  ];
  const updates: VulnUpdate[] = [
    {
      eid: eid("rds"),
      check: "DB_MAINTENANCE_PENDING",
      action: "system-update",
      forced_apply_date: iso(o.now_ms + 21 * DAY),
    },
    {
      eid: eid("cache"),
      check: "CACHE_SECURITY_UPDATE",
      service: "elasticache",
      severity: "important",
      recommended_apply_by: iso(o.now_ms - 6 * DAY),
    },
  ];
  const view: VulnViewDoc = {
    v: 1,
    run_id: RUN_ID,
    at,
    matches_sha256: SHA,
    view: {
      items,
      code: [],
      cells: [],
      lifecycle,
      updates,
      blind: [{ row: "none", eid: eid("dark"), resource: "lambda", reason: "region_unread", reach: false }],
    },
  };

  const ssmHosts = RES.filter((r) => r.read === "ssm");
  const inv: VulnInventoryDoc = {
    v: 1,
    run_id: RUN_ID,
    at,
    release_sha256: null,
    inventory: RES.filter((r) => r.read !== "none").map((r) => inventoryOf(r, matches, resolved)),
    receipts: {
      v: 1,
      run_id: RUN_ID,
      watermark: { feed_seq: 4812, head_sha256: SHA, delegation_serial: 3, baseline_release: null },
      receipts: [
        {
          source: "ssm",
          scope: { account: ACCOUNT, region: REGION },
          state: "read",
          read_complete: true,
          resources_seen: ssmHosts.length + 3,
          resources_with_list: { deb: ssmHosts.length },
          oldest_scan: iso(o.now_ms - 3 * 3_600_000),
          gaps: [{ reason: "ssm_unmanaged", count: 3 }],
        },
        {
          source: "inspector",
          scope: { account: ACCOUNT, region: REGION },
          state: "read",
          read_complete: true,
          resources_seen: 22,
          resources_with_list: { npm: 14, pypi: 6, maven: 2 },
          oldest_scan: iso(o.now_ms - 6 * 3_600_000),
          gaps: [],
        },
        {
          source: "inspector",
          scope: { account: ACCOUNT, region: OTHER_REGION },
          state: "not_enabled",
          read_complete: false,
          resources_seen: 0,
          resources_with_list: {},
          gaps: [],
        },
        {
          source: "ssm",
          scope: { account: ACCOUNT, region: OTHER_REGION },
          state: "read",
          read_complete: true,
          resources_seen: 4,
          resources_with_list: {},
          gaps: [],
        },
        {
          source: "ecr",
          scope: { account: ACCOUNT, region: REGION },
          state: "read",
          read_complete: true,
          resources_seen: 31,
          resources_with_list: {},
          gaps: [{ reason: "registry_unscanned", count: 1 }],
        },
        {
          source: "lambda",
          scope: { account: ACCOUNT, region: OTHER_REGION },
          state: "read",
          read_complete: true,
          resources_seen: 2,
          resources_with_list: {},
          gaps: [],
        },
        {
          source: "sbom",
          scope: { account: ACCOUNT, region: REGION },
          state: "read",
          read_complete: true,
          resources_seen: 9,
          resources_with_list: { npm: 9 },
          oldest_scan: iso(o.now_ms - 20 * 3_600_000),
          gaps: [],
        },
      ] as ReceiptRow[],
    },
  };

  const open: OpenState = {
    v: 1,
    run_id: RUN_ID,
    at,
    matches_sha256: SHA,
    open: matches.map((m, i) => {
      const r = resByKey.get(m.res) as ResDef;
      const a = resolved.get(m.adv) as Resolved;
      const first = Date.parse(a.first_in_feed) + (i % 5) * 3_600_000;
      return {
        resource: r.resource,
        advisory: a.id,
        platform: `${r.resource}\u0000${a.identity}`,
        raised_at: iso(Math.min(first, o.now_ms - 60_000)),
        last_seen_at: at,
        version: m.installed,
        label: "affected" as const,
      };
    }),
    closed: [
      {
        resource: (resByKey.get("ssmhost") as ResDef).resource,
        advisory: ltId(0),
        raised_at: iso(o.now_ms - 40 * DAY),
        closed_at: iso(o.now_ms - 33 * DAY),
        run_id: RUN_ID,
        by: "package_list",
        was: "1.0.0",
        now_runs: "1.0.2",
      },
    ],
  };

  const knowledge: KnowledgeRecord = {
    source: "feed",
    watermark: {
      feed_seq: 4812,
      head_sha256: SHA,
      delegation_serial: 3,
      issued: iso(o.now_ms - 8 * 60_000),
      baseline_release: null,
      source: "feed",
      age_ms: 8 * 60_000,
    },
    fallback: null,
    inventory: { resources: RES.length, identities: 60 },
    records: resolved.size,
    matches: matches.length,
    held: 0,
  };

  const detailInput = { view, inventory: inv, open, now_ms: o.now_ms };
  const checks = new Map<string, string>();
  const base = vulnPageModel({ view, inventory: inv, open, knowledge, mode: "live", now_ms: o.now_ms, checks });

  // The answers are `answerFor`'s, over every running resource: each resource's inventory, what read it, and the feed
  // records of the id.
  const records = (a: Resolved): FeedRecord[] => [
    {
      identity: a.identity,
      advisory: {
        id: a.id,
        aliases: a.aliases,
        kind: a.kind,
        published: a.published,
        modified: a.first_in_feed,
        first_in_feed: a.first_in_feed,
        title: a.title,
        affects: [
          {
            target: targetOf(a.identity),
            ranges: [{ introduced: "0", fixed: a.fixed }],
            fixed_sources: [...a.fixed_sources] as never,
          },
        ],
        impact: a.impact,
        cwe: [],
        exploitation: {
          refs: a.refs,
          ...(a.kev_added === null ? {} : { kev: { added: a.kev_added, ransomware: false } }),
        },
        source: a.def.sources?.[0] === "curated" ? "curated" : "osv",
        licence: "cc-by-4.0",
      } as Advisory,
      cite: { file_sha256: SHA, index: 0 },
    },
  ];
  const answerResources = RES.map((r) => ({
    inventory: inv.inventory.find((x) => x.resource === r.resource) ?? {
      resource: r.resource,
      receipt: SHA,
      packages: [],
      platforms: [],
    },
    reads: readsOf(r, o.now_ms),
    handle: eid(r.key),
    name: r.resource,
    kind: kindOfRes(r),
  }));
  const allMatches = items.map((i) => i.match);

  const advModel = (id: string): AdvisoryPageModel | null => {
    const slot = [...resolved.values()].find((x) => x.id === id);
    if (slot === undefined) return null;
    const prod = advisoryModelFromRun(id, detailInput);
    if (prod === null) return null;
    return {
      ...prod,
      title: slot.title,
      published: slot.published,
      first_in_feed: slot.first_in_feed,
      kev: slot.kev_added === null ? null : { added: slot.kev_added, ransomware: false },
      epss:
        slot.epss === null
          ? null
          : { score: slot.epss, percentile: Math.min(999, Math.round(slot.epss * 1.4)), date: day(o.now_ms - DAY) },
      exploit_refs: slot.refs.map((r) => ({ source: r.source, date: r.date })),
      fixed: [{ identity: slot.identity, version: slot.fixed, sources: [...slot.fixed_sources] }],
      aliases: slot.aliases.map((a) => ({ id: a.id, edge: a.edge })),
      answers: computeAnswers(id, answerResources, allMatches, new Map(), records(slot)),
      learned_ms: Date.parse(slot.first_in_feed) + 12 * 60_000,
      demo: !slot.real,
    };
  };

  // Unit cards: the facts the run's persisted view cannot carry (when CISA listed it, which load balancer, how old the
  // fix is, the code-rendered check) are filled from the advisory slots, by the card's subject.
  const units: VulnUnitView[] = base.units.map((u) => {
    const first = u.matches[0];
    const slot = first === undefined ? undefined : [...resolved.values()].find((x) => x.id === first.advisory);
    const why = u.why.map((w) => {
      if (w.kind === "kev") return { ...w, since: slot?.kev_added ?? day(o.now_ms - 2 * DAY) };
      if (w.kind === "internet") return { ...w, via: "alb-front" };
      return w;
    });
    const aged =
      slot === undefined ? null : Math.max(1, Math.round((o.now_ms - Date.parse(slot.first_in_feed)) / 3_600_000));
    const signs =
      first?.advisory === DEMO_FICTIONAL ? "Checked for signs of use: no matching evidence in 30 days" : null;
    return { ...u, why, fix: { ...u.fix, age_hours: aged }, signs_of_use: signs };
  });

  const page: VulnPageModel = {
    ...base,
    units,
    enable: [...base.enable, { option: "pull_through", account: PROD_ALIAS, region: REGION, covers: 1, running: 1 }],
  };

  const long_tail: LongTailRow[] = page.long_tail.map((row) => ({ ...row, account: PROD_ALIAS }));
  const patched: VulnPageModel = { ...page, long_tail };

  const reader: VulnDetailReader = {
    advisory: (id) => Promise.resolve(advModel(id)),
    resource: (handle) => {
      const m = resourceModelFromRun(handle, detailInput);
      return Promise.resolve(m === null ? null : (withAccount(m) satisfies ResourcePageModel));
    },
    products: () => Promise.resolve(productsFromRun(inv)),
    where: (key): Promise<WhereAnswer | null> => Promise.resolve(whereFromRun(key, detailInput)),
  };

  const ids = [...resolved.values()].map((r) => r.id).sort();
  return {
    page: patched,
    reader,
    advisories: ids,
    real: [...resolved.values()].filter((r) => r.real).length,
    handles: RES.map((r) => eid(r.key)),
  };
}

type InventoryRow = VulnInventoryDoc["inventory"][number];
type ReceiptRow = NonNullable<VulnInventoryDoc["receipts"]>["receipts"][number];

function withAccount(m: ResourcePageModel): ResourcePageModel {
  return { ...m, account: PROD_ALIAS };
}

function kindOfRes(r: ResDef): LongTailRow["kind"] {
  if (r.digest !== undefined) return "image";
  if (r.key === "rds" || r.key === "cache") return "database";
  if (r.key === "eks") return "cluster";
  if (r.key === "lambda" || r.key === "dark") return "function";
  return "instance";
}

function targetOf(identity: string): Advisory["affects"][number]["target"] {
  const i = identity.indexOf(":");
  return { [identity.slice(0, i)]: identity.slice(i + 1) } as Advisory["affects"][number]["target"];
}

/** The ids the demo's pages must show: used by the export's walk and its test. */
export function demoSeedPaths(d: DemoVulns): string[] {
  return [
    "/vulnerabilities",
    "/vulnerabilities/where",
    ...d.advisories.map((id) => `/vulnerabilities/a/${id}`),
    ...d.handles.map((h) => `/vulnerabilities/r/${h}`),
  ];
}
