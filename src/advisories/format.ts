import { z } from "zod";
import { canonicalJson, type Json } from "../release/canon.js";
import { isIso } from "../release/root.js";
import { TAKEOVER_CWES } from "../vulns/cwe.js";

// The advisory feed's files and records.

export const HEAD_CTX = "wardensec.advisories.head.v1";
export const DELEGATION_CTX = "wardensec.advisories.delegation.v1";
export const MANIFEST_CTX = "wardensec.advisories.manifest.v1";
export const SHARD_CTX = "wardensec.advisories.shard.v1";
export const CATCHUP_CTX = "wardensec.advisories.catchup.v1";
export const DELTA_CTX = "wardensec.advisories.delta.v1";
export const EPSS_CTX = "wardensec.advisories.epss.v1";

const KiB = 1024;
const MiB = 1024 * KiB;

/** The bounds of 3.3. Shard bytes are the compressed object; the store bounds what it inflates. */
export const BOUNDS = {
  head: 32 * KiB,
  delegation: 32 * KiB,
  manifest: 64 * KiB,
  shard: 32 * MiB,
  shards: 32,
  snapshot: 256 * MiB,
  catchup: 48 * MiB,
  delta: 4 * MiB,
  epss: 8 * MiB,
  deltasPerHead: 16,
  /** One NDJSON record line. An Advisory at every field bound stays well inside it. */
  line: 1 * MiB,
} as const;

/** A head expires after six hours. Only a hybrid delegation can exceed 30 days. */
export const HEAD_LIFETIME_MS = 6 * 60 * 60 * 1000;
export const DELEGATION_MAX_MS = 30 * 24 * 60 * 60 * 1000;
export const HYBRID_DELEGATION_MAX_MS = 180 * 24 * 60 * 60 * 1000;
/** A signed file's `issued` may run at most this far ahead of the install's clock. */
export const CLOCK_AHEAD_MS = 5 * 60 * 1000;

export const FILE_KINDS = ["head", "delegation", "manifest", "shard", "catchup", "delta", "epss"] as const;
export type FileKind = (typeof FILE_KINDS)[number];

/** The closed list of checks a rejection names. */
export const REJECT_CHECKS = [
  "file_bytes",
  "file_ascii",
  "json",
  "schema",
  "header",
  "line_bytes",
  "order",
  "identity",
  "empty",
  "signatures_short",
  "signatures_custody",
  "delegation_signatures",
  "delegation_span",
  "delegation_key",
  "delegation_custody",
  "delegation_unknown",
  "delegation_lapsed",
  "issued_future",
  "digest",
  "size",
  "curated",
  "manifest_mismatch",
  "seq_not_increasing",
  "seq_jump",
  "chain_broken",
  "snapshot_serial",
  "split_view",
  "issued_regressed",
  "inflate",
  "memory",
  "delta_gap",
] as const;
export type RejectCheck = (typeof REJECT_CHECKS)[number];
export type Rejected = { ok: false; code: "ADVISORIES_REJECTED"; kind: FileKind; check: RejectCheck };
export const reject = (kind: FileKind, check: RejectCheck): Rejected => ({
  ok: false,
  code: "ADVISORIES_REJECTED",
  kind,
  check,
});

// ---------- scalars

const HEX64 = /^[0-9a-f]{64}$/;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;
const Sha256 = z.string().regex(HEX64);
const IsoDateTime = z.string().refine(isIso);
const IsoDate = z.string().refine((s) => ISO_DATE.test(s) && isIso(`${s}T00:00:00Z`));
const Count = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const Seq = z.number().int().min(1).max(Number.MAX_SAFE_INTEGER);
const Thousandths = z.number().int().min(0).max(1000);
export const FEED_KID = /^wdf-[0-9a-f]{16}$/;
export const CURATOR_KID = /^wdc-[0-9a-f]{16}$/;
const FeedKid = z.string().regex(FEED_KID);
const CuratorKid = z.string().regex(CURATOR_KID);
/** An armoured SSHSIG, as `ssh-keygen -Y sign` writes it, newlines included. Its content is verify.ts's to check. */
const Sshsig = z
  .string()
  .max(2 * KiB)
  .regex(/^-----BEGIN SSH SIGNATURE-----\n[A-Za-z0-9+/=\n]+-----END SSH SIGNATURE-----\n?$/);

/**
 * Advisory id grammars, one per scheme. The scheme is the id's prefix; an id that no scheme's grammar takes is
 * refused.
 */
export const ADVISORY_SCHEMES = {
  CVE: /^CVE-\d{4}-\d{4,7}$/,
  GHSA: /^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/,
  MAL: /^MAL-\d{4}-\d{1,7}$/,
  ALAS: /^ALAS(2|2023)?(KERNEL-\d{1,2}\.\d{1,3}|[A-Z]{2,20})?-\d{4}-\d{3,6}$/,
  USN: /^USN-\d{3,5}-\d{1,2}$/,
  DSA: /^D[SL]A-\d{3,5}-\d{1,2}$/,
  RHSA: /^RH[SBE]A-\d{4}:\d{4,6}$/,
  BRSA: /^BRSA-[a-z0-9]{8,12}$/,
  WD: /^WD-\d{4}-\d{4}$/,
  // The OSV prefixes the builder carries beyond the schemes above.
  PYSEC: /^PYSEC-\d{4}-\d{1,7}$/,
  GO: /^GO-\d{4}-\d{4,7}$/,
  RUSTSEC: /^RUSTSEC-\d{4}-\d{4}$/,
  OSV: /^OSV-\d{4}-\d{1,7}$/,
  ALSA: /^ALSA-\d{4}:\d{1,7}$/,
  RLSA: /^RLSA-\d{4}:\d{1,7}$/,
  SUSE: /^(open)?SUSE-SU-\d{4}:\d{1,7}-\d{1,2}$/,
  ALPINE: /^ALPINE-CVE-\d{4}-\d{4,7}$/,
  // AWS security bulletins, as the builder writes them (`2026-137-AWS` is AWS-2026-137), and lifecycle entries: the
  // product and its cycle, lower case (`LIFE-ubuntu-22.04`).
  AWS: /^AWS-\d{4}-\d{3,4}$/,
  LIFE: /^LIFE-[a-z0-9][a-z0-9.-]{2,58}$/,
} as const;
export type AdvisoryScheme = keyof typeof ADVISORY_SCHEMES;
/** The schemes a distro's own feed publishes: an alias edge `distro_feed` joins one of these to a CVE. */
const DISTRO_SCHEMES: ReadonlySet<AdvisoryScheme> = new Set([
  "ALAS",
  "USN",
  "DSA",
  "RHSA",
  "BRSA",
  "AWS",
  "ALSA",
  "RLSA",
  "SUSE",
]);

export function schemeOf(id: string): AdvisoryScheme | null {
  if (id.length > 64) return null;
  for (const [scheme, re] of Object.entries(ADVISORY_SCHEMES) as [AdvisoryScheme, RegExp][]) {
    if (re.test(id)) return scheme;
  }
  return null;
}
const AdvisoryId = z.string().refine((s) => schemeOf(s) !== null);

/**
 * The trusted alias edges of 4.1: CVE and GHSA from GitHub-reviewed records, CVE and a distro id from the distro's own
 * feed, CVE and a WD id from a curator-signed record.
 */
export const TRUSTED_EDGES = ["github_reviewed", "distro_feed", "curator"] as const;
const TrustedEdge = z.enum(TRUSTED_EDGES);

export const SOURCE_IDS = [
  "osv",
  "ghsa",
  "nvd",
  "vulnrichment",
  "kev",
  "epss",
  "metasploit",
  "nuclei",
  "exploitdb",
  "alas",
  "bottlerocket",
  "aws_bulletin",
  "redhat",
  "ubuntu",
  "debian",
  "alpine",
  "k8s",
  "registry",
  "aws_lifecycle",
  "endoflife",
  "image_map",
  "ami_map",
  "curated",
] as const;
const SourceId = z.enum(SOURCE_IDS);
export const LICENCE_IDS = ["cc-by-4.0", "cc0", "public-domain", "mit", "bsd-3", "per-publisher", "vendor"] as const;
export const REGISTRY_IDS = [
  "npm",
  "pypi",
  "maven",
  "go",
  "crates",
  "rubygems",
  "nuget",
  "packagist",
  "hex",
  "ecr-public",
  "docker-hub",
] as const;

/** A version as a source states it: Debian epochs and tildes, semver build tags, Maven qualifiers. No space. */
const Version = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,127}$/);
const Digest = z.string().regex(/^(sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})$/);

/** CVSS v3.0/3.1 and v4.0 base vectors, every base metric in its fixed order, nothing else. */
const CVSS_V3 = /^CVSS:3\.[01]\/AV:[NALP]\/AC:[LH]\/PR:[NLH]\/UI:[NR]\/S:[UC]\/C:[NLH]\/I:[NLH]\/A:[NLH]$/;
const CVSS_V4 =
  /^CVSS:4\.0\/AV:[NALP]\/AC:[LH]\/AT:[NP]\/PR:[NLH]\/UI:[NPA]\/VC:[HLN]\/VI:[HLN]\/VA:[HLN]\/SC:[HLN]\/SI:[HLN]\/SA:[HLN]$/;

export { TAKEOVER_CWES };

// ---------- targets

const PURL =
  /^pkg:[a-z][a-z0-9.+-]{0,31}\/[A-Za-z0-9._~%/+-]{1,200}(\?[a-z0-9_.-]{1,32}=[A-Za-z0-9._~%:+-]{1,64}(&[a-z0-9_.-]{1,32}=[A-Za-z0-9._~%:+-]{1,64}){0,3})?$/;
const TARGET_GRAMMAR = {
  purl: PURL,
  cpe: /^[a-z0-9_.+~%!-]{1,64}:[a-z0-9_.+~%!-]{1,64}$/,
  aws_engine: /^[a-z0-9-]{1,32}\/[a-z0-9.-]{1,32}$/,
  k8s: /^[a-z0-9][a-z0-9.-]{0,62}$/,
  distro_kernel: /^[a-z0-9.-]{1,32}\/[a-z0-9.+-]{1,64}$/,
  image: /^[a-z0-9][a-z0-9._/-]{0,127}$/,
  os: /^[a-z0-9.-]{1,32}\/[A-Za-z0-9._-]{1,32}$/,
  ami: /^[a-z0-9][a-z0-9._-]{0,63}$/,
} as const;
export type TargetKind = keyof typeof TARGET_GRAMMAR;
const targetOf = <K extends TargetKind>(k: K) =>
  z.strictObject({ [k]: z.string().regex(TARGET_GRAMMAR[k]) } as { [P in K]: z.ZodString });
const Target = z.union([
  targetOf("purl"),
  targetOf("cpe"),
  targetOf("aws_engine"),
  targetOf("k8s"),
  targetOf("distro_kernel"),
  targetOf("image"),
  targetOf("os"),
  targetOf("ami"),
]);
export type Target = z.infer<typeof Target>;

/** An identity string, the shards' sort key: `<kind>:<value>`. The run's inventory keys use the same form. */
export function identityOf(target: Target): string {
  const [kind, value] = Object.entries(target)[0] as [string, string];
  return `${kind}:${value}`;
}
const IDENTITY = /^(purl|cpe|aws_engine|k8s|distro_kernel|image|os|ami):[\x21-\x7e]{1,256}$/;

// ---------- records

const uniq = <T>(xs: readonly T[], key: (x: T) => string = String) => new Set(xs.map(key)).size === xs.length;

export const Affect = z
  .strictObject({
    target: Target,
    ranges: z
      .array(
        z
          .strictObject({
            introduced: Version,
            fixed: Version.optional(),
            last_affected: Version.optional(),
            limit: Version.optional(),
          })
          .refine((r) => r.fixed === undefined || r.last_affected === undefined),
      )
      .max(32),
    versions: z.array(Version).max(256).refine(uniq).optional(),
    distro_status: z.enum(["fixed", "pending", "not_affected", "will_not_fix", "ignored"]).optional(),
    fixed_published: IsoDateTime.optional(),
    /** A lifecycle entry's dates: end of life, and the end of extended support where there is one. */
    lifecycle: z.strictObject({ eol: IsoDate, extended: IsoDate.optional() }).optional(),
    fixed_sources: z.array(SourceId).max(4).refine(uniq),
    artefacts: z
      .array(z.strictObject({ registry: z.enum(REGISTRY_IDS), digest: Digest }))
      .max(32)
      .optional(),
    squat_versions: z.array(Version).max(32).optional(),
  })
  // A fix's publish time belongs to a fixed version.
  .refine((a) => a.fixed_published === undefined || a.ranges.some((r) => r.fixed !== undefined));
export type Affect = z.infer<typeof Affect>;

export const Advisory = z
  .strictObject({
    id: AdvisoryId,
    aliases: z.array(z.strictObject({ id: AdvisoryId, edge: TrustedEdge })).max(16),
    kind: z.enum(["vuln", "malicious", "lifecycle", "aws_update"]),
    published: IsoDateTime,
    modified: IsoDateTime,
    first_in_feed: IsoDateTime,
    withdrawn: IsoDateTime.optional(),
    narrowed: z.strictObject({ by: SourceId, at: IsoDateTime }).optional(),
    /** <= 160 printable ASCII: no control or bidi character can be present, escaped or not. */
    title: z.string().regex(/^[\x20-\x7e]{0,160}$/),
    affects: z.array(Affect).min(1).max(64),
    cvss: z
      .strictObject({ v3: z.string().regex(CVSS_V3).optional(), v4: z.string().regex(CVSS_V4).optional() })
      .optional(),
    impact: z.enum(["takeover", "partial", "unknown"]),
    cwe: z.array(z.number().int().min(1).max(99999)).max(8).refine(uniq),
    exploitation: z.strictObject({
      kev: z.strictObject({ added: IsoDate, ransomware: z.boolean() }).optional(),
      curated: z.enum(["active", "poc"]).optional(),
      refs: z
        .array(z.strictObject({ source: z.enum(["metasploit", "nuclei", "exploitdb", "curated"]), date: IsoDate }))
        .max(8),
    }),
    epss: z.strictObject({ score: Thousandths, percentile: Thousandths, date: IsoDate }).optional(),
    source: SourceId,
    licence: z.enum(LICENCE_IDS),
    curated: z.strictObject({ kid: CuratorKid, sig: Sshsig }).optional(),
  })
  .superRefine((a, ctx) => {
    const fail = (message: string) => ctx.addIssue({ code: "custom", message });
    const scheme = schemeOf(a.id) as AdvisoryScheme;
    // Curated facts exist only on a curator-signed record (the signature itself is verify.ts's).
    const curatedOnly =
      scheme === "WD" ||
      a.exploitation.curated !== undefined ||
      a.exploitation.refs.some((r) => r.source === "curated") ||
      a.aliases.some((x) => x.edge === "curator");
    if (curatedOnly && a.curated === undefined) fail("curated");
    if (scheme === "WD" && a.source !== "curated") fail("curated_source");
    // Aliases: distinct, never the record's own id, only along trusted edges, and never a second CVE.
    if (!uniq(a.aliases, (x) => x.id) || a.aliases.some((x) => x.id === a.id)) fail("aliases");
    const cves = new Set([a.id, ...a.aliases.map((x) => x.id)].filter((id) => schemeOf(id) === "CVE"));
    if (cves.size > 1) fail("two_cves");
    for (const x of a.aliases) {
      const pair = new Set([scheme, schemeOf(x.id) as AdvisoryScheme]);
      if (!pair.has("CVE")) fail("edge");
      const other = [...pair].find((s) => s !== "CVE");
      if (x.edge === "github_reviewed" && other !== "GHSA") fail("edge");
      if (x.edge === "distro_feed" && (other === undefined || !DISTRO_SCHEMES.has(other))) fail("edge");
      if (x.edge === "curator" && other !== "WD") fail("edge");
    }
    // Malicious-package facts belong to malicious records.
    if (a.kind !== "malicious" && a.affects.some((f) => f.artefacts !== undefined || f.squat_versions !== undefined)) {
      fail("malicious_fields");
    }
    if (Date.parse(a.modified) < Date.parse(a.published)) fail("modified");
    // Lifecycle dates belong to lifecycle records, and every affect of one carries them.
    if (
      a.kind === "lifecycle"
        ? a.affects.some((f) => f.lifecycle === undefined)
        : a.affects.some((f) => f.lifecycle !== undefined)
    ) {
      fail("lifecycle");
    }
    // `takeover` needs integrity high, a CWE from the closed set, or a curator's signed statement.
    if (a.impact === "takeover") {
      const ih = /\/I:H\//.test(`${a.cvss?.v3 ?? ""}/`) || /\/(VI|SI):H\//.test(`${a.cvss?.v4 ?? ""}/`);
      if (!ih && !a.cwe.some((c) => TAKEOVER_CWES.has(c)) && a.curated === undefined) fail("impact");
    }
  });
export type Advisory = z.infer<typeof Advisory>;

/** The bytes a curator signs: the record's canonical JSON without its `curated` field. */
export function curatedMessage(a: Advisory): Buffer {
  const { curated: _signature, ...rest } = a;
  return Buffer.from(canonicalJson(rest as unknown as Json));
}

// ---------- signed

export const FeedSig = z.strictObject({
  kid: FeedKid,
  sig: z.string().regex(/^[A-Za-z0-9+/]{40,200}={0,2}$|^[A-Za-z0-9+/]{6170}==$/),
});
export type FeedSig = z.infer<typeof FeedSig>;
const FeedSigs = z.array(FeedSig).min(2).max(4);

const plusMs = (iso: string, ms: number) => new Date(Date.parse(iso) + ms).toISOString().replace(".000Z", "Z");

export const Head = z
  .strictObject({
    v: z.literal(1),
    ctx: z.literal(HEAD_CTX),
    seq: Seq,
    prev_sha256: Sha256,
    issued: IsoDateTime,
    expires: IsoDateTime,
    snapshot: z.strictObject({ serial: Seq, manifest_sha256: Sha256 }),
    catchup: z.strictObject({ sha256: Sha256, bytes: Count.max(BOUNDS.catchup), through_seq: Seq }),
    deltas: z.array(z.strictObject({ seq: Seq, sha256: Sha256, bytes: Count.max(BOUNDS.delta) })).max(16),
    epss: z.strictObject({ date: IsoDate, sha256: Sha256, bytes: Count.max(BOUNDS.epss) }),
    delegation_serial: Seq,
  })
  .refine((h) => h.expires === plusMs(h.issued, HEAD_LIFETIME_MS))
  .refine((h) => h.catchup.through_seq <= h.seq)
  .refine((h) => h.deltas.every((d, i) => d.seq <= h.seq && (i === 0 || d.seq === (h.deltas[i - 1]?.seq ?? 0) + 1)));
export type Head = z.infer<typeof Head>;

export const Delegation = z.strictObject({
  v: z.literal(1),
  ctx: z.literal(DELEGATION_CTX),
  serial: Seq,
  issued: IsoDateTime,
  not_after: IsoDateTime,
  active: z.array(FeedKid).min(2).max(4).refine(uniq),
  reset: z.strictObject({ seq: Seq, head_sha256: Sha256 }).optional(),
});
// Its reach (not_after after issued, at most DELEGATION_MAX_MS past it) is delegation.ts's check, `delegation_span`.
export type Delegation = z.infer<typeof Delegation>;

export const SHARD_NAME =
  /^(osv-[a-z0-9.-]{1,32}|distro-[a-z0-9.-]{1,32}|kernel-[a-z0-9.-]{1,32}|cpe|kev|exploit|lifecycle|aws|k8s|image-map|ami-map|curated)$/;
const byteLess = (a: string, b: string) => Buffer.compare(Buffer.from(a), Buffer.from(b)) < 0;

export const Manifest = z
  .strictObject({
    v: z.literal(1),
    ctx: z.literal(MANIFEST_CTX),
    serial: Seq,
    issued: IsoDateTime,
    anchor_seq: Seq,
    anchor_sha256: Sha256,
    shards: z
      .array(
        z.strictObject({
          name: z.string().regex(SHARD_NAME),
          sha256: Sha256,
          bytes: Count.max(BOUNDS.shard),
          records: Count,
        }),
      )
      .min(1)
      .max(BOUNDS.shards),
  })
  .refine((m) => m.shards.every((s, i) => i === 0 || byteLess((m.shards[i - 1] as { name: string }).name, s.name)))
  .refine((m) => m.shards.reduce((n, s) => n + s.bytes, 0) <= BOUNDS.snapshot);
export type Manifest = z.infer<typeof Manifest>;

// Four signatures per family fit in the bounded envelope. The root decides which thresholds must pass.
const PqSignature = z
  .string()
  .max(6300)
  .regex(/^wardensec-ml-dsa-87 1 wdp-[0-9a-f]{16} [A-Za-z0-9+/]{6170}==\n$/);
const DelegationSigs = z
  .array(z.union([Sshsig, PqSignature]))
  .min(1)
  .max(8);

export type Signed<T, S> = { body: T; sigs: S[]; canonical: Buffer };

/** Printable ASCII and LF only: the rule every advisory file meets before it is parsed at all. */
function asciiOnly(buf: Uint8Array): boolean {
  for (const b of buf) if (b !== 0x0a && (b < 0x20 || b > 0x7e)) return false;
  return true;
}

function parseEnvelope<T, S>(
  kind: "head" | "delegation" | "manifest",
  bytes: Uint8Array,
  body: z.ZodType<T>,
  sigs: z.ZodType<S[]>,
): { ok: true; file: Signed<T, S> } | Rejected {
  if (bytes.length === 0 || bytes.length > BOUNDS[kind]) return reject(kind, "file_bytes");
  if (!asciiOnly(bytes)) return reject(kind, "file_ascii");
  let raw: unknown;
  try {
    raw = JSON.parse(Buffer.from(bytes).toString("latin1"));
  } catch {
    return reject(kind, "json");
  }
  const env = z.strictObject({ body, sigs }).safeParse(raw);
  if (!env.success) return reject(kind, "schema");
  return {
    ok: true,
    file: { body: env.data.body, sigs: env.data.sigs, canonical: Buffer.from(canonicalJson(bodyOf(raw))) },
  };
}
/** The signed bytes come from the parsed body as the file states it, after the schema has accepted it. */
const bodyOf = (raw: unknown) => (raw as { body: Json }).body;

export const parseHead = (b: Uint8Array) => parseEnvelope("head", b, Head, FeedSigs);
export const parseManifest = (b: Uint8Array) => parseEnvelope("manifest", b, Manifest, FeedSigs);
export const parseDelegation = (b: Uint8Array) => parseEnvelope("delegation", b, Delegation, DelegationSigs);

// ---------- bulk

export const ShardHeader = z.strictObject({
  v: z.literal(1),
  ctx: z.literal(SHARD_CTX),
  name: z.string().regex(SHARD_NAME),
  serial: Seq,
});
export const CatchupHeader = z.strictObject({
  v: z.literal(1),
  ctx: z.literal(CATCHUP_CTX),
  snapshot_serial: Seq,
  through_seq: Seq,
});
export const DeltaHeader = z.strictObject({ v: z.literal(1), ctx: z.literal(DELTA_CTX), seq: Seq });
export const EpssHeader = z.strictObject({ v: z.literal(1), ctx: z.literal(EPSS_CTX), date: IsoDate });

/** One record line of a shard, catch-up or delta: an advisory as it affects one identity, every affect on it. */
export const RecordLine = z
  .strictObject({ identity: z.string().regex(IDENTITY), advisory: Advisory })
  .refine((l) => l.advisory.affects.every((f) => identityOf(f.target) === l.identity));
export type RecordLine = z.infer<typeof RecordLine>;
export const EpssLine = z.strictObject({
  id: z.string().regex(ADVISORY_SCHEMES.CVE),
  score: Thousandths,
  percentile: Thousandths,
});
export type EpssLine = z.infer<typeof EpssLine>;

/** The sort key of a line: identity, then advisory id, by bytes. Strictly increasing within a file. */
export const recordKey = (l: RecordLine) => `${l.identity}\n${l.advisory.id}`;

/** Reads one NDJSON line, as the streaming store does for shards and the whole-file readers do for the rest. */
export function parseLine<T>(
  kind: FileKind,
  line: Uint8Array,
  schema: z.ZodType<T>,
): { ok: true; value: T } | Rejected {
  if (line.length === 0 || line.length > BOUNDS.line) return reject(kind, "line_bytes");
  if (!asciiOnly(line) || line.includes(0x0a)) return reject(kind, "file_ascii");
  let raw: unknown;
  try {
    raw = JSON.parse(
      (Buffer.isBuffer(line) ? line : Buffer.from(line.buffer, line.byteOffset, line.byteLength)).toString("latin1"),
    );
  } catch {
    return reject(kind, "json");
  }
  const r = schema.safeParse(raw);
  return r.success ? { ok: true, value: r.data } : reject(kind, "schema");
}

/** A whole NDJSON file read at once: catch-up, delta, EPSS (and a shard in a test). One bad line refuses it all. */
export function parseNdjson<H, L>(
  kind: "shard" | "catchup" | "delta" | "epss",
  bytes: Uint8Array,
  header: z.ZodType<H>,
  line: z.ZodType<L>,
  key: (l: L) => string,
  maxBytes: number = BOUNDS[kind],
): { ok: true; header: H; lines: L[] } | Rejected {
  if (bytes.length === 0 || bytes.length > maxBytes) return reject(kind, "file_bytes");
  // A view, not a copy: a 371 MB shard must not be held twice.
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (buf[buf.length - 1] !== 0x0a) return reject(kind, "file_ascii");
  const end = buf.indexOf(0x0a);
  const h = parseLine(kind, buf.subarray(0, end), header);
  if (!h.ok) return { ...h, check: h.check === "schema" ? "header" : h.check };
  const lines: L[] = [];
  let last: string | null = null;
  let start = end + 1;
  while (start < buf.length) {
    const stop = buf.indexOf(0x0a, start);
    const r = parseLine(kind, buf.subarray(start, stop), line);
    if (!r.ok) return r;
    start = stop + 1;
    const k = key(r.value);
    if (last !== null && !byteLess(last, k)) return reject(kind, "order");
    last = k;
    lines.push(r.value);
  }
  return { ok: true, header: h.value, lines };
}

export const parseDelta = (b: Uint8Array) => parseNdjson("delta", b, DeltaHeader, RecordLine, recordKey);
export const parseCatchup = (b: Uint8Array) => parseNdjson("catchup", b, CatchupHeader, RecordLine, recordKey);
export const parseEpss = (b: Uint8Array) => parseNdjson("epss", b, EpssHeader, EpssLine, (l) => l.id);
/** A whole shard, inflated. The store streams shards line by line with parseLine and the same order rule. */
export const parseShard = (b: Uint8Array, maxBytes?: number) =>
  parseNdjson("shard", b, ShardHeader, RecordLine, recordKey, maxBytes);
export { byteLess };
