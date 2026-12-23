import { z } from "zod";
import policies from "../../collectors/aws/alb-policy-groups.json" with { type: "json" };
import { documentedApiGatewayPolicy, fixedHttpPolicy } from "../../collectors/aws/apigateway-policies.js";
import { documentedHybridNlbPolicy } from "../../collectors/aws/nlb-policy-groups.js";
import { sha256Hex } from "../../model/primitives.js";
import type { CollectorReceipt } from "../../model/receipt.js";
import type { Snapshot } from "../types.js";

// Built-in inventory reads are separate from the fields a customer rule can compare.
const listener = {
  id: "pq-listener",
  source: "elasticloadbalancing:DescribeListeners",
  field: "SslPolicy",
  path: "listeners[].sslPolicy",
};
const certificate = {
  id: "pq-certificate",
  source: "acm:DescribeCertificate",
  field: "KeyAlgorithm",
  path: "certificates[].keyAlgorithm",
};
const domain = {
  id: "pq-domain",
  source: "apigateway:GetDomainNames",
  field: "securityPolicy",
  path: "customDomains[].securityPolicy",
};
const key = { id: "pq-key", source: "kms:DescribeKey", field: "KeySpec", path: "KeySpec" };
const rest = { id: "pq-rest", source: "apigateway:GetRestApis", field: "securityPolicy", path: "securityPolicy" };
const http = { id: "pq-http", source: "apigateway:GetApis", field: "ProtocolType", path: "apiType" };
const bucket = {
  id: "pq-bucket",
  source: "s3:GetBucketPolicy",
  field: "Condition",
  path: "Policy.Statement[].Condition[].key",
};
const launch = {
  id: "pq-launch",
  source: "ec2:DescribeKeyPairs",
  field: "KeyType",
  path: "KeyPairType",
};
const viewer = {
  id: "pq-cloudfront-viewer",
  source: "cloudfront:GetDistribution",
  profile: "full" as const,
  field: "MinimumProtocolVersion",
  path: "ViewerCertificate.MinimumProtocolVersion",
};
const origin = {
  id: "pq-cloudfront-origin",
  source: "cloudfront:GetDistribution",
  profile: "full" as const,
  field: "OriginSslProtocols",
  path: "Origins.Items[].CustomOriginConfig.OriginSslProtocols",
};
export const READINESS = {
  rules: [listener, certificate, key, rest, http, bucket, launch, domain, viewer, origin],
  unread: {
    "Direct Connect": "The installed Watch role does not grant directconnect:DescribeConnections.",
    "AWS Transfer Family": "The installed Watch role does not grant transfer:ListServers.",
    "S3 key exchange": "A bucket policy can constrain TLS. It does not show which key exchange a connection used.",
    "Host keys":
      "Scheduled Watch reads the launch key pair type in the account. It does not read which keys a host still accepts.",
    "IAM server certificate algorithms":
      "Scheduled Watch reads ACM certificate key algorithms and expiry. An IAM server certificate's key algorithm and expiry are not read in scheduled runs.",
  },
} as const;

export interface CertificateKey {
  readonly CertificateArn_h: string;
  readonly KeyAlgorithm: string;
}
export interface ReadinessItem {
  readonly rule: string;
  readonly resource: string;
  readonly status: "observed" | "provider-fixed" | "offline" | "not-collected" | "unavailable";
  readonly algorithm: string;
  readonly remedy: string;
  readonly detail?: string;
}

const bucketPolicy = z.object({
  Statement: z.array(z.object({ Condition: z.array(z.object({ key: z.string() })).optional() })),
});
const hash = z.string().regex(/^[a-f0-9]{32}$/);
const plainListener = z.object({ protocol: z.enum(["HTTP", "TCP", "UDP", "TCP_UDP", "GENEVE", "QUIC", "TCP_QUIC"]) });
const attached = z.object({
  arn_h: hash,
  protocol: z.enum(["HTTPS", "TLS"]),
  sslPolicy: z.string().optional(),
  certificateArns_h: z.array(hash).optional(),
});
const certDetail = z.object({
  arn_h: hash,
  keyAlgorithm: z.string().optional(),
  notAfter: z.string().optional(),
  read: z.boolean().optional(),
});
const customDomain = z.object({
  domain_h: hash.optional(),
  securityPolicy: z.string().optional(),
  certificateArn_h: hash.optional(),
  endpointType: z.string().optional(),
});
const classicalKey =
  /^(?:RSA[_-](?:1024|2048|3072|4096)|ECC[_-](?:NIST[_-]P(?:256|384|521)|SECG[_-]P256K1)|EC[_-](?:prime256v1|secp384r1|secp521r1)|SM2)$/;
const otherKeys = /^(?:SYMMETRIC_DEFAULT|HMAC_(?:224|256|384|512)|ML_DSA_(?:44|65|87)|ML_KEM_(?:512|768|1024))$/;
const groups: Readonly<Record<string, readonly string[]>> = policies.policies;

/** Match only keyed references. A missing or contradictory certificate read cannot establish its algorithm. */
export function watchReadiness(
  snapshot: Snapshot,
  certificates: readonly CertificateKey[] = [],
  receipts: readonly CollectorReceipt[] = [],
): ReadinessItem[] {
  const items: ReadinessItem[] = [];
  const algorithms = new Map<string, string>();
  for (const { CertificateArn_h: id, KeyAlgorithm: value } of certificates) {
    const old = algorithms.get(id);
    algorithms.set(id, old !== undefined && old !== value ? "unknown" : value);
  }
  const seen = new Set<string>();
  for (const { material, resource } of snapshot.byKind("elb.load_balancer")) {
    if (material.type === "gateway") continue;
    const scheduledCerts = new Map<string, z.infer<typeof certDetail>>();
    if (Array.isArray(material.certificates)) {
      for (const row of material.certificates) {
        const parsedCert = certDetail.safeParse(row);
        if (parsedCert.success) scheduledCerts.set(parsedCert.data.arn_h, parsedCert.data);
      }
    }
    const listeners = Array.isArray(material.listeners) ? material.listeners : [];
    let incomplete =
      material.listenersRead !== true || (material.listeners !== undefined && !Array.isArray(material.listeners));
    for (const row of listeners) {
      if (plainListener.safeParse(row).success) continue;
      const parsed = attached.safeParse(row);
      if (!parsed.success) {
        incomplete = true;
        continue;
      }
      const { arn_h, sslPolicy, certificateArns_h } = parsed.data;
      const known =
        material.type === "application" && sslPolicy && Object.hasOwn(groups, sslPolicy)
          ? groups[sslPolicy]
          : undefined;
      const hybrid =
        material.type === "network"
          ? documentedHybridNlbPolicy(sslPolicy ?? "")
          : known?.some((name) => name.includes("MLKEM"));
      if (!hybrid) {
        items.push({
          rule: listener.id,
          resource: arn_h,
          status: known ? "observed" : "unavailable",
          algorithm: known && sslPolicy ? sslPolicy : "unknown",
          remedy: known
            ? "Test a hybrid TLS policy with the clients that use this listener."
            : "Check the listener policy and its supported key exchange groups.",
        });
      }
      for (const ref of certificateArns_h ?? []) {
        if (seen.has(ref)) continue;
        seen.add(ref);
        const scheduled = scheduledCerts.get(ref);
        const detail = scheduled?.notAfter ? `Expires ${scheduled.notAfter}` : undefined;
        if (scheduled?.read === true) {
          // An attempted read that returned only one field keeps that field and names the other unavailable;
          // it is never observed whole and never falls back to never-collected.
          const missing =
            scheduled.keyAlgorithm && scheduled.notAfter
              ? undefined
              : scheduled.keyAlgorithm
                ? "Expiry unavailable"
                : scheduled.notAfter
                  ? "Key algorithm unavailable"
                  : "Key algorithm and expiry unavailable";
          const value = scheduled.keyAlgorithm;
          const shown = [detail, missing].filter((part) => part !== undefined).join("; ");
          items.push({
            rule: certificate.id,
            resource: ref,
            status: missing === undefined ? "observed" : "unavailable",
            algorithm: value ?? "unknown",
            remedy:
              missing !== undefined
                ? "Check the certificate key algorithm, size and expiry before planning renewal."
                : value !== undefined && classicalKey.test(value)
                  ? "Plan certificate renewal with a supported post-quantum signature and test client compatibility."
                  : "Check that clients trust this certificate signature before relying on it.",
            ...(shown === "" ? {} : { detail: shown }),
          });
          continue;
        }
        if (scheduled?.read === false) {
          items.push({
            rule: certificate.id,
            resource: ref,
            status: "unavailable",
            algorithm: "unknown",
            remedy: "Check the certificate key algorithm, size and expiry before planning renewal.",
            ...(detail === undefined ? {} : { detail }),
          });
          continue;
        }
        const value = algorithms.get(ref);
        const algorithm = value && classicalKey.test(value) ? value : "unknown";
        items.push({
          rule: certificate.id,
          resource: ref,
          status: value === undefined ? "not-collected" : algorithm === "unknown" ? "unavailable" : "offline",
          algorithm,
          remedy:
            algorithm === "unknown"
              ? "Check the certificate key algorithm, size and expiry before planning renewal."
              : "Plan certificate renewal with a supported post-quantum signature and test client compatibility.",
          ...(detail === undefined ? {} : { detail }),
        });
      }
    }
    if (incomplete) {
      items.push({
        rule: listener.id,
        resource: resource.stable_id_h,
        status: "unavailable",
        algorithm: "unknown",
        remedy: "Complete the listener inventory before assessing TLS coverage.",
      });
    }
  }
  for (const { resource, material: m } of snapshot.byKind("apigw.api")) {
    if (m.executeApiDisabled === true) continue;
    const fixed = m.apiType === "http" || m.apiType === "websocket";
    if (!fixed && m.apiType !== "rest") continue;
    const name = typeof m.securityPolicy === "string" ? m.securityPolicy : "";
    const known =
      typeof m.endpointType === "string" ? documentedApiGatewayPolicy(name, m.endpointType, false) : undefined;
    items.push({
      rule: fixed ? http.id : rest.id,
      resource: resource.stable_id_h,
      status: fixed ? "provider-fixed" : known ? "observed" : "unavailable",
      algorithm: fixed ? fixedHttpPolicy.policyName : known ? name : "unknown",
      remedy: fixed
        ? "None yet. The provider sets this policy. Check client connection logs for the key exchange."
        : !known
          ? "Check the default endpoint type and TLS policy before planning a change."
          : known.hybridKeyExchangeDocumented
            ? "This policy supports hybrid key exchange. Check the deployed stages and client connection logs."
            : "Check which hybrid policies this endpoint supports and test clients before redeploying.",
    });
  }
  const seenDomains = new Set<string>();
  for (const { resource, material: m } of snapshot.byKind("apigw.api")) {
    // Coverage rides beside the rows: a failed, cut or skipped domain read is a gap on this API even when no
    // mapped row survived, so it can never render as the empty successful control.
    if (m.domainRead === "failed" || m.domainRead === "truncated" || m.domainRead === "skipped") {
      items.push({
        rule: domain.id,
        status: m.domainRead === "skipped" ? "not-collected" : "unavailable",
        resource: resource.stable_id_h,
        algorithm: "unknown",
        remedy: "Complete the custom domain inventory before assessing the TLS policy of the names clients use.",
        detail:
          m.domainRead === "failed"
            ? "Custom domain read failed"
            : m.domainRead === "truncated"
              ? "Custom domain read truncated"
              : "Custom domain read skipped",
      });
    }
    if (!Array.isArray(m.customDomains)) continue;
    for (const row of m.customDomains) {
      const parsedDomain = customDomain.safeParse(row);
      if (!parsedDomain.success) {
        items.push({
          rule: domain.id,
          status: "unavailable",
          resource: resource.stable_id_h,
          algorithm: "unknown",
          remedy: "Check the custom domain TLS policy and certificate before planning a change.",
        });
        continue;
      }
      const d = parsedDomain.data;
      const name = d.securityPolicy ?? "";
      // Repeated mappings of one domain and setting (several base paths, or the same name in both protocols)
      // are one readiness row, never a duplicate.
      const domainKey = `${d.domain_h ?? ""}|${name}|${d.certificateArn_h ?? ""}|${d.endpointType ?? ""}`;
      if (d.domain_h !== undefined && seenDomains.has(domainKey)) continue;
      seenDomains.add(domainKey);
      const known = d.endpointType ? documentedApiGatewayPolicy(name, d.endpointType, true) : undefined;
      items.push({
        rule: domain.id,
        status: known ? "observed" : "unavailable",
        resource: d.domain_h ?? d.certificateArn_h ?? resource.stable_id_h,
        algorithm: known ? name : "unknown",
        remedy: !known
          ? "Check the custom domain endpoint type and TLS policy before planning a change."
          : known.hybridKeyExchangeDocumented
            ? "This policy supports hybrid key exchange. Check the mapped stages and client connection logs."
            : "Test a hybrid TLS policy for this custom domain with the clients that use it, then check the certificate key.",
        ...(d.certificateArn_h === undefined ? {} : { detail: `Certificate ${d.certificateArn_h}` }),
      });
    }
  }
  // A denied or cut domain scope whose API inventory left no row at all still names its gap here, from the
  // collector's receipt alone: an empty successful inventory and a denied one must never render the same.
  // A scope an API row already disclosed (its own domainRead gap above) is not counted a second time.
  const domainApis = new Set([
    "apigateway:GetDomainNames",
    "apigateway:GetBasePathMappings",
    "apigateway:GetApiMappings",
  ]);
  const disclosedScopes = new Set<string>();
  for (const record of snapshot.byKind("apigw.api")) {
    if (record.material.domainRead === "failed" || record.material.domainRead === "truncated") {
      disclosedScopes.add(`${record.source.account}/${record.source.region}`);
    }
  }
  for (const receipt of receipts) {
    if (receipt.collector !== "apigateway") continue;
    const truncated = receipt.errors.some((e) => e.code === "DomainReadTruncated");
    const failed = truncated || receipt.errors.some((e) => e.code === "DomainReadFailed" || domainApis.has(e.api));
    if (!failed) continue;
    const scope = `${receipt.account}/${receipt.region ?? "global"}`;
    if (disclosedScopes.has(scope)) continue;
    disclosedScopes.add(scope);
    items.push({
      rule: domain.id,
      status: "unavailable",
      resource: sha256Hex(`apigateway-domain-scope:${scope}`).slice(0, 32),
      algorithm: "unknown",
      remedy: "Complete the custom domain inventory before assessing the TLS policy of the names clients use.",
      detail: truncated ? "Custom domain read truncated" : "Custom domain read failed",
    });
  }
  // The key name itself stays outside the evidence hash; its pair type is volatile evidence beside it. A pair
  // created after the instance launched is a later account entry with a reused name, never the launch key: the
  // historical type stays unknown however the collector stamped it.
  for (const { resource, material, volatile: m, untrusted } of snapshot.byKind("ec2.instance")) {
    if (!Object.hasOwn(untrusted, "material.KeyName")) continue;
    const created = typeof m.KeyPairCreateTime === "string" ? Date.parse(m.KeyPairCreateTime) : Number.NaN;
    const launched = typeof material.LaunchTime === "string" ? Date.parse(material.LaunchTime) : Number.NaN;
    // Only a demonstrated later creation is a replacement. Missing timestamps and conflicting same-name
    // entries are ambiguous evidence of a different kind, and neither may borrow the replacement's words.
    const replaced =
      m.KeyPairMatch === "replaced" ||
      (m.KeyPairMatch !== "conflicting" &&
        m.KeyPairMatch !== "ambiguous" &&
        Number.isFinite(created) &&
        Number.isFinite(launched) &&
        created > launched);
    const conflicting = m.KeyPairMatch === "conflicting";
    const ambiguous = m.KeyPairMatch === "ambiguous";
    const current =
      !conflicting && (m.CurrentKeyPairType === "rsa" || m.CurrentKeyPairType === "ed25519")
        ? m.CurrentKeyPairType
        : undefined;
    if (!replaced && !conflicting && !ambiguous && (m.KeyPairType === "rsa" || m.KeyPairType === "ed25519")) {
      items.push({
        rule: launch.id,
        status: "observed",
        resource: resource.stable_id_h,
        algorithm: m.KeyPairType === "rsa" ? "RSA" : "ED25519",
        remedy:
          m.KeyPairType === "rsa"
            ? "Replace the RSA launch key with an ED25519 key where clients support it, and check which keys the host still accepts. A post-quantum key pair type: none yet."
            : "None yet. No post-quantum key pair type is offered for launch keys. Check which keys the host still accepts.",
      });
      continue;
    }
    const denied = m.KeyPairsState === "denied" || m.KeyPairsState === "failed";
    const read = m.KeyPairsRead === true || m.KeyPairsState === "read";
    items.push({
      rule: launch.id,
      status: replaced || conflicting || ambiguous || denied || read ? "unavailable" : "not-collected",
      resource: resource.stable_id_h,
      algorithm: "unknown",
      remedy: replaced
        ? "The account key pair with the launch key name was created after this instance launched, so the launch key type is unknown. Check whether the launch key is RSA or ED25519 and which keys the host still accepts."
        : conflicting
          ? "Multiple conflicting key pair entries in the account use the launch key name, so the launch key type is unknown. Check whether the launch key is RSA or ED25519 and which keys the host still accepts."
          : ambiguous
            ? "The launch key pair entry cannot be matched to this launch because a timestamp is unavailable or the entries do not agree, so the launch key type is unknown. Check whether the launch key is RSA or ED25519 and which keys the host still accepts."
            : denied
              ? "The launch key pair listing could not be read. Check whether the launch key is RSA or ED25519 and which keys the host still accepts."
              : read
                ? "The launch key pair is not in the account listing. Check whether the launch key is RSA or ED25519 and which keys the host still accepts."
                : "Check whether the launch key is RSA or ED25519 and which keys the host still accepts.",
      ...((replaced || ambiguous) && current !== undefined
        ? { detail: `Current account entry is ${current === "rsa" ? "RSA" : "ED25519"}` }
        : {}),
    });
  }
  for (const { resource, material: m } of snapshot.byKind("s3.bucket")) {
    const read = z.object({ policy: z.literal(true) }).safeParse(m.Reads).success;
    const policy = read ? bucketPolicy.safeParse(m.Policy) : null;
    const unavailable = !read || (m.Policy !== undefined && !policy?.success);
    const condition =
      policy?.success &&
      policy.data.Statement.some((s) => s.Condition?.some((c) => /^(aws:securetransport|s3:tlsversion)$/i.test(c.key)));
    items.push({
      rule: bucket.id,
      status: unavailable ? "unavailable" : "not-collected",
      resource: resource.stable_id_h,
      algorithm: "unknown",
      remedy: unavailable
        ? "Read the bucket policy before assessing transport requirements."
        : condition
          ? "Review the scope of the TLS conditions. Check connection logs for the key exchange."
          : "Check the bucket transport requirements and client key exchange separately.",
    });
  }
  for (const { resource, material } of snapshot.byKind("kms.key")) {
    const spec = material.KeySpec;
    if (typeof spec === "string" && otherKeys.test(spec)) continue;
    const algorithm = typeof spec === "string" && classicalKey.test(spec) ? spec : "unknown";
    items.push({
      rule: key.id,
      status: algorithm === "unknown" ? "unavailable" : "observed",
      resource: resource.stable_id_h,
      algorithm,
      remedy:
        algorithm === "unknown"
          ? "Check the key specification and usage before planning migration."
          : material.KeyUsage === "SIGN_VERIFY"
            ? "Test a post-quantum signing key and migrate verifiers before changing signers."
            : "Review key usage and test a compatible post-quantum replacement before migration.",
    });
  }
  return items;
}

export interface ReadinessReport {
  readonly items: readonly ReadinessItem[];
  readonly unread: Readonly<Record<string, string>>;
  readonly counts: {
    readonly total: number;
    readonly observed: number;
    readonly providerFixed: number;
    readonly offline: number;
    readonly notCollected: number;
    readonly unavailable: number;
  };
}

/** The full scheduled report: every item with its setting and remedy, plus what scheduled Watch still cannot read. */
export function buildReadinessReport(
  items: readonly ReadinessItem[],
  cloudFront?: "complete" | "partial",
): ReadinessReport {
  const counts = { total: items.length, observed: 0, providerFixed: 0, offline: 0, notCollected: 0, unavailable: 0 };
  for (const item of items) {
    if (item.status === "observed") counts.observed += 1;
    else if (item.status === "provider-fixed") counts.providerFixed += 1;
    else if (item.status === "offline") counts.offline += 1;
    else if (item.status === "not-collected") counts.notCollected += 1;
    else counts.unavailable += 1;
  }
  const unread =
    cloudFront === "complete"
      ? READINESS.unread
      : {
          ...READINESS.unread,
          CloudFront:
            cloudFront === "partial"
              ? "Some distribution, tenant or origin settings could not be read. Only the settings shown were assessed."
              : "This run did not collect CloudFront viewer and origin TLS settings.",
        };
  return { items, unread, counts };
}

const STATUS_WORDS: Readonly<Record<ReadinessItem["status"], string>> = {
  observed: "observed",
  "provider-fixed": "provider-fixed",
  offline: "offline evidence",
  "not-collected": "not collected",
  unavailable: "unavailable",
};

/** The report's own prose, defined once so the text renderer and the copy guard read the same strings. */
export const READINESS_HEADING = "Post-quantum readiness";
export const READINESS_LEDE = "Each row names one resource, the exact setting Watch read, and the remedy or none yet.";
export const READINESS_COLUMNS = "Resource | Check | Setting | Status | Remedy";
export const READINESS_UNREAD_HEADING = "Outside scheduled Watch coverage";

/** The one counts template of the text report, shared with the copy guard. */
export function readinessCountsLine(counts: ReadinessReport["counts"]): string {
  return `Items ${counts.total} · observed ${counts.observed} · provider-fixed ${counts.providerFixed} · offline evidence ${counts.offline} · not collected ${counts.notCollected} · unavailable ${counts.unavailable}`;
}

/** Rows past the stored bound are counted in the summary but not listed: the text says exactly how many. */
export function readinessOmittedLine(saved: number, total: number, omitted: number): string {
  return `Saved rows ${saved} of ${total}. ${omitted} ${omitted === 1 ? "row" : "rows"} past the saved limit ${omitted === 1 ? "is" : "are"} counted above but not listed here.`;
}

/** One plain-text rendering of the report, shared by the console panel's export and the run record. */
export function renderReadinessReportText(report: ReadinessReport): string {
  const lines = [READINESS_HEADING, READINESS_LEDE, readinessCountsLine(report.counts), "", READINESS_COLUMNS];
  for (const item of report.items) {
    lines.push(
      `${item.resource} | ${item.rule} | ${item.algorithm}${item.detail === undefined ? "" : ` (${item.detail})`} | ${STATUS_WORDS[item.status]} | ${item.remedy}`,
    );
  }
  lines.push("", READINESS_UNREAD_HEADING);
  for (const [name, text] of Object.entries(report.unread)) lines.push(`${name}: ${text}`);
  return `${lines.join("\n")}\n`;
}

export interface StoredReadinessView {
  readonly items: readonly ReadinessItem[];
  readonly overflow?: readonly ReadinessItem[];
  readonly unread: readonly { readonly surface: string; readonly text: string }[];
  readonly total: number;
  readonly counts?: {
    readonly observed: number;
    readonly providerFixed: number;
    readonly offline: number;
    readonly unavailable: number;
    readonly notCollected: number;
  };
}

/** Every row a stored report holds: the panel preview plus the overflow rows stored beside it. */
export function savedReadinessRows(view: StoredReadinessView): readonly ReadinessItem[] {
  return [...view.items, ...(view.overflow ?? [])];
}

/** Rows of the full report past the stored bound: counted in the summary, never promised in the download. */
export function omittedReadinessRows(view: StoredReadinessView): number {
  return Math.max(0, view.total - savedReadinessRows(view).length);
}

/** The stored report as plain text: every saved row, the persisted true counts, and the exact omitted count. */
export function renderStoredReadinessText(view: StoredReadinessView): string {
  const items: ReadinessItem[] = savedReadinessRows(view).map((item) => ({
    rule: item.rule,
    resource: item.resource,
    status: item.status,
    algorithm: item.algorithm,
    remedy: item.remedy,
    ...(item.detail === undefined ? {} : { detail: item.detail }),
  }));
  const rebuilt = buildReadinessReport(items);
  const report: ReadinessReport = {
    items,
    unread: Object.fromEntries(view.unread.map((u) => [u.surface, u.text])),
    counts:
      view.counts === undefined
        ? rebuilt.counts
        : {
            total: view.total,
            observed: view.counts.observed,
            providerFixed: view.counts.providerFixed,
            offline: view.counts.offline,
            notCollected: view.counts.notCollected,
            unavailable: view.counts.unavailable,
          },
  };
  const omitted = omittedReadinessRows(view);
  const text = renderReadinessReportText(report);
  return omitted === 0 ? text : `${text}${readinessOmittedLine(items.length, view.total, omitted)}\n`;
}

const FORBIDDEN_COPY: readonly (readonly [RegExp, string])[] = [
  [/\b(?:NIST|NSA|CISA|CNSA|GCHQ|BSI|ENISA|NCSC)\b/, "agency name"],
  [/\b(?:Amazon|Microsoft|Google|Cloudflare|IBM|Oracle)\b/, "company name"],
  [/\bdeadline\b/i, "deadline"],
  [/\bcomply by\b|\bcompliance\b/i, "compliance wording"],
  [/\b(?:by|before|until) (?:20\d\d)\b/, "dated demand"],
  [/\b20\d\d\b/, "standalone year"],
  [/\bmandat(?:e|ed|ory)\b/i, "mandate wording"],
  [/\bcomplete before\b/i, "dated demand"],
];

/**
 * Customer-facing readiness prose names no agency, company or deadline. Exact setting identifiers (a policy name or a
 * key specification a provider returned) are data, not prose, and are never passed here.
 */
export function readinessCopyViolations(prose: readonly string[]): string[] {
  const out: string[] = [];
  for (const line of prose) {
    for (const [pattern, label] of FORBIDDEN_COPY) {
      if (pattern.test(line)) out.push(`${label}: ${line}`);
    }
  }
  return out;
}

/**
 * A detail's human-written words without the provider values it carries: an expiry date and a keyed resource
 * hash are data, never prose, so they are stripped before the guard reads the line. Everything else a detail
 * says — a missing-field explanation, a failed-read note — is prose the guard must see whole.
 */
export function readinessDetailProse(detail: string): string {
  return detail
    .replace(/\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?\b/g, "")
    .replace(/\b[0-9a-f]{32,64}\b/g, "")
    .trim();
}

/** Every customer-facing prose string of a report, for the copy guard: headings, the counts line, status words,
 * every remedy and every detail's own words, and the unread surfaces. Exact provider identifiers (`algorithm`)
 * and expiry dates are data and stay outside this list. */
export function readinessProse(report: ReadinessReport): string[] {
  return [
    READINESS_HEADING,
    READINESS_LEDE,
    readinessCountsLine(report.counts),
    READINESS_COLUMNS,
    ...Object.values(STATUS_WORDS),
    READINESS_UNREAD_HEADING,
    readinessOmittedLine(1, 2, 1),
    readinessOmittedLine(1, 3, 2),
    ...report.items.map((item) => item.remedy),
    ...report.items.flatMap((item) => (item.detail === undefined ? [] : [readinessDetailProse(item.detail)])),
    ...Object.keys(report.unread),
    ...Object.values(report.unread),
  ];
}
