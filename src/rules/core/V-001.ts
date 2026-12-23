import { z } from "zod";
import { CREDENTIAL_DETECTOR_IDS } from "../../fieldpolicy/detectors.js";
import type {
  DetectorId,
  EvidenceCitation,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  KeyedHash,
  Sev,
} from "../../model/index.js";
import {
  Finding as FindingSchema,
  fingerprintFor,
  KeyedHash as KeyedHashSchema,
  ruleMajor,
} from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { type AnyVerifiedFact, isVerified, isVerifiedTrue, verified } from "../facts/index.js";
import { type Rule, type RuleCtx, stateCoverage } from "../types.js";

// V-001 Credentials in workload config.
const RULE_ID = "V-001";
const VERSION = "1.0";

// What the rule may report, taken from the registry's own partition rather than restated here: a detector is reportable
// iff it is a credential detector (fieldpolicy/detectors.ts `kind`).
export const CREDENTIAL_DETECTORS: ReadonlySet<DetectorId> = CREDENTIAL_DETECTOR_IDS;

// Live credential material and active key matches are stronger evidence than entropy alone.
const SECRET_MATERIAL: ReadonlySet<DetectorId> = new Set<DetectorId>([
  "aws_secret_key",
  "pem",
  "slack_token",
  "github_token",
  "sk_prefix_key",
  "google_api_key",
  "url_userinfo",
  "presigned_url",
  // The opt-in crypto pack: a raw private key and a seed phrase are the material itself, not a reference to it.
  "hex64",
  "bip39",
]);

const CONFIGMAP_DATA_RE = /^material\.(data|binary_data)\[([0-9]+)\]$/;

const EnvEntry = z.looseObject({
  inline: z.boolean(),
  name_shape: z.enum(["credential", "other"]).default("other"),
});
// The entries whose value IS the cluster's own CA, as the kubelet mounted it into this pod
// (collectors/k8s/configmaps.ts `cluster_ca_data`).
const ConfigMapMaterial = z.looseObject({
  cluster_ca_data: z.array(z.number().int().nonnegative()).default([]),
  cluster_ca_binary_data: z.array(z.number().int().nonnegative()).default([]),
  // In Warden's own namespace (collectors/k8s/configmaps.ts), and created immutable.
  is_self: z.boolean().default(false),
  immutable: z.boolean().default(false),
});

// The two measures a digest or a signature meets as well as a key does: 64 hex characters (a SHA-256) and the entropy of
// base64. Warden's own immutable ConfigMaps carry its signed release, whose files are digests and signatures, and only
// Warden's gate may write a ConfigMap in its namespace (the chart's admission guard). There, and only for these two, a
// match is counted and never reported; a key's own shape (a private key block, an AWS secret key, a token) still is.
const DIGEST_SHAPED: ReadonlySet<DetectorId> = new Set<DetectorId>(["high_entropy", "hex64"]);
const Container = z.looseObject({ image_h: KeyedHashSchema.nullable().optional(), env: z.array(EnvEntry).default([]) });
const PodSpecFacts = z.looseObject({
  containers: z.array(Container).default([]),
  init_containers: z.array(Container).default([]),
  ephemeral_containers: z.union([z.number(), z.array(Container)]).optional(),
});
const WorkloadMaterial = z.looseObject({ spec: PodSpecFacts.optional(), template: PodSpecFacts.optional() });

// Coverage phrases (plain text, Finding.coverage_note).
const NOT_SCANNED_NOTE = "ConfigMap values not scanned (policy)";
// A rule may not import the renderer's `plural`, and one count reads as machine output when it disagrees with its noun:
// "1 high-entropy values" is machine output, not a sentence.
const publicKeyNote = (n: number): string =>
  n === 1
    ? "1 ConfigMap value not reported: it is a certificate or public key"
    : `${n} ConfigMap values not reported: each is a certificate or public key`;
const PublicPem = z.looseObject({
  data: z.array(z.number().int().nonnegative()).default([]),
  binary_data: z.array(z.number().int().nonnegative()).default([]),
});
const clusterCaNote = (n: number): string =>
  n === 1
    ? "1 ConfigMap value not reported: it is the cluster CA mounted into this pod, byte for byte"
    : `${n} ConfigMap values not reported: each is the cluster CA mounted into this pod, byte for byte`;
const ownReleaseNote = (n: number): string =>
  n === 1
    ? "1 Warden configuration value not reported: it matched only the digest or entropy measure"
    : `${n} Warden configuration values not reported: each matched only the digest or entropy measure`;

// The finding contract's own bound on a coverage note: the sentences above, joined, stay inside it or give way to one
// sentence that keeps every count and drops only the explanations.
const NOTE_MAX = FindingSchema.shape.coverage_note.unwrap().maxLength ?? 200;
const countOf = (n: number, one: string, many: string): string => (n === 1 ? `1 is ${one}` : `${n} are ${many}`);

function declinedNote(notes: readonly string[], clusterCa: number, publicKeys: number, ownDigests: number): string {
  const joined = notes.join("; ");
  if (joined.length <= NOTE_MAX) return joined;
  const parts = [
    ...(clusterCa > 0
      ? [countOf(clusterCa, "the cluster CA mounted into this pod", "the cluster CA mounted into this pod")]
      : []),
    ...(publicKeys > 0 ? [countOf(publicKeys, "a certificate or public key", "certificates or public keys")] : []),
    ...(ownDigests > 0 ? [countOf(ownDigests, "a Warden digest or signature", "Warden digests or signatures")] : []),
  ];
  const total = clusterCa + publicKeys + ownDigests;
  const short = `${total} ConfigMap ${total === 1 ? "value" : "values"} not reported: ${parts.join(", ")}`;
  // Every count is a fact of the finding as well (suppressed_*), so a note cut to the bound loses no number.
  return short.length <= NOTE_MAX ? short : short.slice(0, NOTE_MAX);
}

export const TITLES = {
  active_key: "Active IAM access key inline in workload configuration",
  secret: "Secret material inline in workload configuration",
  name_only: "Credential-shaped variable name with an inline value",
} as const;

interface Hit {
  record: EvidenceRecord;
  field: string;
  detector: DetectorId | "none";
  image_h?: KeyedHash;
  name_shaped: boolean;
}

// A pod's reduced spec sits under `spec`, a workload's template under `template` (collectors/k8s/podspec.ts).
function specKeyOf(record: EvidenceRecord): "spec" | "template" {
  return record.kind === "k8s.pod" ? "spec" : "template";
}

function collectHits(ctx: RuleCtx): {
  byCredential: Map<KeyedHash, Hit[]>;
  nameOnly: Hit[];
  clusterCa: number;
  publicKeys: number;
  ownDigests: number;
} {
  const byCredential = new Map<KeyedHash, Hit[]>();
  const nameOnly: Hit[] = [];
  let clusterCa = 0;
  let publicKeys = 0;
  let ownDigests = 0;
  const push = (h: KeyedHash, hit: Hit): void => {
    const list = byCredential.get(h);
    if (list === undefined) byCredential.set(h, [hit]);
    else list.push(hit);
  };
  for (const kind of ["k8s.workload", "k8s.pod"] as const) {
    for (const record of ctx.snapshot.byKind(kind)) {
      const specKey = specKeyOf(record);
      const spec = WorkloadMaterial.safeParse(record.material).data?.[specKey];
      if (!spec) continue;
      for (const group of ["containers", "init_containers", "ephemeral_containers"] as const) {
        const containers = spec[group];
        if (!Array.isArray(containers)) continue;
        for (const [ci, container] of containers.entries()) {
          const prefix = `material.${specKey}.${group}[${ci}]`;
          const collect = (field: string, name_shaped: boolean) => {
            const fp = record.fingerprints[field];
            const hit: Hit = { record, field, detector: "none", name_shaped };
            if (container.image_h != null) hit.image_h = container.image_h;
            if (fp && CREDENTIAL_DETECTORS.has(fp.detector)) {
              // The installation's own release digests match these two detectors.
              if (record.volatile.is_self === true && !name_shaped && DIGEST_SHAPED.has(fp.detector)) ownDigests++;
              else push(fp.hmac, { ...hit, detector: fp.detector });
            } else if (name_shaped) nameOnly.push(hit);
          };
          collect(`${prefix}.args`, false);
          container.env.forEach((env, ei) => {
            if (env.inline) collect(`${prefix}.env[${ei}].value`, env.name_shape === "credential");
          });
        }
      }
    }
  }
  if (ctx.policy.policy.kubernetes.configmap_values === "scan-values") {
    for (const record of ctx.snapshot.byKind("k8s.configmap")) {
      const material = ConfigMapMaterial.safeParse(record.material).data;
      const mountedCa = {
        data: new Set(material?.cluster_ca_data ?? []),
        binary_data: new Set(material?.cluster_ca_binary_data ?? []),
      };
      const pem = PublicPem.safeParse(record.volatile.public_pem).data;
      const ssh = PublicPem.safeParse(record.volatile.ssh_public_keys).data;
      const publicPem = { data: new Set(pem?.data ?? []), binary_data: new Set(pem?.binary_data ?? []) };
      const publicSsh = { data: new Set(ssh?.data ?? []), binary_data: new Set(ssh?.binary_data ?? []) };
      for (const [path, fp] of Object.entries(record.fingerprints)) {
        const m = CONFIGMAP_DATA_RE.exec(path);
        if (m === null) continue;
        // The entry's value is the cluster CA the kubelet gave us; counted, never reported.
        if (mountedCa[m[1] as "data" | "binary_data"].has(Number(m[2]))) {
          clusterCa += 1;
          continue;
        }
        // Certificates and public keys are public by design: counted, never reported.
        const collection = m[1] as "data" | "binary_data";
        const index = Number(m[2]);
        if (publicPem[collection].has(index) || (fp.detector === "high_entropy" && publicSsh[collection].has(index))) {
          publicKeys += 1;
          continue;
        }
        if (!CREDENTIAL_DETECTORS.has(fp.detector)) continue;
        if (material?.is_self === true && material.immutable && DIGEST_SHAPED.has(fp.detector)) {
          ownDigests += 1;
          continue;
        }
        push(fp.hmac, { record, field: path, detector: fp.detector, name_shaped: false });
      }
    }
  }
  return { byCredential, nameOnly, clusterCa, ownDigests, publicKeys };
}

function citations(hits: readonly Hit[]): { evidence: EvidenceCitation[]; records: EvidenceRecord[] } {
  const fieldsByEid = new Map<string, { record: EvidenceRecord; fields: FieldPath[] }>();
  for (const h of hits) {
    const entry = fieldsByEid.get(h.record.eid);
    const field = `fingerprints.${h.field}`;
    if (entry === undefined) fieldsByEid.set(h.record.eid, { record: h.record, fields: [field] });
    else if (!entry.fields.includes(field)) entry.fields.push(field);
  }
  const ordered = [...fieldsByEid.values()].sort((a, b) => (a.record.eid < b.record.eid ? -1 : 1));
  return {
    evidence: ordered.map((e) => cite(e.record, e.fields.sort())),
    records: ordered.map((e) => e.record),
  };
}

function buildFinding(
  rule: Rule,
  ctx: RuleCtx,
  hits: readonly Hit[],
  conditionKeys: readonly string[],
  floor: Sev,
  title: string,
  facts: Facts,
  note: string,
  extraBasis: readonly AnyVerifiedFact[] = [],
): Finding {
  const { evidence, records } = citations(hits);
  const first = records[0] as EvidenceRecord;
  const fleets = new Set(hits.map((h) => h.image_h).filter((h): h is KeyedHash => h !== undefined)).size;
  const clusters = new Set(records.map((r) => r.source.cluster ?? "")).size;
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: floor,
    ceiling: floor === "low" ? "low" : "critical",
    band: rule.band,
    basis: [
      verified("use", "inline_credential_secret", facts.secret_material === true, {
        source: first.kind,
        kind: "evidence",
        observed_at: first.observed_at,
        refs: [first.eid],
      }),
      ...extraBasis,
    ],
  });
  const spec = {
    conditionKeys,
    mode: "state" as const,
    title,
    account: first.source.account,
    resources: records.map(resourceOf),
    evidence,
    facts: {
      ...facts,
      places: hits.length,
      env_places: hits.filter((h) => h.field.includes(".env[")).length,
      configmap_places: hits.filter((h) => h.record.kind === "k8s.configmap").length,
      fleet_key: "image",
      fleet_size: fleets,
      clusters,
      name_shaped: hits.some((h) => h.name_shaped),
    },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: ["T1552.001"], sources: [...rule.sources] },
    exposure: graded.exposure,
    ...(first.source.cluster !== undefined ? { cluster: first.source.cluster } : {}),
    ...(note.length > 0 ? { coverage_note: note } : {}),
  };
  return makeFinding(rule, ctx.clock, spec);
}

export const V001: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Credential-shaped inline value in workload configuration",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state", "diff"],
  band: ["low", "critical"],
  sources: ["aws K8-09", "aws SC-04", "attck T1552.001"],
  needs: ["k8s.workload", "k8s.pod", "k8s.configmap", "iam.access_key"],
  remediation: "R-02",
  fixtures: {
    positive: [
      "fixtures/rules/V-001/pos/inline-akia-matches-active-key.json",
      "fixtures/rules/V-001/pos/secret-in-configmap-and-pods.json",
    ],
    negative: [
      "fixtures/rules/V-001/neg/valuefrom-and-benign-values.json",
      "fixtures/rules/V-001/neg/estate-benign-shapes.json",
    ],
    empty: ["fixtures/rules/V-001/empty/k8s-receipt-failed.json"],
  },
  evaluate(ctx) {
    const { byCredential, nameOnly, clusterCa, ownDigests, publicKeys } = collectHits(ctx);
    const cov = stateCoverage(ctx);
    const iamObservedFor = (account: EvidenceRecord["source"]["account"]): boolean => {
      const scope = { account, region: "global" as const };
      return cov.needStatus("iam.access_key", scope) === "OK" && !cov.declaredUnread("iam.access_key", scope);
    };
    // What the rule declined to report, so a suppression is never a silent pass.
    const notes: string[] = [];
    if (ctx.policy.policy.kubernetes.configmap_values !== "scan-values") notes.push(NOT_SCANNED_NOTE);
    if (clusterCa > 0) notes.push(clusterCaNote(clusterCa));
    if (publicKeys > 0) notes.push(publicKeyNote(publicKeys));
    if (ownDigests > 0) notes.push(ownReleaseNote(ownDigests));
    const note = declinedNote(notes, clusterCa, publicKeys, ownDigests);
    const suppressed: Facts = {
      ...(clusterCa > 0 ? { suppressed_cluster_ca: clusterCa } : {}),
      ...(publicKeys > 0 ? { suppressed_public_keys: publicKeys } : {}),
      ...(ownDigests > 0 ? { suppressed_own_digests: ownDigests } : {}),
    };
    const out: Finding[] = [];
    for (const [hmac, hits] of [...byCredential.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      const firstHit = hits[0];
      if (firstHit === undefined) continue;
      const account = firstHit.record.source.account;
      const activeFact = ctx.facts.use.activeAccessKey(hmac, account);
      const isActive = isVerifiedTrue(activeFact);
      const detectors = hits.map((hit) => hit.detector as DetectorId);
      const detector =
        detectors.find((id) => id === "aws_access_key_id" && isActive) ??
        detectors.find((id) => SECRET_MATERIAL.has(id)) ??
        detectors.find((id) => id !== "high_entropy") ??
        "high_entropy";
      const matchesActive = detector === "aws_access_key_id" && isActive;
      const secret = SECRET_MATERIAL.has(detector);
      const facts: Facts = {
        ...suppressed,
        credential_h: hmac,
        detector,
        secret_material: secret,
        iam_keys_observed: iamObservedFor(account),
      };
      if (matchesActive || isVerified(activeFact)) facts.matches_active_iam_key = matchesActive;
      const entropyOnly = detector === "high_entropy";
      const title = matchesActive ? TITLES.active_key : secret ? TITLES.secret : V001.title;
      out.push(
        buildFinding(
          V001,
          ctx,
          hits,
          [`fp:${hmac}`],
          matchesActive || secret ? "critical" : entropyOnly ? "low" : "high",
          title,
          facts,
          note,
          [activeFact],
        ),
      );
    }
    for (const hit of nameOnly.sort((a, b) => `${a.record.eid}${a.field}`.localeCompare(`${b.record.eid}${b.field}`))) {
      out.push(
        buildFinding(
          V001,
          ctx,
          [hit],
          [`ref:${hit.record.eid}:${hit.field}`],
          "high",
          TITLES.name_only,
          {
            ...suppressed,
            detector: "none",
            secret_material: false,
            iam_keys_observed: iamObservedFor(hit.record.source.account),
          },
          note,
        ),
      );
    }
    return out;
  },
  fingerprint(f) {
    const h = f.facts.credential_h;
    if (typeof h === "string") return fingerprintFor(RULE_ID, ruleMajor(VERSION), [`fp:${h}`]);
    const first = f.evidence[0];
    const field = first?.fields[0]?.replace(/^fingerprints\./, "") ?? "";
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [`ref:${first?.ref ?? ""}:${field}`]);
  },
};
