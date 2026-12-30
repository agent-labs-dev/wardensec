import { z } from "zod";
import type { EvidenceRecord, Facts, Finding, KeyedHash, SourceRef } from "../../model/index.js";
import { fingerprintFor, KeyedHash as KeyedHashSchema, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { gateChecks } from "../checks.js";
import { verified } from "../facts/index.js";
import { actionCovers } from "../shared/glob.js";
import { type CheckDecl, type Rule, type RuleCtx, stateSnapshot } from "../types.js";

// V-036 Enclave-gated key posture (row V-036; aws; the crypto-signing pack).
const RULE_ID = "V-036";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws CS-05", "aws CS-06"];
const MAX_CITATIONS = 25;
const ATTESTATION_PREFIX = "kms:recipientattestation:";
// The key conditions that pin an image: its measurement, or a platform register.
const PIN_KEYS: ReadonlySet<string> = new Set([
  "kms:recipientattestation:imagesha384",
  ...Array.from({ length: 9 }, (_, i) => `kms:recipientattestation:pcr${i}`),
  ...Array.from({ length: 9 }, (_, i) => `kms:recipientattestation:nitrotpmpcr${i}`),
]);
const PIN_OPS: ReadonlySet<string> = new Set([
  "stringlike",
  "foranyvalue:stringlike",
  "stringequals",
  "stringequalsignorecase",
  "foranyvalue:stringequals",
  "foranyvalue:stringequalsignorecase",
]);
// The actions that hand the caller plaintext or let it re-key what the key protects. The WithoutPlaintext forms and
// ReEncryptTo return ciphertext only.
const DECRYPT_ACTIONS = ["decrypt", "generatedatakey", "generatedatakeypair", "reencryptfrom", "derivesharedsecret"];
const HOST_DRIFT_PATHS = [
  "material.ImageId",
  "material.IamInstanceProfile",
  "material.MetadataOptions",
  "material.EnclaveOptions",
  "material.LaunchTemplate",
];

export const TITLES = {
  ENCLAVE_KEY_UNATTESTED: "Key opens to an enclave host's role without requiring attestation",
  ATTESTATION_UNPINNED: "Key policy requires attestation but accepts any enclave image",
  ENCLAVE_HOST_DRIFT: "Enclave host changed its image, role or metadata settings",
} as const;
type Code = keyof typeof TITLES;

const CHECK: Readonly<Record<Code, string>> = {
  ENCLAVE_KEY_UNATTESTED: "enclave_key_unattested",
  ATTESTATION_UNPINNED: "attestation_unpinned",
  ENCLAVE_HOST_DRIFT: "enclave_host_drift",
};

const CHECKS: readonly CheckDecl[] = [
  {
    id: CHECK.ENCLAVE_KEY_UNATTESTED,
    mode: "state",
    needs: ["kms.key", "ec2.instance", "iam.instance_profile"],
    titles: [TITLES.ENCLAVE_KEY_UNATTESTED],
  },
  { id: CHECK.ATTESTATION_UNPINNED, mode: "state", needs: ["kms.key"], titles: [TITLES.ATTESTATION_UNPINNED] },
  { id: CHECK.ENCLAVE_HOST_DRIFT, mode: "diff", needs: ["ec2.instance"], titles: [TITLES.ENCLAVE_HOST_DRIFT] },
];

const Condition = z.looseObject({ op: z.string(), key: z.string(), values: z.array(z.unknown()).optional() });
const Statement = z.looseObject({
  Effect: z.enum(["Allow", "Deny"]).optional(),
  Action: z.array(z.string()).optional(),
  NotAction: z.array(z.string()).optional(),
  Principal: z
    .looseObject({ Any: z.boolean().optional(), AWS: z.array(z.looseObject({ h: KeyedHashSchema })).optional() })
    .optional(),
  NotPrincipal: z.unknown().optional(),
  Condition: z.array(Condition).optional(),
});
type Statement = z.infer<typeof Statement>;
const KeyMaterial = z.looseObject({
  KeyState: z.string().optional(),
  Enabled: z.boolean().optional(),
  Policy: z.looseObject({ Statement: z.array(z.unknown()).optional() }).optional(),
});
const InstanceMaterial = z.looseObject({
  EnclaveOptions: z.looseObject({ Enabled: z.boolean().optional() }).optional(),
  IamInstanceProfile: z.looseObject({ Arn_h: KeyedHashSchema.optional() }).optional(),
  State: z.looseObject({ Name: z.string().optional() }).optional(),
});
const ProfileMaterial = z.looseObject({
  Arn_h: KeyedHashSchema.optional(),
  Roles: z.array(z.looseObject({ Arn_h: KeyedHashSchema.optional() })).optional(),
});

const byEid = (a: EvidenceRecord, b: EvidenceRecord): number => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0);

function decrypts(s: Statement): boolean {
  return DECRYPT_ACTIONS.some((a) => {
    const matches = (p: string) => actionCovers(p, `kms:${a}`);
    return s.NotAction === undefined ? s.Action?.some(matches) : !s.NotAction.some(matches);
  });
}

const attestationConditions = (s: Statement) =>
  (s.Condition ?? []).filter((c) => c.key.toLowerCase().startsWith(ATTESTATION_PREFIX));

// A value that accepts any image: a wildcard, or a pattern the normaliser keyed as one.
const acceptsAny = (v: unknown): boolean =>
  typeof v === "string" && (v === "*" || v.startsWith("wild:") || v.includes("*"));

// A positive wildcard or a presence check still requires a document, but does not pin its image.
function requiresAttestation(s: Statement): boolean {
  return attestationConditions(s).some(
    ({ op, values }) =>
      values !== undefined &&
      values.length > 0 &&
      (PIN_OPS.has(op.toLowerCase()) || (op === "Null" && values.every((v) => v === false || v === "false"))),
  );
}

function pinned(s: Statement): boolean {
  return attestationConditions(s).some(
    (c) =>
      PIN_KEYS.has(c.key.toLowerCase()) &&
      PIN_OPS.has(c.op.toLowerCase()) &&
      (c.values ?? []).length > 0 &&
      !(c.values ?? []).some(acceptsAny),
  );
}

// A condition under which a Deny refuses every call that does not carry a pinned attestation.
function demandsPin(c: { op: string; key: string; values?: unknown[] | undefined }): boolean {
  if (!PIN_KEYS.has(c.key.toLowerCase())) return false;
  const op = c.op.toLowerCase();
  const vs = c.values ?? [];
  if (op === "null") return vs.length > 0 && vs.every((v) => v === true || v === "true");
  return /^string(notequals|notequalsignorecase|notlike)$/.test(op) && vs.length > 0 && !vs.some(acceptsAny);
}

// Whether a Deny on the key refuses `role` (a role ARN hash) every unattested decrypting call.
function closes(s: Statement, role: KeyedHash): boolean {
  if (s.Effect !== "Deny" || s.NotPrincipal !== undefined || !decrypts(s)) return false;
  if (s.Principal?.Any !== true && !(s.Principal?.AWS ?? []).some((p) => p.h === role)) return false;
  const conds = s.Condition ?? [];
  return conds.length > 0 && conds.every(demandsPin);
}

interface KeyView {
  record: EvidenceRecord;
  statements: Statement[];
}

function keysOf(ctx: RuleCtx): KeyView[] {
  const out: KeyView[] = [];
  for (const record of [...stateSnapshot(ctx).byKind("kms.key")].sort(byEid)) {
    const m = KeyMaterial.safeParse(record.material);
    if (!m.success) continue;
    // A key on its way out, or one switched off, opens to nobody.
    if ((m.data.KeyState !== undefined && m.data.KeyState !== "Enabled") || m.data.Enabled === false) continue;
    const statements = (m.data.Policy?.Statement ?? []).flatMap((s) => {
      const p = Statement.safeParse(s);
      return p.success ? [p.data] : [];
    });
    out.push({ record, statements });
  }
  return out;
}

interface Host {
  record: EvidenceRecord;
  profile_h: KeyedHash | undefined;
}

function enclaveHosts(ctx: RuleCtx): Host[] {
  const out: Host[] = [];
  for (const record of [...stateSnapshot(ctx).byKind("ec2.instance")].sort(byEid)) {
    const m = InstanceMaterial.safeParse(record.material);
    if (!m.success || m.data.EnclaveOptions?.Enabled !== true) continue;
    const state = m.data.State?.Name;
    if (state === "terminated" || state === "shutting-down") continue;
    out.push({ record, profile_h: m.data.IamInstanceProfile?.Arn_h });
  }
  return out;
}

// The roles each enclave host runs as, by the hash of the role's ARN, with the hosts that hold each.
function hostRoles(ctx: RuleCtx, hosts: readonly Host[]): Map<KeyedHash, EvidenceRecord[]> {
  const rolesOfProfile = new Map<KeyedHash, KeyedHash[]>();
  for (const record of stateSnapshot(ctx).byKind("iam.instance_profile")) {
    const m = ProfileMaterial.safeParse(record.material);
    if (!m.success || m.data.Arn_h === undefined) continue;
    rolesOfProfile.set(
      m.data.Arn_h,
      (m.data.Roles ?? []).flatMap((r) => (r.Arn_h === undefined ? [] : [r.Arn_h])),
    );
  }
  const out = new Map<KeyedHash, EvidenceRecord[]>();
  for (const host of hosts) {
    if (host.profile_h === undefined) continue;
    for (const role of rolesOfProfile.get(host.profile_h) ?? []) out.set(role, [...(out.get(role) ?? []), host.record]);
  }
  return out;
}

function make(
  rule: Rule,
  ctx: RuleCtx,
  code: Code,
  primary: EvidenceRecord,
  cited: Array<{ record: EvidenceRecord; fields: string[] }>,
  facts: Facts,
  gated: boolean,
  mode: "state" | "diff",
): Finding {
  const prov = {
    source: primary.kind,
    kind: "evidence" as const,
    observed_at: primary.observed_at,
    refs: [primary.eid],
  };
  const gatedFact = verified("reach", "enclave_key_gated", code === "ENCLAVE_KEY_UNATTESTED" && gated, prov);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: "high",
    ceiling: "critical",
    band: rule.band,
    escalate: [{ when: gatedFact, to: "critical" }],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [CHECK[code], primary.eid],
    mode,
    title: TITLES[code],
    account: primary.source.account,
    region: primary.source.region,
    resources: [resourceOf(primary)],
    evidence: cited.slice(0, MAX_CITATIONS).map((c) => cite(c.record, c.fields)),
    facts: { check: CHECK[code], ...facts },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: ["T1552", "T1078.004"], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
}

function keyFindings(
  rule: Rule,
  ctx: RuleCtx,
  keys: readonly KeyView[],
  roles: Map<KeyedHash, EvidenceRecord[]>,
): Finding[] {
  const out: Finding[] = [];
  for (const key of keys) {
    const gated = key.statements.some((s) => s.Effect === "Allow" && pinned(s));
    // ATTESTATION_UNPINNED: an Allow that asks for attestation but names no image.
    const open = key.statements.filter(
      (s) => s.Effect === "Allow" && decrypts(s) && requiresAttestation(s) && !pinned(s),
    );
    if (open.length > 0) {
      out.push(
        make(
          rule,
          ctx,
          "ATTESTATION_UNPINNED",
          key.record,
          [{ record: key.record, fields: ["material.Policy"] }],
          {
            statements: open.length,
          },
          false,
          "state",
        ),
      );
    }
    const exposed = new Map<KeyedHash, EvidenceRecord[]>();
    for (const s of key.statements) {
      if (s.Effect !== "Allow" || !decrypts(s) || requiresAttestation(s)) continue;
      for (const p of s.Principal?.AWS ?? []) {
        const hosts = roles.get(p.h);
        if (hosts !== undefined && !key.statements.some((d) => closes(d, p.h))) exposed.set(p.h, hosts);
      }
    }
    if (exposed.size === 0) continue;
    const hosts = [...new Map([...exposed.values()].flat().map((r) => [r.eid, r])).values()].sort(byEid);
    out.push(
      make(
        rule,
        ctx,
        "ENCLAVE_KEY_UNATTESTED",
        key.record,
        [
          { record: key.record, fields: ["material.Policy"] },
          ...hosts.map((r) => ({ record: r, fields: ["material.EnclaveOptions", "material.IamInstanceProfile"] })),
        ],
        { roles: exposed.size, hosts: hosts.length, key_gated: gated },
        gated,
        "state",
      ),
    );
  }
  return out;
}

function driftFindings(rule: Rule, ctx: RuleCtx, hosts: readonly Host[]): Finding[] {
  const out: Finding[] = [];
  for (const host of hosts) {
    const change = ctx.diff.byEid(host.record.eid);
    if (change?.kind !== "CHANGED") continue;
    const paths = change.changed_paths
      .map((p) => p.path)
      .filter((p) =>
        HOST_DRIFT_PATHS.some(
          (d) => p === d || p.startsWith(`${d}.`) || p.startsWith(`${d}_`) || p.startsWith(`${d}[`),
        ),
      );
    if (paths.length === 0) continue;
    out.push(
      make(
        rule,
        ctx,
        "ENCLAVE_HOST_DRIFT",
        host.record,
        [{ record: host.record, fields: paths }],
        { paths: paths.length, image_changed: paths.some((p) => p.startsWith("material.ImageId")) },
        false,
        "diff",
      ),
    );
  }
  return out;
}

export const V036: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Enclave-gated key posture",
  titles: Object.values(TITLES),
  pack: "crypto-signing",
  mode: ["state", "diff"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: ["kms.key", "ec2.instance", "iam.instance_profile"],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-08",
  fixtures: {
    positive: [
      "fixtures/rules/V-036/pos/host-role-opens-key-without-attestation.json",
      "fixtures/rules/V-036/pos/unpinned-attestation-and-host-drift.json",
    ],
    negative: ["fixtures/rules/V-036/neg/pinned-gate-deny-and-quiet-hosts.json"],
    empty: ["fixtures/rules/V-036/empty/kms-and-ec2-receipts-failed.json"],
  },
  evaluate(ctx) {
    const keys = keysOf(ctx);
    const hosts = enclaveHosts(ctx);
    // Each check stands only on the receipts of its own needs: a failed EC2 read leaves the policy-only check running.
    return gateChecks(V036, ctx, [
      ...keyFindings(V036, ctx, keys, hostRoles(ctx, hosts)),
      ...driftFindings(V036, ctx, hosts),
    ]);
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), f.evidence[0]?.ref ?? ""]);
  },
};
