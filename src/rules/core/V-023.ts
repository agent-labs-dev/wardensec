import { z } from "zod";
import { globMatch } from "../../graph/glob.js";
import type { EvidenceRecord, Facts, FieldPath, Finding, KeyedHash } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { isVerified, unknown, type VerifiedFact, type VerifiedMembership, verified } from "../facts/index.js";
import { type CheckDecl, type Rule, type RuleCtx, stateCoverage, stateSnapshot } from "../types.js";

// V-023 Registry exfiltration and provenance (row V-023; aws SC-05, SP-02).
const RULE_ID = "V-023";
const VERSION = "1.0";
const SOURCES = ["aws SC-05", "aws SP-02"] as const;
const PULL_ACTIONS = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"] as const;
const MAX_CITATIONS = 25;

export const TITLES = {
  REPO_PUBLIC: "ECR repository policy lets anyone pull its images",
  REPO_EXTERNAL: "ECR repository policy lets an account outside the organization pull its images",
  TAG_MUTABLE: "ECR repository lets image tags be overwritten",
  IMAGE_OFF_ALLOWLIST: "Workload runs an image from a registry outside the allowed list",
  IMAGE_UNPINNED: "Workload runs an image by tag, not by digest",
} as const;
type Code = keyof typeof TITLES;

const CHECK: Readonly<Record<Code, string>> = {
  REPO_PUBLIC: "repo_public",
  REPO_EXTERNAL: "repo_external",
  TAG_MUTABLE: "tag_mutable",
  IMAGE_OFF_ALLOWLIST: "image_off_allowlist",
  IMAGE_UNPINNED: "image_unpinned",
};

const CHECKS: readonly CheckDecl[] = [
  { id: CHECK.REPO_PUBLIC, mode: "state", needs: ["ecr.repository"], titles: [TITLES.REPO_PUBLIC] },
  { id: CHECK.REPO_EXTERNAL, mode: "state", needs: ["ecr.repository"], titles: [TITLES.REPO_EXTERNAL] },
  { id: CHECK.TAG_MUTABLE, mode: "state", needs: ["ecr.repository"], titles: [TITLES.TAG_MUTABLE] },
  {
    id: CHECK.IMAGE_OFF_ALLOWLIST,
    mode: "state",
    needs: ["k8s.workload", "k8s.pod"],
    titles: [TITLES.IMAGE_OFF_ALLOWLIST],
  },
  { id: CHECK.IMAGE_UNPINNED, mode: "state", needs: ["k8s.workload", "k8s.pod"], titles: [TITLES.IMAGE_UNPINNED] },
];

const FLOOR = {
  REPO_PUBLIC: "high",
  REPO_EXTERNAL: "medium",
  TAG_MUTABLE: "low",
  IMAGE_OFF_ALLOWLIST: "medium",
  IMAGE_UNPINNED: "low",
} as const satisfies Record<Code, string>;

const ACCOUNT_RE = /^[0-9]{12}$/;

// ---- the registry side ----

const PrincipalRef = z.looseObject({ account: z.string().nullable().optional() });
const Statement = z.looseObject({
  Effect: z.string().optional(),
  Action: z.array(z.string()).optional(),
  NotAction: z.array(z.string()).optional(),
  Principal: z.looseObject({ Any: z.boolean().optional(), AWS: z.array(PrincipalRef).optional() }).optional(),
  NotPrincipal: z.unknown().optional(),
  Condition: z.array(z.unknown()).optional(),
});
const RepositoryMaterial = z.looseObject({
  ImageTagMutability: z.string().optional(),
  PolicyRead: z.enum(["present", "absent"]).optional(),
  Policy: z.looseObject({ Statement: z.array(Statement).optional() }).optional(),
});
type Stmt = z.infer<typeof Statement>;

// Action names match case-insensitively; NotAction admits every pull action it does not name.
function pulls(st: Stmt): boolean {
  const hit = (patterns: readonly string[]) =>
    PULL_ACTIONS.some((a) => patterns.some((p) => globMatch(p, a, { mode: "plain", caseInsensitive: true }) === true));
  if (st.NotAction !== undefined)
    return !PULL_ACTIONS.every((a) =>
      (st.NotAction ?? []).some((p) => globMatch(p, a, { mode: "plain", caseInsensitive: true }) === true),
    );
  return hit(st.Action ?? []);
}

const ORG_UNREAD_NOTE =
  "Organization membership was not read this run; Warden could not confirm the account is in the organization.";
interface RepoVerdict {
  public: boolean;
  external: string[];
  unknown: number;
  exposure?: VerifiedFact<boolean>;
}

// An Allow that pulls, to anyone with no condition, is public; one an explicit unconditioned Deny of every pull to
// anyone cancels is not.
function repoVerdict(stmts: readonly Stmt[], classify: (id: string) => VerifiedFact<VerifiedMembership>): RepoVerdict {
  const denyAll = stmts.some(
    (s) =>
      s.Effect === "Deny" &&
      s.Principal?.Any === true &&
      (s.Condition ?? []).length === 0 &&
      s.NotAction === undefined &&
      PULL_ACTIONS.every((a) =>
        (s.Action ?? []).some((p) => globMatch(p, a, { mode: "plain", caseInsensitive: true }) === true),
      ),
  );
  const v: RepoVerdict = { public: false, external: [], unknown: 0 };
  if (denyAll) return v;
  const outside = new Set<string>();
  for (const s of stmts) {
    if (s.Effect !== "Allow" || s.NotPrincipal !== undefined || !pulls(s)) continue;
    if (s.Principal?.Any === true && (s.Condition ?? []).length === 0) v.public = true;
    for (const ref of s.Principal?.AWS ?? []) {
      const account = ref.account;
      if (typeof account !== "string" || !ACCOUNT_RE.test(account)) continue;
      const m = classify(account);
      if (m.status === "unknown") {
        v.unknown += 1;
        v.exposure ??= unknown("reach", "external_principal", m.reason, m.provenance);
      } else if (m.value === "external") {
        outside.add(account);
        v.exposure = verified("reach", "external_principal", true, m.provenance);
      }
    }
  }
  v.external = [...outside].sort();
  return v;
}

const REPO_FIELDS: FieldPath[] = ["material.Policy", "material.PolicyRead"];

// ---- the runtime side ----

const Container = z.looseObject({
  image_h: z.string().nullable().optional(),
  image_registry_h: z.string().optional(),
  image_ecr_account: z.string().nullable().optional(),
  image_pinned: z.boolean().optional(),
});
const Spec = z
  .looseObject({ containers: z.array(Container).optional(), init_containers: z.array(Container).optional() })
  .optional();
const K8sMaterial = z.looseObject({
  system_namespace: z.boolean().optional(),
  owner_kind: z.string().optional(),
  spec: Spec,
  template: Spec,
});
type Ctr = z.infer<typeof Container>;
const specKeyOf = (r: EvidenceRecord): "spec" | "template" => (r.kind === "k8s.pod" ? "spec" : "template");

function containersOf(record: EvidenceRecord): { at: string; c: Ctr }[] | null {
  const m = K8sMaterial.safeParse(record.material);
  if (!m.success || m.data.system_namespace !== false) return null;
  if (record.kind === "k8s.workload" && m.data.owner_kind !== undefined) return null;
  const key = specKeyOf(record);
  const spec = m.data[key];
  return [
    ...(spec?.containers ?? []).map((c, i) => ({ at: `material.${key}.containers[${i}]`, c })),
    ...(spec?.init_containers ?? []).map((c, i) => ({ at: `material.${key}.init_containers[${i}]`, c })),
  ];
}

type ImageCheck = "allowed" | "off_allowlist" | "org_unread";

interface ImageTally {
  containers: number;
  off_allowlist: number;
  org_unread: number;
  unpinned: number;
  undecided: number;
  off_paths: FieldPath[];
  unpinned_paths: FieldPath[];
}

function tally(list: readonly { at: string; c: Ctr }[], allowed: (c: Ctr) => ImageCheck): ImageTally {
  const t: ImageTally = {
    containers: 0,
    off_allowlist: 0,
    org_unread: 0,
    unpinned: 0,
    undecided: 0,
    off_paths: [],
    unpinned_paths: [],
  };
  for (const { at, c } of list) {
    if (typeof c.image_h !== "string") continue;
    t.containers += 1;
    if (c.image_registry_h === undefined || c.image_pinned === undefined) {
      t.undecided += 1;
      continue;
    }
    const ok = allowed(c);
    if (ok === "org_unread") {
      t.undecided += 1;
      t.org_unread += 1;
      t.off_paths.push(`${at}.image_registry_h`);
    } else if (ok === "off_allowlist") {
      t.off_allowlist += 1;
      t.off_paths.push(`${at}.image_registry_h`);
    }
    if (!c.image_pinned) {
      t.unpinned += 1;
      t.unpinned_paths.push(`${at}.image_pinned`);
    }
  }
  return t;
}

// ---- findings ----

function usable(ctx: RuleCtx, collector: "ecr" | "k8s"): boolean {
  return stateCoverage(ctx)
    .receiptsFor(collector)
    .some((r) => r.status === "OK" || r.status === "PARTIAL");
}

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

function finding(
  rule: Rule,
  ctx: RuleCtx,
  code: Code,
  record: EvidenceRecord,
  fields: FieldPath[],
  facts: Facts,
  coverage_note?: string,
  externalPrincipal?: VerifiedFact<boolean>,
) {
  const k8s = record.kind === "k8s.pod" || record.kind === "k8s.workload";
  const prov = { source: record.kind, kind: "evidence" as const, observed_at: record.observed_at, refs: [record.eid] };
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: FLOOR[code],
    ceiling: rule.band[1],
    band: rule.band,
    internet: ctx.facts.reach.internet(code === "REPO_PUBLIC", record.kind, record.observed_at, [record.eid]),
    externalPrincipal: externalPrincipal ?? verified("reach", "external_principal", false, prov),
    basis: [verified("reach", `registry:${CHECK[code]}`, true, prov)],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [CHECK[code], record.eid],
    mode: "state",
    title: TITLES[code],
    account: record.source.account,
    region: record.source.region,
    ...(record.source.cluster === undefined ? {} : { cluster: record.source.cluster }),
    resources: [resourceOf(record)],
    evidence: [cite(record, fields.slice(0, MAX_CITATIONS))],
    facts: { check: CHECK[code], ...facts },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: k8s ? ["T1525"] : ["T1530"], sources: [...SOURCES] },
    exposure: graded.exposure,
    ...(coverage_note === undefined ? {} : { coverage_note }),
  });
}

function repoFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const record of [...stateSnapshot(ctx).byKind("ecr.repository")].sort(byEid)) {
    const parsed = RepositoryMaterial.safeParse(record.material);
    if (!parsed.success) continue;
    const m = parsed.data;
    const mutability = m.ImageTagMutability;
    if (mutability === "MUTABLE" || mutability === "MUTABLE_WITH_EXCLUSION") {
      out.push(
        finding(rule, ctx, "TAG_MUTABLE", record, ["material.ImageTagMutability"], {
          tag_mutability: mutability,
          with_exclusions: mutability === "MUTABLE_WITH_EXCLUSION",
        }),
      );
    }
    if (m.PolicyRead !== "present") continue;
    const v = repoVerdict(m.Policy?.Statement ?? [], (id) =>
      ctx.facts.ownership.accountMembership(id, record.source.account),
    );
    if (v.public) out.push(finding(rule, ctx, "REPO_PUBLIC", record, REPO_FIELDS, { anyone: true }));
    if (v.external.length > 0 || v.unknown > 0) {
      out.push(
        finding(
          rule,
          ctx,
          "REPO_EXTERNAL",
          record,
          REPO_FIELDS,
          {
            external_accounts: v.external.length,
            undecided_accounts: v.unknown,
            ...(v.unknown > 0 ? { org_membership_observed: false } : {}),
          },
          v.unknown > 0 ? ORG_UNREAD_NOTE : undefined,
          v.exposure,
        ),
      );
    }
  }
  return out;
}

function imageFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const hasCustomList = (ctx.policy.image_registries_h ?? []).length > 0;
  // With the list empty, the organisation's own ECR registries are the allowed set (model/config.ts Allowlists).
  const allowedFor =
    (localAccount: string) =>
    (c: Ctr): ImageCheck => {
      const regFact = ctx.facts.ownership.allowedImageRegistry(c.image_registry_h as KeyedHash);
      if (isVerified(regFact)) return regFact.value ? "allowed" : "off_allowlist";
      const account = c.image_ecr_account;
      if (typeof account !== "string") return "off_allowlist";
      const m = ctx.facts.ownership.accountMembership(account, localAccount);
      return m.status === "unknown" ? "org_unread" : m.value === "org" ? "allowed" : "off_allowlist";
    };
  const snapshot = stateSnapshot(ctx);
  // Every image a workload template declares, per cluster: a pod running one of them is that workload's finding.
  const declared = new Set<string>();
  for (const w of snapshot.byKind("k8s.workload")) {
    const m = K8sMaterial.safeParse(w.material);
    const spec = m.success ? m.data.template : undefined;
    for (const c of [...(spec?.containers ?? []), ...(spec?.init_containers ?? [])])
      if (typeof c.image_h === "string") declared.add(`${w.source.cluster ?? ""}|${c.image_h}`);
  }
  const records = [...snapshot.byKind("k8s.workload"), ...snapshot.byKind("k8s.pod")].sort(byEid);
  for (const record of records) {
    const all = containersOf(record);
    if (all === null) continue;
    const list =
      record.kind === "k8s.pod"
        ? all.filter(({ c }) => !declared.has(`${record.source.cluster ?? ""}|${String(c.image_h)}`))
        : all;
    const t = tally(list, allowedFor(record.source.account));
    if (t.containers === 0) continue;
    const base = { containers: t.containers, undecided_containers: t.undecided };
    if (t.off_allowlist > 0 || t.org_unread > 0) {
      out.push(
        finding(
          rule,
          ctx,
          "IMAGE_OFF_ALLOWLIST",
          record,
          t.off_paths,
          {
            ...base,
            off_allowlist: t.off_allowlist,
            allowlist: hasCustomList ? "listed" : "org_ecr",
            ...(t.org_unread > 0 ? { org_membership_observed: false } : {}),
          },
          t.org_unread > 0 ? ORG_UNREAD_NOTE : undefined,
        ),
      );
    }
    if (t.unpinned > 0) {
      out.push(finding(rule, ctx, "IMAGE_UNPINNED", record, t.unpinned_paths, { ...base, unpinned: t.unpinned }));
    }
  }
  return out;
}

export const V023: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Registry exfiltration and provenance",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["log", "behavioral", "state"],
  band: ["low", "high"],
  sources: [...SOURCES],
  needs: ["ecr.repository", "k8s.workload", "k8s.pod"],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-14",
  fixtures: {
    positive: [
      "fixtures/rules/V-023/pos/repository-policies-and-mutable-tags.json",
      "fixtures/rules/V-023/pos/images-off-list-and-unpinned.json",
    ],
    negative: ["fixtures/rules/V-023/neg/org-only-pinned-and-system.json"],
    empty: ["fixtures/rules/V-023/empty/ecr-and-k8s-receipts-failed.json"],
  },
  evaluate(ctx) {
    return [
      ...(usable(ctx, "ecr") ? repoFindings(V023, ctx) : []),
      ...(usable(ctx, "k8s") ? imageFindings(V023, ctx) : []),
    ];
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), f.evidence[0]?.ref ?? ""]);
  },
};
