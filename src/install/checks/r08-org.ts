import { z } from "zod";
import { sha256Hex } from "../../model/primitives.js";
import { isAccessDenied, isNotFound, type PolicyStatement, parsePolicyDocument, refusalKind } from "../aws.js";
import { type Evidence, fixOf, githubRepository, needsOf, type RowDeps, rowResult } from "../context.js";
import { INSTALL_SECTIONS, installStep, R8, R8_MEMBER } from "../copy.js";
import { installDocUrl } from "../links.js";
import type { CheckResult, InstallCheck, InstallContext } from "./types.js";

// R8. Organization guards (INSTALL Steps 3, 12; per target since).

export const SCP = "SERVICE_CONTROL_POLICY";
export const RCP = "RESOURCE_CONTROL_POLICY";
type PolicyType = typeof SCP | typeof RCP;

/** What wardensec-org attaches to each kind of target (wardensec-org.yaml TargetIds). */
export const GUARD_TARGET_POLICIES = {
  account: [
    { name: "Wardensec-Guard-Hub", type: SCP },
    { name: "Wardensec-Install-Guard", type: SCP },
    { name: "Wardensec-NoData", type: RCP },
  ],
  ou: [
    { name: "Wardensec-Guard-Member", type: SCP },
    { name: "Wardensec-NoData", type: RCP },
  ],
} as const satisfies Record<"account" | "ou", readonly { name: string; type: PolicyType }[]>;

export type GuardPolicyName =
  | (typeof GUARD_TARGET_POLICIES.account)[number]["name"]
  | (typeof GUARD_TARGET_POLICIES.ou)[number]["name"];

/** The policy types the guards need enabled at the root, with the words that name them. */
export const GUARD_POLICY_TYPES = [
  { type: SCP, words: "service control policies" },
  { type: RCP, words: "resource control policies" },
] as const;

// statementProjection() of tools/policy-docs.ts guardCopy("hub") and guardCopy("member"), and of
// infra/org/scp-wardensec-install.json and infra/org/rcp-wardensec-nodata.json.
export const RELEASE_PROJECTIONS: Readonly<Record<GuardPolicyName, string>> = {
  "Wardensec-Guard-Hub": "503a8d1813951db4512ab13cc030b2b4314a125766d20887b99c3b5eb89a73d6",
  "Wardensec-Guard-Member": "e186d262493ea5567607e689bc19ed691c7654d77ce828f451f072688d8f7a1b",
  "Wardensec-Install-Guard": "52d820767a2c72b9256980a475fa3b1abe016e4064e6c1df658748ec4147945b",
  "Wardensec-NoData": "4a9b9482990a11ed30fbb548c1aea54476f03546d547f401966807c831a2ac0a",
};

const OU_ID = /^ou-[0-9a-z]{4,32}-[0-9a-z]{8,32}$/;

const DescribeOrganizationOutput = z.object({
  Organization: z.object({ Id: z.string().optional(), MasterAccountId: z.string().optional() }).optional(),
});
const ListRootsOutput = z.object({
  Roots: z
    .array(
      z.object({
        Id: z.string().optional(),
        PolicyTypes: z.array(z.object({ Type: z.string().optional(), Status: z.string().optional() })).optional(),
      }),
    )
    .optional(),
});
const PoliciesForTarget = z.object({
  Policies: z.array(z.object({ Id: z.string().optional(), Name: z.string().optional() })).optional(),
});
const DescribePolicyOutput = z.object({ Policy: z.object({ Content: z.string().optional() }).optional() });

export function r08Org(deps: RowDeps): InstallCheck {
  return { id: "R8", needs: needsOf("R8"), phase: 1, run: (ctx) => checkOrg(deps, ctx) };
}

export function statementProjection(statements: readonly PolicyStatement[]): string {
  const lines = statements
    .map((s) => `${s.sid ?? ""}|${s.effect}|${[...s.actions].sort().join(",")}|${[...s.notActions].sort().join(",")}`)
    .sort();
  return sha256Hex(lines.join("\n"));
}

async function checkOrg(deps: RowDeps, ctx: InstallContext): Promise<CheckResult> {
  const repo = await githubRepository(ctx);
  const typesFix = fixOf(
    R8.followStep(installStep(INSTALL_SECTIONS.hubAccount)),
    repo === null ? undefined : installDocUrl(INSTALL_SECTIONS.hubAccount),
  );
  const attachFix = fixOf(
    R8.followStep(installStep(INSTALL_SECTIONS.org)),
    repo === null ? undefined : installDocUrl(INSTALL_SECTIONS.org),
  );
  let organization: z.infer<typeof DescribeOrganizationOutput>;
  try {
    organization = await ctx.aws.call("organizations", "DescribeOrganization", {}, DescribeOrganizationOutput);
  } catch (e) {
    if (isNotFound(e, "AWSOrganizationsNotInUseException")) {
      return rowResult(ctx, "R8", "not_needed", R8.noOrganization, [], fixOf(R8.noOrganizationFix));
    }
    throw e;
  }
  // A member account is refused the organization's own reads by Organizations itself, whatever its roles hold, unless
  // the organization's resource policy names the reader. wardensec-org's Delegation (applied at A15) names only the
  // hub's read-only role and the Defend verifier, never the installer session, so from a member account this row says
  // what it read and who it waits on. A refusal that names a missing identity grant, or an explicit deny, is still a
  // refusal of the session and is worded as one by the caller.
  const management = organization.Organization?.MasterAccountId;
  const member = management !== undefined && management !== deps.settings.account;
  let roots: z.infer<typeof ListRootsOutput>;
  try {
    roots = await ctx.aws.call("organizations", "ListRoots", {}, ListRootsOutput);
  } catch (e) {
    if (member && isAccessDenied(e) && refusalKind(e) !== "explicit" && e.noAllowIn !== "identity-based policy") {
      return rowResult(
        ctx,
        "R8",
        "waiting",
        R8_MEMBER.waiting(deps.settings.account, management),
        [
          {
            label: R8_MEMBER.label,
            value: R8_MEMBER.read(organization.Organization?.Id ?? "an organization", management),
          },
        ],
        fixOf(R8_MEMBER.waitingFix),
      );
    }
    throw e;
  }
  const root = roots.Roots?.[0];
  const enabled = new Set((root?.PolicyTypes ?? []).filter((t) => t.Status === "ENABLED").map((t) => t.Type));
  const disabled = GUARD_POLICY_TYPES.filter((p) => !enabled.has(p.type));
  if (root?.Id === undefined || disabled.length > 0) {
    const words = (disabled.length > 0 ? disabled : GUARD_POLICY_TYPES).map((p) => p.words);
    return rowResult(ctx, "R8", "needs_you", R8.typesDisabled(words), [], typesFix);
  }
  const evidence: Evidence[] = [{ label: R8.typesLabel, value: R8.typesDone }];
  if (organization.Organization?.MasterAccountId === deps.settings.account) {
    evidence.push({ label: R8.managementLabel, value: R8.managementNote });
  }
  const ous = deps.targetOus;
  if (ous?.some((ou) => !OU_ID.test(ou))) {
    return rowResult(ctx, "R8", "problem", R8.targetsMalformed, evidence, attachFix);
  }
  const targets: { id: string; kind: "account" | "ou" }[] = [
    { id: deps.settings.account, kind: "account" },
    ...(ous ?? []).map((id) => ({ id, kind: "ou" as const })),
  ];
  const attachedLines: string[] = [];
  for (const target of targets) {
    const wanted = GUARD_TARGET_POLICIES[target.kind];
    const found = new Map<string, string>();
    for (const type of [SCP, RCP] as const) {
      const out = await ctx.aws.call(
        "organizations",
        "ListPoliciesForTarget",
        { TargetId: target.id, Filter: type },
        PoliciesForTarget,
      );
      for (const p of out.Policies ?? []) {
        const w = wanted.find((x) => x.type === type && x.name === p.Name);
        if (w !== undefined && p.Id !== undefined) found.set(w.name, p.Id);
      }
    }
    const absent = wanted.filter((w) => !found.has(w.name)).map((w) => w.name);
    if (absent.length > 0) {
      return rowResult(ctx, "R8", "needs_you", R8.notAttached(absent, target.id), evidence, attachFix);
    }
    for (const w of wanted) {
      const out = await ctx.aws.call(
        "organizations",
        "DescribePolicy",
        { PolicyId: found.get(w.name) },
        DescribePolicyOutput,
      );
      const statements = parsePolicyDocument(out.Policy?.Content ?? "", "plain");
      if (statements === null) {
        return rowResult(ctx, "R8", "problem", R8.unreadable(w.name, target.id), evidence, attachFix);
      }
      const live = statementProjection(statements);
      const release = RELEASE_PROJECTIONS[w.name];
      if (live !== release) {
        return rowResult(ctx, "R8", "problem", R8.differs(w.name, target.id, live, release), evidence, attachFix);
      }
    }
    attachedLines.push(`${target.id}: ${wanted.map((w) => w.name).join(", ")}`);
  }
  evidence.push({ label: R8.attachedLabel, value: attachedLines.join("; ") });
  if (ous === undefined) return rowResult(ctx, "R8", "waiting", R8.ousNotNamed, evidence, attachFix);
  return rowResult(ctx, "R8", "done", R8.done, evidence);
}
