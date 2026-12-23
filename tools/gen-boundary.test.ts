import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { scannerReadActions } from "./capabilities/scanner.js";
import { CfnError, type CfnValue, extractPolicyDocuments, findPolicyDoc, parseTemplate } from "./cfn.js";
import { evaluate, glob, type Policy } from "./defend-iam.js";
import {
  BOUNDARY_FILES,
  type BoundaryInput,
  boundaryInput,
  foldRefusal,
  generateBoundary,
  HEADROOM,
  HELD_CEILING,
  HELD_DENY,
  IAM_ACTIONS,
  type IamVocabulary,
  MEMBER_FILE,
  main,
  ORG_FILE,
  PINNED_DENY,
  parseContentBearing,
  parseIamActions,
  wildcardMatches,
  withMemberBody,
  withoutHubOnly,
} from "./gen-boundary.js";
import {
  CAPS,
  conditionCombinations,
  documentConditions,
  HUB_TEMPLATE_MAP,
  INSTALL_VALUES,
  inPartition,
  loadTemplate,
  placeholderDoc,
  ROOT,
  sizedTemplateDocs,
  TEMPLATES,
} from "./policy-docs.js";
import { globsOverlap } from "./policy-eval.js";
import { renderJson } from "./render-placeholders.js";

// Wardensec-Boundary's Ceiling and DenyCompact are generated from the capability goldens, fit the 6,144-character cap,
// and a ceiling wildcard never admits a content-bearing action its denies do not name.

const input = boundaryInput();
const generated = generateBoundary(input);

const HUB = INSTALL_VALUES.HUB_ACCT as string;
const hubDocs = extractPolicyDocuments(
  parseTemplate(readFileSync(join(ROOT, "infra/cloudformation/wardensec-hub.yaml"), "utf8")),
);
const hubDoc = (id: string): Policy =>
  renderJson(placeholderDoc(findPolicyDoc(hubDocs, id), HUB_TEMPLATE_MAP), INSTALL_VALUES, { strict: true }) as Policy;
const administrator = TEMPLATES.find((t) => t.name === "boundaries");
if (!administrator) throw new Error("missing administrator boundaries");
const boundary = renderJson<Policy>(
  placeholderDoc(findPolicyDoc(extractPolicyDocuments(loadTemplate(administrator)), "Boundary"), administrator.map),
  INSTALL_VALUES,
  { strict: true },
);
type Stmt = { Sid?: string; Effect: string; Action?: string | string[]; Resource?: string | string[] };
const statements = boundary.Statement as Stmt[];
const actions = (s: Stmt | undefined): string[] =>
  s?.Action === undefined ? [] : Array.isArray(s.Action) ? s.Action : [s.Action];

function synthetic(over: Partial<BoundaryInput>): BoundaryInput {
  return {
    heldCeiling: [],
    heldDeny: [],
    pinnedDeny: [],
    reads: [],
    contentBearing: [],
    secretMaterial: [],
    dataPlaneDeny: [],
    otherAllows: [],
    sizeOf: (c, d) => JSON.stringify([c, d]).length,
    cap: 100_000,
    headroom: 0,
    vocabulary: { actions: [], metadataRead: [], dataRead: [], enumerated: [] },
    ...over,
  };
}

describe("gen-boundary: the generated Wardensec-Boundary", () => {
  it("every template and the design's boundary document carry the generated statements, and the org copy is the member file", () => {
    const out: string[] = [];
    expect(main(["--check"], (s) => void out.push(s))).toBe(0);
    expect(out.join("")).toContain("boundary is current");
    expect(BOUNDARY_FILES).toContain("data/iam/documents.json");
    const member = readFileSync(join(ROOT, MEMBER_FILE), "utf8");
    const org = readFileSync(join(ROOT, ORG_FILE), "utf8");
    expect(withMemberBody(org, member)).toBe(org);
  });

  it("leaves out of the org copy exactly the resources only the hub account's member stacks make", () => {
    const member = readFileSync(join(ROOT, MEMBER_FILE), "utf8");
    const kept = withoutHubOnly(member);
    expect(member).toContain("  TrailStackSetAdmin:");
    expect(kept).not.toContain("TrailStackSetAdmin");
    expect(kept).not.toContain("wardensec-trail-stackset-admin");
    expect(kept).not.toContain("    Condition: InHubAccount");
    // Every other line stays, in order: removing those blocks from the member file gives the copy.
    const drop = member.split("\n").filter((l) => !kept.split("\n").includes(l));
    expect(drop.some((l) => l === "  TrailStackSetAdmin:")).toBe(true);
    expect(drop.every((l) => !/^ {2}[A-Za-z0-9]+:$/.test(l) || l === "  TrailStackSetAdmin:")).toBe(true);
    expect(withoutHubOnly(kept)).toBe(kept);
  });

  it("fits the 6,144-character cap in the hub and the member template at representative size", () => {
    expect(generated.size).toBeLessThanOrEqual(CAPS.managedPolicy);
    const sized = sizedTemplateDocs().filter((d) => d.logicalId === "Boundary");
    expect(sized.map((d) => d.template).sort()).toEqual(["boundaries", "member"]);
    for (const d of sized) expect(d.size, d.template).toBeLessThanOrEqual(CAPS.managedPolicy);
    // The generator measures the hub's rendering with the flow-log sensor off; the size gate also renders it on, where
    // the sensor's buckets join the S3 exceptions, and keeps the larger.
    expect(sized.find((d) => d.template === "boundaries")?.size).toBeGreaterThan(generated.size);
    // Only the hub admits notice replay and the two opt-in export destinations.
    expect(sized.find((d) => d.template === "member")?.size).toBe(5597);
    expect(sized.find((d) => d.template === "boundaries")?.size).toBe(6120);
  });

  it("admits every read the capability goldens name, through the template's own Ceiling", () => {
    const ceiling = actions(statements.find((s) => s.Sid === "Ceiling"));
    const binding = ["bedrock:GetInferenceProfile", "bedrock:GetProvisionedModelThroughput"];
    expect(ceiling).toEqual([...generated.ceiling, ...binding]);
    const checks = actions((hubDoc("ReadExtras").Statement as Stmt[]).find((s) => s.Sid === "SelfCheck"));
    for (const action of binding) expect(checks).toContain(action);
    for (const r of scannerReadActions())
      expect(
        ceiling.some((p) => glob(p, r, true)),
        r,
      ).toBe(true);
  });

  it("drops a held deny only when it overlaps nothing the boundary allows, so no answer changes", () => {
    const allows = statements.filter((s) => s.Effect === "Allow").flatMap(actions);
    const dropped = HELD_DENY.filter((d) => !generated.deny.includes(d));
    expect(dropped.length).toBeGreaterThan(0);
    for (const d of dropped) {
      expect(
        allows.filter((a) => globsOverlap(d, a, true)),
        d,
      ).toEqual([]);
      // A concrete action under the pattern is refused by the boundary itself (implicit deny), whatever the role holds.
      const action = d.replaceAll("*", "Zz");
      const verdict = evaluate(
        {
          identity: [{ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }],
          boundary,
        },
        { principal: `arn:aws:iam::${HUB}:role/Wardensec-Console`, action, resource: "*" },
      );
      expect(verdict.verdict, action).not.toBe("allow");
    }
    for (const p of PINNED_DENY) expect(generated.deny).toContain(p);
  });

  it("denies, in the boundary itself, every content-bearing or secret-material action a ceiling wildcard admits", () => {
    const deny = actions(statements.find((s) => s.Sid === "DenyCompact"));
    expect(deny).toEqual(generated.deny);
    const named = [
      ...input.contentBearing.filter((c) => c.consumer === undefined).map((c) => c.action),
      ...input.secretMaterial,
    ];
    for (const w of generated.ceiling.filter((c) => c.includes("*"))) {
      for (const a of named.filter((n) => globsOverlap(w, n, true)))
        expect(
          deny.some((d) => glob(d, a, true)),
          `${w} admits ${a}`,
        ).toBe(true);
    }
    // The ones the boundary's wildcards bring in: ssm:List*, es:Describe*, ec2:Get*, sso:Get*. ec2:GetConsole* is held
    // and covers the screenshot, so that one is named by the held entry rather than added.
    for (const a of ["ssm:ListInventoryEntries", "es:DescribeDomainConfig", "sso:GetRoleCredentials"])
      expect(deny).toContain(a);
    expect(deny).toContain("ec2:GetConsole*");
    expect(deny.some((d) => glob(d, "ec2:GetConsoleScreenshot", true))).toBe(true);
  });

  it("reserves qualified function invocations for the console under its own boundary", () => {
    const consoleBoundary = renderJson<Policy>(
      placeholderDoc(
        findPolicyDoc(extractPolicyDocuments(loadTemplate(administrator)), "ConsoleBoundary"),
        administrator.map,
      ),
      INSTALL_VALUES,
      { strict: true },
    );
    const fn = (n: string) => `arn:aws:lambda:${String(INSTALL_VALUES.REGION)}:${HUB}:function:${n}`;
    const invoke = (resource: string, consoleRole = true) =>
      evaluate(
        {
          identity: [{ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }],
          boundary: consoleRole ? consoleBoundary : boundary,
        },
        {
          principal: `arn:aws:iam::${HUB}:role/Wardensec-${consoleRole ? "Console" : "Hub-ReadOnly"}`,
          action: "lambda:InvokeFunction",
          resource,
        },
      ).verdict;
    for (const n of ["wardensec-authority-notary", "wardensec-checks", "wardensec-advisories"]) {
      for (const qualifier of ["live", "9"]) {
        expect(invoke(fn(`${n}:${qualifier}`)), n).toBe("allow");
        expect(invoke(fn(`${n}:${qualifier}`), false), n).toBe("explicit deny");
      }
      expect(invoke(fn(n)), n).not.toBe("allow");
    }
    expect(invoke(fn("wardensec-install:9"))).not.toBe("allow");
  });

  it("names no two actions of one service on each other's resources", () => {
    const scoped = statements.filter((s) => s.Effect === "Allow" && Array.isArray(s.Resource));
    expect(scoped).toHaveLength(1);
    const exact = scoped[0];
    const resources = Array.isArray(exact?.Resource) ? exact.Resource : [String(exact?.Resource)];
    // The ARN service each action reaches, and the resources each is meant to have.
    const arnService = (a: string) => (a.startsWith("sts:") ? "iam" : a.slice(0, a.indexOf(":")));
    const intended: Record<string, string[]> = {
      "sts:AssumeRole": ["role/Wardensec-Spoke-ReadOnly", "role/Wardensec-Model-*"],
      "sts:TagSession": ["role/Wardensec-Spoke-ReadOnly", "role/Wardensec-Model-*"],
      "sts:SetSourceIdentity": ["role/Wardensec-Spoke-ReadOnly", "role/Wardensec-Model-*"],
      "lambda:InvokeFunction": ["function:wardensec-*:*"],
      "secretsmanager:GetSecretValue": ["people-key-??????"],
      "kms:Decrypt": [":key/*"],
      "sqs:ReceiveMessage": [":wardensec-lane", ":wardensec-lane-priority"],
      "sqs:DeleteMessage": [":wardensec-lane", ":wardensec-lane-priority"],
      "sns:Publish": [":wardensec-notice"],
      "securityhub:BatchImportFindings": [`:product/${HUB}/default`],
      "events:PutEvents": [":event-bus/default"],
      "cloudformation:DescribeStacks": [":stack/wardensec-*"],
      "cloudformation:DescribeStackResources": [":stack/wardensec-*"],
    };
    expect(actions(exact).sort()).toEqual(Object.keys(intended).sort());
    for (const a of actions(exact)) {
      const reached = resources.filter((r) => r.split(":")[2] === arnService(a));
      const want = intended[a] ?? [];
      expect(reached.length, a).toBe(want.length);
      for (const w of want)
        expect(
          reached.some((r) => r.endsWith(w) || r.includes(w)),
          `${a} ${w}`,
        ).toBe(true);
    }
    // The spoke role name as the representative values spell it, so the check above is not vacuous.
    expect(resources.some((r) => r.endsWith(`role/${String(INSTALL_VALUES.spoke_role_name)}`))).toBe(true);
  });

  it("fails when a ceiling wildcard admits a content-bearing action Deny-DataPlane does not deny", () => {
    const base = {
      heldCeiling: ["inspector2:Get*"],
      contentBearing: [{ action: "inspector2:GetCodeSnippet", consumer: undefined }],
    };
    expect(() => generateBoundary(synthetic(base))).toThrow(
      /inspector2:Get\* admits inspector2:GetCodeSnippet, which is content-bearing and not denied by Deny-DataPlane B2/,
    );
    const ok = generateBoundary(synthetic({ ...base, dataPlaneDeny: ["inspector2:GetCodeSnippet"] }));
    expect(ok.deny).toContain("inspector2:GetCodeSnippet");
  });

  // This test's subject changed: a fold is admissible only where the vocabulary classifies every action the wildcard
  // matches as metadata-read and enumerates the service's verb, and the generator folds toward HEADROOM.
  it("folds a service's reads into a wildcard only while short of the headroom, only over metadata reads, never a write", () => {
    const reads = ["mq:DescribeBroker", "mq:DescribeBrokerEngineTypes", "mq:DescribeConfiguration", "mq:CreateBroker"];
    const vocabulary: IamVocabulary = {
      actions: [...reads, "mq:DescribeConfigurationRevision"],
      metadataRead: reads.slice(0, 3),
      dataRead: ["mq:DescribeConfigurationRevision"],
      enumerated: ["mq:Describe"],
    };
    const roomy = generateBoundary(synthetic({ reads: reads.slice(0, 3), vocabulary }));
    expect(roomy.folds).toEqual([]);
    expect(roomy.ceiling).toEqual(reads.slice(0, 3));
    const tight = synthetic({ reads: reads.slice(0, 3), vocabulary });
    const exactSize = tight.sizeOf(roomy.ceiling, roomy.deny);
    // mq:Describe* matches a data read, so the fold takes the narrowest wildcard over the two broker reads instead.
    const folded = generateBoundary({ ...tight, cap: exactSize - 1 });
    expect(folded.folds).toEqual([
      { wildcard: "mq:DescribeBroker*", replaces: ["mq:DescribeBroker", "mq:DescribeBrokerEngineTypes"] },
    ]);
    expect(folded.ceiling).toEqual(["mq:DescribeConfiguration", "mq:DescribeBroker*"]);
    // Under the cap but short of the headroom: the generator folds what it may and stops without failing.
    const short = generateBoundary({ ...tight, headroom: 1_000_000 });
    expect(short.folds.map((f) => f.wildcard)).toEqual(["mq:DescribeBroker*"]);
    // With the configuration revision classified metadata-read, the verb's wildcard folds all three.
    const clean = {
      ...vocabulary,
      metadataRead: [...reads.slice(0, 3), "mq:DescribeConfigurationRevision"],
      dataRead: [],
    };
    const all = generateBoundary({ ...tight, vocabulary: clean, cap: exactSize - 1 });
    expect(all.folds).toEqual([{ wildcard: "mq:Describe*", replaces: reads.slice(0, 3) }]);
    // A verb the vocabulary has not enumerated never folds, whatever it would save.
    expect(() => generateBoundary({ ...tight, vocabulary: { ...clean, enumerated: [] }, cap: exactSize - 1 })).toThrow(
      /no read fold makes room/,
    );
    // A write is never a read the goldens may name through a wildcard: it stays exact, and nothing folds it.
    expect(() =>
      generateBoundary({ ...synthetic({ reads: ["mq:CreateBroker", "mq:CreateUser"], vocabulary }), cap: 10 }),
    ).toThrow(/no read fold makes room/);
  });

  it("refuses a golden read that is content-bearing with no consumer row, and reads the consumer rows", () => {
    expect(() =>
      generateBoundary(
        synthetic({
          reads: ["ssm:ListInventoryEntries"],
          contentBearing: [{ action: "ssm:ListInventoryEntries", consumer: undefined }],
        }),
      ),
    ).toThrow(/content-bearing with no consumer row/);
    const rows = parseContentBearing(readFileSync(join(ROOT, "data/content-bearing.txt"), "utf8"));
    const consumer = (a: string) => rows.find((r) => r.action === a)?.consumer;
    expect(consumer("lambda:ListFunctions")).toMatch(/^lambda \(Environment dropped whole in the collector\)$/);
    expect(consumer("ssm:GetInventory")).toMatch(/AWS:Application, AWS:InstanceInformation and AWS:WindowsUpdate/);
    expect(consumer("ecs:DescribeTasks")).toMatch(/overrides dropped/);
    for (const a of [
      "inspector2:GetCodeSnippet",
      "inspector2:CreateSbomExport",
      "inspector2:GetSbomExport",
      "inspector2:GetCisScanReport",
      "ssm:ListInventoryEntries",
      "ssm:ListCommandInvocations",
      "es:DescribeDomainConfig",
      "elasticbeanstalk:DescribeConfigurationSettings",
    ])
      expect(consumer(a), a).toBeUndefined();
    for (const a of ["inspector2:GetCodeSnippet", "ssm:ListInventoryEntries", "es:DescribeDomainConfig"])
      expect(rows.some((r) => r.action === a)).toBe(true);
  });
});

// the identity-center and secrets collectors' reads reach the read roles through the capability goldens, the generator
// and its fold, never a hand edit: ReadExtras' ScannerReads grants each one, the boundary's Ceiling admits each one
// with no new grant (its held read wildcards already cover them), DenyCompact refuses none, and every document the
// templates carry stays inside its cap.
describe("gen-boundary: the identity-center and secrets reads", () => {
  const WR33 = [
    "rolesanywhere:ListProfiles",
    "rolesanywhere:ListTrustAnchors",
    "secretsmanager:GetResourcePolicy",
    "secretsmanager:ListSecrets",
    "ssm:DescribeParameters",
    "sso:DescribePermissionSet",
    "sso:GetInlinePolicyForPermissionSet",
    "sso:ListAccountAssignments",
    "sso:ListAccountsForProvisionedPermissionSet",
    "sso:ListCustomerManagedPolicyReferencesInPermissionSet",
    "sso:ListInstances",
    "sso:ListManagedPoliciesInPermissionSet",
    "sso:ListPermissionSets",
  ];

  it("names every read in the capability goldens", () => {
    for (const a of WR33) expect(scannerReadActions(), a).toContain(a);
  });

  it("is granted by ScannerReads in every read template, admitted by the Ceiling and denied by nothing in the boundary", () => {
    const ceiling = actions(statements.find((s) => s.Sid === "Ceiling"));
    const denies = statements.filter((s) => s.Effect === "Deny").flatMap(actions);
    for (const a of WR33) {
      expect(
        ceiling.some((p) => glob(p, a, true)),
        a,
      ).toBe(true);
      expect(
        denies.some((p) => glob(p, a, true)),
        a,
      ).toBe(false);
    }
    const extras = sizedTemplateDocs().filter((d) => d.logicalId === "ReadExtras");
    expect(extras.map((d) => d.template).sort()).toEqual(["hub", "member"]);
    for (const d of extras) {
      const st = ((d.doc as { Statement: Stmt[] }).Statement ?? []).find((s) => s.Sid === "ScannerReads");
      for (const a of WR33) expect(actions(st), `${d.template} ${a}`).toContain(a);
      expect(d.size, d.template).toBeLessThanOrEqual(d.cap);
    }
    // The spoke and organisation templates carry the same generated statement (gen-boundary rewrites all four).
    for (const f of ["infra/cloudformation/wardensec-spoke.yaml", "infra/cloudformation/wardensec-org.yaml"]) {
      const text = readFileSync(join(ROOT, f), "utf8");
      const at = text.indexOf('"Sid":"ScannerReads"');
      expect(at, f).toBeGreaterThan(0);
      const statement = text.slice(at, text.indexOf("]}", at));
      for (const a of WR33) expect(statement, `${f} ${a}`).toContain(`"${a}"`);
    }
  });

  it("adds no Ceiling grant and keeps the boundary under the cap; every template document fits", () => {
    // Each read is admitted by a grant the boundary held before the generator: none is a new Ceiling entry.
    for (const a of WR33)
      expect(
        HELD_CEILING.some((p) => glob(p, a, true)),
        a,
      ).toBe(true);
    expect(
      generated.ceiling.filter((g) => !HELD_CEILING.includes(g)).filter((g) => WR33.some((a) => glob(g, a, true))),
    ).toEqual([]);
    expect(generated.size).toBeLessThanOrEqual(CAPS.managedPolicy);
    for (const d of sizedTemplateDocs()) expect(d.size, `${d.template}/${d.logicalId}`).toBeLessThanOrEqual(d.cap);
  });
});

// the boundary folds a read wildcard only where every action it matches in data/iam-actions.json is classified
// metadata-read; the identity policies keep their exact actions and the data denies stand.
describe("gen-boundary: metadata-only wildcard folding", () => {
  const vocab = parseIamActions(readFileSync(join(ROOT, IAM_ACTIONS), "utf8"));
  const data = new Set(vocab.dataRead);
  const metadata = new Set(vocab.metadataRead);
  const folded = generated.ceiling.filter((g) => !HELD_CEILING.includes(g) && g.includes("*"));
  const rows = parseContentBearing(readFileSync(join(ROOT, "data/content-bearing.txt"), "utf8"));
  const secretMaterial = input.secretMaterial;

  it("enumerates every action each folded wildcard matches and finds only metadata reads", () => {
    expect(folded.length).toBeGreaterThan(0);
    expect(generated.folds.map((f) => f.wildcard).sort()).toEqual([...folded].sort());
    for (const w of folded) {
      const matches = wildcardMatches(vocab, w);
      expect(matches.length, w).toBeGreaterThan(0);
      for (const a of matches) {
        expect(data.has(a), `${w} matches ${a}`).toBe(false);
        expect(metadata.has(a), `${w} matches ${a}`).toBe(true);
      }
      expect(foldRefusal(vocab, w, generated.folds.find((f) => f.wildcard === w)?.replaces ?? []), w).toBeUndefined();
      // The service's verb is enumerated in full, so the matches are every action the wildcard admits.
      const verb = ["BatchGet", "Describe", "List", "Get"].find((v) => w.split(":")[1]?.startsWith(v));
      expect(vocab.enumerated, w).toContain(`${w.split(":")[0]}:${verb}`);
    }
    // No data read anywhere in the vocabulary is admitted by a fold.
    for (const a of vocab.dataRead) for (const w of folded) expect(glob(w, a, true), `${w} admits ${a}`).toBe(false);
  });

  it("classifies the data reads as data: the named ones, content-bearing.txt and the secret material", () => {
    for (const a of [
      "s3:GetObject",
      "secretsmanager:GetSecretValue",
      "secretsmanager:BatchGetSecretValue",
      "ssm:GetParameter",
      "ssm:GetParameters",
      "ssm:GetParametersByPath",
      "ssm:GetParameterHistory",
      "lambda:GetFunction",
      "lambda:GetFunctionConfiguration",
      "lambda:ListFunctions",
      "dynamodb:GetItem",
      "kms:Decrypt",
      "mq:DescribeConfigurationRevision",
    ])
      expect(data.has(a), a).toBe(true);
    for (const pattern of [...rows.map((r) => r.action), ...secretMaterial]) {
      const matched = vocab.actions.filter((a) => glob(pattern, a, true));
      expect(matched.length, pattern).toBeGreaterThan(0);
      for (const a of matched) expect(data.has(a), `${pattern}: ${a}`).toBe(true);
    }
    // Every read in the vocabulary is classified exactly once; unclassified, it could never be folded over.
    for (const a of vocab.actions) {
      if (!/^[a-z0-9-]+:(BatchGet|Describe|List|Get)[A-Z]/.test(a)) continue;
      expect(data.has(a) !== metadata.has(a), a).toBe(true);
    }
    for (const e of vocab.enumerated)
      expect(
        vocab.actions.some((a) => a.startsWith(e)),
        e,
      ).toBe(true);
  });

  it("refuses a fold over a data read, an unclassified action, an unenumerated verb or a non-read prefix", () => {
    expect(foldRefusal(vocab, "lambda:List*", ["lambda:ListFunctions"])).toMatch(/lambda:ListFunctions, a data read/);
    expect(foldRefusal(vocab, "lambda:ListFunction*", ["lambda:ListFunctionUrlConfigs"])).toMatch(/a data read/);
    expect(foldRefusal(vocab, "mq:Describe*", ["mq:DescribeBroker"])).toMatch(/DescribeConfigurationRevision/);
    expect(foldRefusal(vocab, "s3:Get*", ["s3:GetBucketAcl"])).toMatch(/s3:Get is not enumerated/);
    expect(foldRefusal(vocab, "mq:Create*", [])).toMatch(/not a read verb's prefix/);
    expect(foldRefusal(vocab, "kafka:List*", ["kafka:ListClustersV2", "kafka:ListKafkaVersions"])).toBeUndefined();
    const partial: IamVocabulary = {
      ...vocab,
      metadataRead: vocab.metadataRead.filter((a) => a !== "kafka:ListNodes"),
    };
    expect(foldRefusal(partial, "kafka:List*", ["kafka:ListClustersV2"])).toMatch(
      /kafka:ListNodes, which is not classified/,
    );
    expect(() =>
      parseIamActions(
        JSON.stringify({
          ...JSON.parse(readFileSync(join(ROOT, IAM_ACTIONS), "utf8")),
          data_read: ["kafka:ListNodes"],
        }),
      ),
    ).toThrow(/classified both metadata-read and data-read/);
  });

  it("keeps the data denies: every data read a held wildcard matches is denied, consumed or granted exactly", () => {
    const denied = [
      ...statements.filter((s) => s.Effect === "Deny").flatMap(actions),
      ...input.dataPlaneDeny,
      ...secretMaterial,
    ];
    const consumed = rows.filter((r) => r.consumer !== undefined).map((r) => r.action);
    const exact = generated.ceiling.filter((g) => !g.includes("*"));
    for (const w of generated.ceiling.filter((g) => g.includes("*"))) {
      for (const a of wildcardMatches(vocab, w).filter((m) => data.has(m))) {
        const held = denied.some((d) => glob(d, a, true)) || consumed.includes(a) || exact.includes(a);
        expect(held, `${w} admits ${a}`).toBe(true);
      }
    }
  });

  // folding gives 96 characters, not 600; the result is kept and the AgentsView logging read, which fits, is granted
  // exactly (49 characters). Per-role-family boundaries are the fix before the next hub grant that does not fit.
  // The Slack token's put has left every boundary, 196 characters.
  // The four deny statements' Sids were shortened to make room for the flow-log sensor's buckets.
  it("measures the boundary with the hub export destinations and grants the logging read exactly", () => {
    expect(HEADROOM).toBe(600);
    expect(generated.size).toBe(5845);
    expect(CAPS.managedPolicy - generated.size).toBe(299);
    const logging = "bedrock:GetModelInvocationLoggingConfiguration";
    expect(generated.ceiling).toContain(logging);
    expect(generated.ceiling.filter((g) => g.startsWith("bedrock:"))).toEqual([logging]);
    expect(scannerReadActions()).toContain(logging);
    // Every golden read is still admitted, and the identity policies keep exact actions (ScannerReads).
    for (const r of scannerReadActions())
      expect(
        generated.ceiling.some((g) => glob(g, r, true)),
        r,
      ).toBe(true);
    const scannerReads = actions((hubDoc("ReadExtras").Statement as Stmt[]).find((s) => s.Sid === "ScannerReads"));
    expect(scannerReads.length).toBeGreaterThan(0);
    for (const a of scannerReads) expect(a.includes("*"), a).toBe(false);
  });
});

// IAM refuses a wildcard in an ARN's partition, so an ARN that names one of the install's accounts names it exactly, in
// the partition the stack renders: it can match no resource of another account.
// The pin is a property of the ARN's shape, not of its length: it is checked in aws and in a longer partition.
const OTHER_PARTITION = "aws-us-gov";
const ACCOUNTS = [INSTALL_VALUES.HUB_ACCT, INSTALL_VALUES.SPOKE_ACCT, INSTALL_VALUES.WITNESS_ACCT] as string[];

function arnsIn(v: unknown): string[] {
  if (typeof v === "string") return v.startsWith("arn:") ? [v] : [];
  if (Array.isArray(v)) return v.flatMap(arnsIn);
  if (v !== null && typeof v === "object") return Object.values(v).flatMap(arnsIn);
  return [];
}

// Why an ARN in a document rendered in `partition` could match a resource outside the account it names, or undefined.
function accountPinIssue(arn: string, partition: string): string | undefined {
  const [, p, service, , account, ...rest] = arn.split(":");
  if (p !== partition) return `${arn}: partition is not ${partition}`;
  const named = ACCOUNTS.filter((a) => arn.includes(a));
  if (account !== undefined && account !== "" && account !== "*") {
    if (!ACCOUNTS.includes(account)) return `${arn}: account ${account} is not one account exactly`;
    return undefined;
  }
  // An S3 ARN carries no account: the bucket name holds it, and must hold it whole.
  if (service === "s3" && named.length > 0) {
    const resource = rest.join(":");
    for (const a of named) if (!new RegExp(`-${a}-`).test(resource)) return `${arn}: ${a} is not delimited in the name`;
  }
  return undefined;
}

describe("gen-boundary: the boundary and ReadExtras name each account exactly, in the partition rendered", () => {
  const rendered = (): { label: string; partition: string; doc: unknown }[] => {
    const out: { label: string; partition: string; doc: unknown }[] = [];
    for (const t of TEMPLATES.filter((x) => ["boundaries", "hub", "member"].includes(x.name))) {
      const docs = extractPolicyDocuments(loadTemplate(t));
      for (const id of t.name === "member"
        ? ["Boundary", "ReadExtras"]
        : [t.name === "hub" ? "ReadExtras" : "Boundary"]) {
        const d = findPolicyDoc(docs, id) as CfnValue;
        for (const m of conditionCombinations(t.map, documentConditions(d)))
          for (const values of [INSTALL_VALUES, inPartition(INSTALL_VALUES, OTHER_PARTITION)]) {
            try {
              out.push({
                label: `${t.name}/${id} ${values.P} ${JSON.stringify(m.conditions)}`,
                partition: values.P as string,
                doc: renderJson(placeholderDoc(d, m), values, { strict: true }),
              });
            } catch (e) {
              if (e instanceof CfnError && /^unmapped /.test(e.message)) continue;
              throw e;
            }
          }
      }
    }
    return out;
  };

  it("pins every account-naming ARN to a literal partition and one account, in aws and aws-us-gov", () => {
    const docs = rendered();
    expect(new Set(docs.map((d) => d.partition))).toEqual(new Set(["aws", OTHER_PARTITION]));
    let pinned = 0;
    for (const { label, partition, doc } of docs) {
      for (const arn of arnsIn(doc)) {
        expect(accountPinIssue(arn, partition), label).toBeUndefined();
        if (ACCOUNTS.some((a) => arn.split(":")[4] === a)) pinned++;
      }
    }
    expect(pinned).toBeGreaterThan(0);
  });

  it("refuses an ARN that could match another account", () => {
    const acct = INSTALL_VALUES.HUB_ACCT as string;
    for (const bad of [
      `arn:*:iam::${acct}:role/Wardensec-Agent-Invoke`,
      `arn:aws*:sqs:ap-southeast-2:${acct}:wardensec-lane`,
      `arn:aws:sqs:ap-southeast-2:${acct}*:wardensec-lane`,
      `arn:aws:sqs:ap-southeast-2:?${acct.slice(1)}:wardensec-lane`,
      `arn:aws:sqs:ap-southeast-2:${acct}0:wardensec-lane`,
      `arn:aws:s3:::wardensec-advisories-${acct}*`,
    ])
      expect(accountPinIssue(bad, "aws"), bad).toBeDefined();
    expect(accountPinIssue(`arn:aws:iam::${acct}:role/Wardensec-Agent-Invoke`, "aws-us-gov")).toBeDefined();
    for (const good of [
      `arn:aws:iam::${acct}:role/Wardensec-Agent-Invoke`,
      `arn:aws:s3:::wardensec-advisories-${acct}-abcdefgh*`,
      "arn:aws:iam::*:role/wardensec-spoke",
    ])
      expect(accountPinIssue(good, "aws"), good).toBeUndefined();
  });

  // The region and collector reads are one statement: the same five actions on every resource with no condition, so
  // the merge admits exactly what the two statements did.
  it("grants the region and collector reads in one unconditioned statement, in the hub and the member copy", () => {
    const reads = [
      "account:ListRegions",
      "account:GetRegionOptStatus",
      "ec2:GetInstanceMetadataDefaults",
      "ec2:GetSnapshotBlockPublicAccessState",
      "guardduty:DescribePublishingDestination",
    ];
    for (const d of sizedTemplateDocs().filter((x) => x.logicalId === "ReadExtras")) {
      const st = (d.doc as { Statement: (Stmt & { Condition?: unknown })[] }).Statement;
      expect(
        st.map((s) => s.Sid),
        d.template,
      ).not.toContain("Regions");
      const collector = st.find((s) => s.Sid === "ScannerReads");
      expect(collector?.Effect, d.template).toBe("Allow");
      expect(collector?.Resource, d.template).toBe("*");
      expect(collector?.Condition, d.template).toBeUndefined();
      expect(actions(collector), d.template).toEqual(expect.arrayContaining(reads));
    }
  });
});
