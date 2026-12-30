import { describe, expect, it } from "vitest";
import { buildAwsEdges, nodeIdOf } from "../../graph/edges/aws.js";
import { loadRcpServices, patternFacts } from "../../graph/eval.js";
import { opCounter, resolveGlobs } from "../../graph/glob.js";
import { jewelCompleteness, mechanismStatuses } from "../../graph/mechanisms.js";
import { CollectorReceipt, type EvidenceRecord } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { newGlobRegistries } from "../../normalise/globs.js";
import { HandleTable } from "../../normalise/handles.js";
import { ScopeJoin } from "../../run/pages.js";
import { ACCOUNT, accessDenied, HOME_REGION, makeCtx, notFound } from "./__fixtures__/context.js";
import {
  collectResourcePolicies,
  type PolicyService,
  queueArnOf,
  RESOURCE_POLICY_SERVICES,
  type ResourcePolicyReads,
} from "./resource-policies.js";
import type { RawPage } from "./types.js";

// The resource-policy collector: Lambda, SQS, SNS, ECR and Backup policies read per region, one receipt per service,
// and carried through the pages join, the normaliser and the graph so the five mechanisms are `modelled` when their
// receipts are OK.

const R = HOME_REGION;
const KEYED = keyedHasher();
const fnArn = (n: string) => `arn:aws:lambda:${R}:${ACCOUNT}:function:${n}`;
const queueUrl = (n: string) => `https://sqs.${R}.amazonaws.com/${ACCOUNT}/${n}`;
const queueArn = (n: string) => `arn:aws:sqs:${R}:${ACCOUNT}:${n}`;
const topicArn = (n: string) => `arn:aws:sns:${R}:${ACCOUNT}:${n}`;
const repoArn = (n: string) => `arn:aws:ecr:${R}:${ACCOUNT}:repository/${n}`;
const vaultArn = (n: string) => `arn:aws:backup:${R}:${ACCOUNT}:backup-vault:${n}`;
const doc = (...Statement: unknown[]) => JSON.stringify({ Version: "2012-10-17", Statement });
const openTo = (principal: unknown, action: string, resource: string) =>
  doc({ Effect: "Allow", Principal: principal, Action: action, Resource: resource });

type Answer = unknown | Error;
interface Fake {
  pages: Answer[];
  policies: Record<string, Answer>;
  // The function URLs each function answers with; absent, the reads carry no URL read.
  urls?: Record<string, Answer[]>;
  calls: string[];
}

function fake(pages: Answer[], policies: Record<string, Answer>): Fake {
  return { pages, policies, calls: [] };
}

function reads(f: Fake): ResourcePolicyReads {
  let i = 0;
  return {
    list: () => {
      f.calls.push("list");
      const a = f.pages[i++];
      return a instanceof Error ? Promise.reject(a) : Promise.resolve(a);
    },
    policy: (target) => {
      f.calls.push(`policy:${target}`);
      const a = f.policies[target];
      if (a instanceof Error) return Promise.reject(a);
      return a === undefined ? Promise.reject(new Error(`no answer for ${target}`)) : Promise.resolve(a);
    },
    ...(f.urls === undefined
      ? {}
      : {
          qualified: {
            urls: (target: string, marker: string | undefined) => {
              f.calls.push(`urls:${target}:${marker ?? ""}`);
              const a = f.urls?.[target]?.[marker === undefined ? 0 : Number(marker)] ?? { FunctionUrlConfigs: [] };
              return a instanceof Error ? Promise.reject(a) : Promise.resolve(a);
            },
            policy: (target: string, qualifier: string) => {
              f.calls.push(`policy:${target}:${qualifier}`);
              const a = f.policies[`${target}:${qualifier}`];
              if (a instanceof Error) return Promise.reject(a);
              return a === undefined ? Promise.reject(new Error(`no answer for ${qualifier}`)) : Promise.resolve(a);
            },
          },
        }),
  };
}

function estate(): Record<PolicyService, Fake> {
  return {
    lambda: fake(
      [
        {
          Functions: [
            {
              FunctionName: "pay",
              FunctionArn: fnArn("pay"),
              Role: `arn:aws:iam::${ACCOUNT}:role/pay`,
              Runtime: "nodejs22.x",
              PackageType: "Zip",
              Environment: { Variables: { DB_PASSWORD: "hunter2-secret-value" } },
            },
          ],
          NextMarker: "m1",
        },
        { Functions: [{ FunctionName: "quiet", FunctionArn: fnArn("quiet") }] },
      ],
      {
        [fnArn("pay")]: { Policy: openTo("*", "lambda:UpdateFunctionCode", fnArn("pay")), RevisionId: "r" },
        [fnArn("quiet")]: notFound("ResourceNotFoundException"),
      },
    ),
    sqs: fake([{ QueueUrls: [queueUrl("jobs"), queueUrl("plain"), "https://example.invalid/q"] }], {
      [queueUrl("jobs")]: { Attributes: { Policy: openTo({ AWS: "*" }, "sqs:ReceiveMessage", queueArn("jobs")) } },
      [queueUrl("plain")]: { Attributes: {} },
    }),
    sns: fake([{ Topics: [{ TopicArn: topicArn("alerts") }] }], {
      [topicArn("alerts")]: {
        Attributes: {
          Policy: openTo({ AWS: `arn:aws:iam::${ACCOUNT}:root` }, "sns:Subscribe", topicArn("alerts")),
          DisplayName: "do not keep me",
          EffectiveDeliveryPolicy: "{}",
        },
      },
    }),
    ecr: fake(
      [
        {
          repositories: [
            {
              repositoryArn: repoArn("app"),
              repositoryName: "app",
              registryId: ACCOUNT,
              imageTagMutability: "MUTABLE",
              imageScanningConfiguration: { scanOnPush: false },
              createdAt: new Date("2026-01-02T03:04:05.000Z"),
            },
            { repositoryArn: repoArn("gone"), repositoryName: "gone", registryId: ACCOUNT },
          ],
        },
      ],
      {
        app: { policyText: openTo({ AWS: "arn:aws:iam::999999999999:root" }, "ecr:BatchGetImage", repoArn("app")) },
        gone: notFound("RepositoryNotFoundException"),
      },
    ),
    // Secrets Manager has its own test file, secrets.test.ts; here it only has to be a sixth, quiet service.
    secretsmanager: fake([{ SecretList: [] }], {}),
    backup: fake(
      [{ BackupVaultList: [{ BackupVaultName: "vault", BackupVaultArn: vaultArn("vault"), Locked: true }] }],
      {
        vault: notFound("ResourceNotFoundException"),
      },
    ),
  };
}

async function run(fakes: Partial<Record<PolicyService, Fake>>) {
  const t = makeCtx({ region: R });
  const results = await collectResourcePolicies(
    t.ctx,
    {
      clients: { resourcePolicies: (s) => (fakes[s] === undefined ? null : reads(fakes[s] as Fake)) },
      keyed: KEYED,
    },
    t.sink,
  );
  return { results, pages: t.pages };
}

const byService = (results: Awaited<ReturnType<typeof run>>["results"], s: PolicyService) =>
  results.find((r) => r.service === s);

describe("the collector", () => {
  it("reads every service with a client, one receipt each under its own collector id, in a fixed order", async () => {
    const { results } = await run(estate());
    expect(results.map((r) => r.service)).toEqual([...RESOURCE_POLICY_SERVICES]);
    expect(results.map((r) => r.receipt.collector)).toEqual([
      "lambda",
      "sqs",
      "sns",
      "ecr",
      "backup",
      "secretsmanager",
    ]);
    for (const r of results) {
      expect(CollectorReceipt.parse(r.receipt)).toBeTruthy();
      expect(r.receipt.status, r.service).toBe("OK");
      expect(r.receipt.region).toBe(R);
    }
    expect(byService(results, "lambda")?.counts).toEqual({ listed: 2, present: 1, absent: 1, refused: 0, unread: 0 });
    expect(byService(results, "sqs")?.counts).toEqual({ listed: 2, present: 1, absent: 1, refused: 0, unread: 0 });
    expect(byService(results, "backup")?.counts).toEqual({ listed: 1, present: 0, absent: 1, refused: 0, unread: 0 });
    // A repository deleted between the two calls is neither "no policy" nor read.
    expect(byService(results, "ecr")?.counts).toEqual({ listed: 2, present: 1, absent: 0, refused: 0, unread: 1 });
  });

  it("puts only the projection on a page: no environment, no attribute but the policy, no SDK metadata", async () => {
    const { pages } = await run(estate());
    const text = JSON.stringify(pages.map((p) => p.body));
    expect(text).not.toContain("hunter2");
    expect(text).not.toContain("Environment");
    expect(text).not.toContain("do not keep me");
    expect(text).not.toContain("EffectiveDeliveryPolicy");
    expect(text).not.toContain("RevisionId");
    const list = pages.find((p) => p.source.api === "lambda:ListFunctions")?.body;
    expect(list).toEqual({
      Resources: [
        {
          Arn: fnArn("pay"),
          Name: "pay",
          Role: `arn:aws:iam::${ACCOUNT}:role/pay`,
          Runtime: "nodejs22.x",
          PackageType: "Zip",
        },
      ],
    });
    const ecr = pages.find((p) => p.source.api === "ecr:DescribeRepositories")?.body as { Resources: unknown[] };
    expect(ecr.Resources[0]).toEqual({
      Arn: repoArn("app"),
      Name: "app",
      RegistryId: ACCOUNT,
      ImageTagMutability: "MUTABLE",
      ScanOnPush: false,
      CreatedAt: "2026-01-02T03:04:05.000Z",
    });
    // A queue URL of no AWS shape names nothing the graph could key, so it is not listed.
    const sqs = pages.find((p) => p.source.api === "sqs:ListQueues")?.body as { Resources: { Arn: string }[] };
    expect(sqs.Resources.map((r) => r.Arn)).toEqual([queueArn("jobs"), queueArn("plain")]);
  });

  it("records AWS's no-policy answer as absent, on a page of its own", async () => {
    const { pages } = await run(estate());
    const policyPages = (api: string) => pages.filter((p) => p.source.api === api).map((p) => p.body);
    expect(policyPages("lambda:GetPolicy")).toEqual([
      { Arn: fnArn("pay"), Policy: openTo("*", "lambda:UpdateFunctionCode", fnArn("pay")) },
      { Arn: fnArn("quiet"), PolicyAbsent: true },
    ]);
    expect(policyPages("backup:GetBackupVaultAccessPolicy")).toEqual([{ Arn: vaultArn("vault"), PolicyAbsent: true }]);
    expect(policyPages("sqs:GetQueueAttributes")[1]).toEqual({ Arn: queueArn("plain"), PolicyAbsent: true });
    expect(policyPages("ecr:GetRepositoryPolicy")).toHaveLength(1);
  });

  it("names a resource whose own policy refused the read in a declared gap, and stays OK", async () => {
    const f = estate();
    Object.assign(f.ecr.policies, {
      app: accessDenied(
        "AccessDeniedException",
        "because no resource-based policy allows the ecr:GetRepositoryPolicy action",
      ),
    });
    const { results } = await run({ ecr: f.ecr });
    const r = byService(results, "ecr");
    expect(r?.receipt.status).toBe("OK");
    expect(r?.receipt.declared).toEqual([
      expect.objectContaining({
        code: "ResourcePolicyRefusedRead",
        subject: "repositories",
        counted: 1,
        total: 2,
        members: [KEYED(repoArn("app"))],
      }),
    ]);
    expect(r?.receipt.expected_actions_denied).toEqual([]);
  });

  // One function with no policy of its own, whose `live` alias has a URL anyone may call.
  const PUBLIC_URL = "lambda:InvokeFunctionUrl";
  const aliased = (over: Partial<Fake> = {}): Fake => ({
    ...fake([{ Functions: [{ FunctionName: "pay", FunctionArn: fnArn("pay") }] }], {
      [fnArn("pay")]: notFound("ResourceNotFoundException"),
      [`${fnArn("pay")}:live`]: { Policy: openTo("*", PUBLIC_URL, `${fnArn("pay")}:live`) },
    }),
    urls: {
      [fnArn("pay")]: [
        {
          FunctionUrlConfigs: [{ FunctionArn: fnArn("pay"), FunctionUrl: "https://x.example.invalid" }],
          NextMarker: "1",
        },
        { FunctionUrlConfigs: [{ FunctionArn: `${fnArn("pay")}:live`, AuthType: "NONE" }] },
      ],
    },
    ...over,
  });
  const functionOf = (pages: RawPage[]) =>
    evidenceOf(pages).records.find((r) => r.resource.stable_id_h === KEYED(fnArn("pay")));

  it("reads the policy of an alias a function URL answers on, and puts it on the function's record", async () => {
    const f = aliased();
    const { results, pages } = await run({ lambda: f });
    expect(f.calls).toEqual([
      "list",
      `policy:${fnArn("pay")}`,
      `urls:${fnArn("pay")}:`,
      `urls:${fnArn("pay")}:1`,
      `policy:${fnArn("pay")}:live`,
    ]);
    expect(byService(results, "lambda")?.receipt.status).toBe("OK");
    const record = functionOf(pages);
    expect(record?.material.PolicyRead).toBe("present");
    expect(record?.material.Policy).toMatchObject({ Statement: [{ Effect: "Allow", Principal: { Any: true } }] });
    expect(JSON.stringify(pages)).not.toContain("example.invalid");
  });

  it("adds an alias's grants to the function's own, and leaves out a deny that covers the alias alone", async () => {
    const f = aliased();
    f.policies[fnArn("pay")] = {
      Policy: openTo({ Service: "events.amazonaws.com" }, "lambda:InvokeFunction", fnArn("pay")),
    };
    f.policies[`${fnArn("pay")}:live`] = {
      Policy: doc(
        { Sid: "url", Effect: "Allow", Principal: "*", Action: PUBLIC_URL, Resource: `${fnArn("pay")}:live` },
        { Effect: "Deny", Principal: "*", Action: "lambda:*", Resource: "*" },
      ),
    };
    const { pages } = await run({ lambda: f });
    const policy = functionOf(pages)?.material.Policy as { Statement: { Effect: string }[] };
    expect(policy.Statement.map((s) => s.Effect)).toEqual(["Allow", "Allow"]);
  });

  it("an alias with no policy of its own changes nothing", async () => {
    const f = aliased();
    f.policies[`${fnArn("pay")}:live`] = notFound("ResourceNotFoundException");
    const { results, pages } = await run({ lambda: f });
    expect(byService(results, "lambda")?.receipt.status).toBe("OK");
    expect(functionOf(pages)?.material.PolicyRead).toBe("absent");
  });

  it("is PARTIAL when an alias's policy or a function's URLs could not be read", async () => {
    const policyRefused = aliased();
    policyRefused.policies[`${fnArn("pay")}:live`] = accessDenied();
    const urlsRefused = aliased({ urls: { [fnArn("pay")]: [accessDenied()] } });
    const notJson = aliased();
    notJson.policies[`${fnArn("pay")}:live`] = { Policy: "{" };
    for (const [f, reason] of [
      [policyRefused, "AccessDenied"],
      [urlsRefused, "AccessDenied"],
      [notJson, "SchemaRejected"],
    ] as const) {
      const { results, pages } = await run({ lambda: f });
      expect(byService(results, "lambda")?.receipt).toMatchObject({ status: "PARTIAL", reason });
      expect(functionOf(pages)?.material.PolicyRead).toBe("absent");
    }
  });

  it("a Region where Lambda has no function URLs reads whole, and is asked once", async () => {
    const f = aliased({ urls: {} });
    const second = fnArn("quiet");
    f.pages = [{ Functions: [{ FunctionArn: fnArn("pay") }, { FunctionArn: second }] }];
    f.policies[second] = notFound("ResourceNotFoundException");
    const none = accessDenied("AccessDeniedException", "Unable to determine service/operation name to be authorized");
    f.urls = { [fnArn("pay")]: [none], [second]: [none] };
    const { results } = await run({ lambda: f });
    expect(byService(results, "lambda")?.receipt).toMatchObject({ status: "OK" });
    expect(f.calls.filter((c) => c.startsWith("urls:"))).toHaveLength(1);
  });

  it("stops the fan-out when Warden's own role is refused, names the action and says PARTIAL", async () => {
    const f = estate();
    f.lambda.policies[fnArn("pay")] = accessDenied();
    const { results } = await run({ lambda: f.lambda });
    const r = byService(results, "lambda");
    expect(r?.receipt.status).toBe("PARTIAL");
    expect(r?.receipt.reason).toBe("AccessDenied");
    expect(r?.receipt.expected_actions_denied).toEqual(["lambda:GetPolicy"]);
    expect(f.lambda.calls).toEqual(["list", "list", `policy:${fnArn("pay")}`]);
    expect(r?.counts).toEqual({ listed: 2, present: 0, absent: 0, refused: 0, unread: 2 });
  });

  it("fails a service whose listing is refused, and reads the others", async () => {
    const f = estate();
    f.sns.pages = [accessDenied()];
    const { results } = await run({ sns: f.sns, backup: f.backup });
    expect(byService(results, "sns")?.receipt.status).toBe("FAILED");
    expect(byService(results, "sns")?.receipt.expected_actions_denied).toEqual(["sns:ListTopics"]);
    expect(byService(results, "backup")?.receipt.status).toBe("OK");
  });

  it("leaves no receipt for a service the build has no client for", async () => {
    const { results, pages } = await run({ sqs: estate().sqs });
    expect(results.map((r) => r.service)).toEqual(["sqs"]);
    expect(new Set(pages.map((p) => p.collector))).toEqual(new Set(["sqs"]));
  });

  it("refuses the global scope", async () => {
    const t = makeCtx({ region: "global" });
    await expect(
      collectResourcePolicies(t.ctx, { clients: { resourcePolicies: () => null }, keyed: KEYED }, t.sink),
    ).rejects.toThrow(RangeError);
  });

  it("derives a queue's ARN from its URL in every partition, and nothing from another shape", () => {
    expect(queueArnOf(queueUrl("a.fifo"))).toBe(queueArn("a.fifo"));
    expect(queueArnOf(`https://sqs.cn-north-1.amazonaws.com.cn/${ACCOUNT}/a`)).toBe(
      `arn:aws-cn:sqs:cn-north-1:${ACCOUNT}:a`,
    );
    expect(queueArnOf(`https://sqs.us-gov-west-1.amazonaws.com/${ACCOUNT}/a`)).toBe(
      `arn:aws-us-gov:sqs:us-gov-west-1:${ACCOUNT}:a`,
    );
    expect(queueArnOf(`https://sqs.${R}.amazonaws.com/${ACCOUNT}/a/b`)).toBeUndefined();
    expect(queueArnOf(`http://sqs.${R}.amazonaws.com/${ACCOUNT}/a`)).toBeUndefined();
  });
});

// Pages → the pages join → the real normaliser → the graph, as the run carries them.
function evidenceOf(pages: readonly RawPage[]): {
  records: EvidenceRecord[];
  globs: ReturnType<typeof newGlobRegistries>;
} {
  const globs = newGlobRegistries();
  const handles = new HandleTable({ rng: seededRng(7) });
  const records: EvidenceRecord[] = [];
  const joins = new Map<string, ScopeJoin>();
  const items = [];
  for (const p of pages) {
    const j = joins.get(p.collector) ?? new ScopeJoin(p.collector);
    joins.set(p.collector, j);
    items.push(...j.absorb(p));
  }
  for (const j of joins.values()) {
    items.push(...j.finish());
    expect(j.unmapped).toEqual({});
  }
  for (const it of items) {
    const r = normaliseEvidence(it.kind, it.raw, {
      run_id: "01J00000000000000000000000" as never,
      account: ACCOUNT,
      region: R,
      observed_at: it.observed_at,
      source: it.source,
      keyed: KEYED,
      handles,
      globs,
    });
    if (!r.ok) throw new Error(`${it.kind}: ${r.reason} ${r.detail}`);
    records.push(r.record);
  }
  return { records, globs };
}

function principalRecord(globs: ReturnType<typeof newGlobRegistries>, inline: unknown[]): EvidenceRecord {
  const r = normaliseEvidence(
    "iam.role",
    {
      RoleName: "worker",
      RoleId: "AROAWORKERXXXXXXXXXX",
      Arn: `arn:aws:iam::${ACCOUNT}:role/worker`,
      Path: "/",
      CreateDate: "2026-01-01T00:00:00Z",
      AssumeRolePolicyDocument: { Version: "2012-10-17", Statement: [] },
      RolePolicyList: inline.map((d, i) => ({ PolicyName: `p${i}`, PolicyDocument: d })),
      RoleLastUsed: {},
    },
    {
      run_id: "01J00000000000000000000000" as never,
      account: ACCOUNT,
      region: "global" as never,
      observed_at: "2026-10-22T00:00:00.000Z" as never,
      source: {
        api: "iam:GetAccountAuthorizationDetails",
        page: 1,
        response_sha256: "0".repeat(64) as never,
        request: {},
      },
      keyed: KEYED,
      handles: new HandleTable({ rng: seededRng(8) }),
      globs,
    },
  );
  if (!r.ok) throw new Error(r.reason);
  return r.record;
}

describe("into the graph", () => {
  it("normalises each resource with its policy and PolicyRead, and the graph models all six mechanisms", async () => {
    const { pages, results } = await run(estate());
    const { records, globs } = evidenceOf(pages);
    const kinds = records.map((r) => r.kind).sort();
    expect(kinds).toEqual([
      "backup.vault",
      "ecr.repository",
      "ecr.repository",
      "lambda.function",
      "lambda.function",
      "sns.topic",
      "sqs.queue",
      "sqs.queue",
    ]);
    const rec = (arn: string) => records.find((r) => r.resource.stable_id_h === KEYED(arn)) as EvidenceRecord;
    expect(rec(fnArn("pay")).material.PolicyRead).toBe("present");
    expect(rec(fnArn("quiet")).material.PolicyRead).toBe("absent");
    expect(rec(repoArn("gone")).material.PolicyRead).toBeUndefined();
    expect(rec(repoArn("app")).material.ImageTagMutability).toBe("MUTABLE");
    expect(JSON.stringify(records)).not.toContain("hunter2");

    // A role with no identity grant of its own, in the same account.
    const worker = principalRecord(globs, []);
    const graph = buildAwsEdges({
      evidence: [...records, worker],
      patterns: patternFacts(globs, resolveGlobs(globs, opCounter(1_000_000))),
      rcpServices: loadRcpServices(),
    });
    const to = (arn: string) => nodeIdOf("resource", KEYED(arn));
    const from = nodeIdOf("principal", worker.resource.stable_id_h);
    const anyone = nodeIdOf("anyone", "anyone");
    const edge = (f: string, t: string) => graph.edges.filter((e) => e.from === f && e.to === t);
    // Opened to everyone by the resource's own policy: an edge from anyone and from the role, on that mechanism.
    expect(edge(anyone, to(fnArn("pay"))).map((e) => [e.kind, e.basis, e.certainty])).toEqual([
      ["update_code", "lambda_policy", "proven"],
    ]);
    expect(edge(from, to(fnArn("pay"))).map((e) => [e.kind, e.basis, e.certainty])).toEqual([
      ["update_code", "lambda_policy", "proven"],
    ]);
    expect(edge(anyone, to(queueArn("jobs"))).map((e) => [e.kind, e.basis])).toEqual([["public_read", "sqs_policy"]]);
    // No policy: only identity can grant, and this role has none.
    expect(edge(from, to(fnArn("quiet")))).toEqual([]);
    expect(edge(from, to(vaultArn("vault")))).toEqual([]);
    // The topic's policy names the account root: same account, a grant to the root needs the identity allow.
    expect(edge(from, to(topicArn("alerts")))).toEqual([]);
    // A policy not read may allow anything: conditional, never absent, and never an edge from the internet.
    expect(edge(from, to(repoArn("gone"))).map((e) => e.certainty)).toEqual(["conditional"]);
    expect(edge(anyone, to(repoArn("gone")))).toEqual([]);
    // A grant to another account is not the internet.
    expect(edge(anyone, to(repoArn("app")))).toEqual([]);

    // The six mechanisms are modelled exactly when their own service's receipt is OK.
    const statuses = mechanismStatuses(results.map((r) => r.receipt));
    const status = (id: string) => statuses.find((s) => s.id === id)?.status;
    for (const id of ["lambda_policy", "sqs_policy", "sns_policy", "ecr_policy", "backup_vault_policy"])
      expect(status(id), id).toBe("modelled");
    // moved secretsmanager_policy here: it is modelled with the secretsmanager receipt, not_read without it.
    expect(status("secretsmanager_policy")).toBe("modelled");
    const withoutSecrets = mechanismStatuses(
      results.filter((r) => r.service !== "secretsmanager").map((r) => r.receipt),
    );
    expect(withoutSecrets.find((x) => x.id === "secretsmanager_policy")?.status).toBe("not_read");
    expect(jewelCompleteness("sqs_queue", statuses, false).reasons).toEqual(["identity_policy"]);
    const withoutEcr = mechanismStatuses(results.filter((r) => r.service !== "ecr").map((r) => r.receipt));
    expect(withoutEcr.find((s) => s.id === "ecr_policy")?.status).toBe("not_read");
    expect(withoutEcr.find((s) => s.id === "lambda_policy")?.status).toBe("modelled");
  });

  it("an identity grant reaches a resource with no policy; an explicit deny in the resource's policy blocks it", async () => {
    const f = estate();
    f.backup.policies.vault = {
      Policy: doc({ Effect: "Deny", Principal: "*", Action: "backup:CopyFromBackupVault", Resource: "*" }),
    };
    const { pages } = await run({ lambda: f.lambda, backup: f.backup });
    const { records, globs } = evidenceOf(pages);
    const worker = principalRecord(globs, [
      { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: ["lambda:*", "backup:*"], Resource: "*" }] },
    ]);
    const graph = buildAwsEdges({
      evidence: [...records, worker],
      patterns: patternFacts(globs, resolveGlobs(globs, opCounter(1_000_000))),
      rcpServices: loadRcpServices(),
    });
    const from = nodeIdOf("principal", worker.resource.stable_id_h);
    const into = (arn: string) =>
      graph.edges.filter((e) => e.from === from && e.to === nodeIdOf("resource", KEYED(arn)));
    expect(into(fnArn("quiet")).map((e) => [e.kind, e.basis, e.certainty])).toEqual([
      ["update_code", "identity_policy", "proven"],
    ]);
    expect(into(vaultArn("vault"))).toEqual([]);
    expect(graph.modelled).toEqual(
      expect.arrayContaining(["lambda_policy", "sqs_policy", "sns_policy", "ecr_policy", "backup_vault_policy"]),
    );
  });
});
