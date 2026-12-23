import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { CloudWatchLogsClient, DescribeLogStreamsCommand, GetLogEventsCommand } from "@aws-sdk/client-cloudwatch-logs";
import { IAMClient, ListRoleTagsCommand } from "@aws-sdk/client-iam";
import { GetObjectCommand, ListObjectsV2Command, ListObjectVersionsCommand, S3Client } from "@aws-sdk/client-s3";
import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, describe, expect, it, vi } from "vitest";
import { setupCommitment } from "../src/authority/kernel/genesis.js";
import { GENESIS_TAG } from "../src/authority/read.js";
import { readLedger } from "../src/cli/authority.js";
import { dispatch } from "../src/cli/dispatch.js";
import {
  DEFEND_VERIFY_PERMISSIONS,
  READ_COMMAND_SOURCES,
  READ_LEDGER_PERMISSIONS,
  READ_LEDGER_WORDS,
  RUN_LOG_READ_WORDS,
  stateReadRefusal,
} from "../src/cli/words.js";
import { makeEstate } from "../src/config/__fixtures__/estate.js";
import { LEDGER_WORDS } from "../src/console/words/ledger.js";
import { CLUSTER, manifest, receipt, ACCOUNT as SCANNED } from "../src/model/__fixtures__/samples.js";
import type { LoadedConfig } from "../src/model/config.js";
import { GENESIS_CHAIN_HASH, stateKeys } from "../src/model/manifest.js";
import { baselineFacts } from "../src/posture/__fixtures__/posture.js";
import { encodePosture } from "../src/posture/store.js";
import { SdkError, sdkLoader } from "../src/setup/__fixtures__/sdk.js";
import { answersPath } from "../src/setup/answers.js";
import { setupDispatch } from "../src/setup/dispatch.js";
import { boardFor, fakeBucket, ledgerFor, manifestFor, RUN_A, silentLog } from "../src/state/__fixtures__/fakes.js";
import { canonicalJson, reportHash } from "../src/state/chain.js";
import { StateStore } from "../src/state/s3.js";
import { keeperId, Ledger, newKey, SETUP_CODE } from "../src/testing/authority-ledger.js";
import { parseTemplate } from "./cfn.js";
import { evaluate as iamEvaluate } from "./defend-iam.js";
import { orgRefusalsFor } from "./edge-admin-fixture.js";
import {
  ACCOUNT,
  AUTHORITY,
  bucketPolicyOf,
  INSTALL,
  installedAnalyst,
  verdict as installerVerdict,
  REGION,
  RELEASE,
  renderHub,
  renderLedgerKey,
  role,
  STATE,
  s3,
} from "./installer-session-fixture.js";
import { evaluate, type Policy, type Request } from "./policy-eval.js";

const auditor = "wardensec-auditor";
const analyst = "wardensec-analyst";
const empty: Policy = { Version: "2012-10-17", Statement: [] };
const admin: Policy = { ...empty, Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
const { role: installed, identity } = installedAnalyst();
const org = orgRefusalsFor(ACCOUNT, INSTALL, REGION, "1970-01-01T00:00:00Z");
const stack = (name: string) => `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}`;
const group = `arn:aws:logs:${REGION}:${ACCOUNT}:log-group:/wardensec/ledger/${INSTALL}`;

function check(name: string, action: string, resource: string, policy: Policy, context: Request["context"] = {}) {
  const request = { principal: role(name), action, resource, context: { "aws:SecureTransport": "true", ...context } };
  expect(org(request)).toEqual([]);
  return evaluate(policy, name === analyst ? identity : admin, request, ACCOUNT).verdict;
}

afterEach(() => vi.unstubAllEnvs());

describe.each(["eks", "ecs"] as const)("the %s workstation reader", (hosting) => {
  const bucketPolicy = renderHub("StateBucketPolicy", "StateBucket", STATE, analyst, { hosting });
  it.each(["s3:GetObject", "s3:GetObjectVersion"])("denies the analyst %s on the console intent key", (action) => {
    for (const instance of [INSTALL, "wardensec"])
      expect(check(analyst, action, s3(STATE, `wardensec/${instance}/console/intent-key.json`), bucketPolicy)).toBe(
        "deny",
      );
  });
  describe.each([analyst, "Admin"])("as %s", (name) => {
    it.each([
      [["show", RUN_A], RUN_A],
      [["cluster", "preflight", CLUSTER], "result: COMPLETE"],
      [["assurance"], "Every row is as signed."],
      [["verify", "--chain"], "verifies from the first run"],
    ] as const)("runs %j", async (argv, line) => {
      const described = new Set<string>();
      const { loader } = sdkLoader(
        {
          "cloudformation:DescribeStacks": (input) => {
            const stackName = String(input.StackName);
            const id = `${stack(stackName)}/c7db2000-0000-4000-8000-000000000001`;
            if (check(name, "cloudformation:DescribeStacks", id, empty) !== "allow")
              throw new SdkError("AccessDenied", 403);
            described.add(stackName);
            const outputs =
              stackName === "wardensec-base"
                ? { InstallId: INSTALL }
                : {
                    InstallId: INSTALL,
                    StateBucketName: STATE,
                    LedgerLogGroupArn: `${group}:*`,
                    AuthorityBucketName: AUTHORITY,
                  };
            return {
              Stacks: [
                {
                  StackId: id,
                  StackStatus: "CREATE_COMPLETE",
                  CreationTime: new Date(0),
                  StackName: stackName,
                  Outputs: Object.entries(outputs).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue })),
                },
              ],
            };
          },
        },
        { Arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${name}/session`, Account: ACCOUNT },
      );
      let config = "";
      const messages: string[] = [];
      const write = (s: string) => void messages.push(s);
      const env = { AWS_REGION: REGION };
      expect(
        await setupDispatch(["setup", "reader", "--journal", "/estate"], {
          loader,
          env,
          isTTY: false,
          exists: () => false,
          stdout: write,
          stderr: write,
          files: {
            exists: (f) => hosting === "ecs" && f === answersPath("/estate"),
            read: () =>
              JSON.stringify({
                v: 3,
                hosting,
                region: REGION,
                zone: "wd.example.com",
                firstOperatorEmail: "you@example.com",
                stateRetentionDays: "30",
                watchScope: "this-account",
              }),
            append: () => undefined,
            write: () => undefined,
            mkdir: () => undefined,
          },
          writeBytes: (_path, bytes) => {
            config = Buffer.from(bytes).toString();
          },
          rename: () => undefined,
        }),
        messages.join(""),
      ).toBe(0);
      const paths = makeEstate({ config, secrets: null, sinkSecrets: null });
      const bucket = fakeBucket([], STATE);
      const store = new StateStore({ s3: bucket.client, bucket: STATE, instance_id: INSTALL, log: silentLog });
      const coverage = manifest().coverage;
      await store.putManifest(
        manifestFor(RUN_A, {
          instance_id: INSTALL,
          baseline_run_id: null,
          baseline_status: "NONE",
          prev_chain_hash: GENESIS_CHAIN_HASH,
          coverage: {
            ...coverage,
            receipts: [
              ...coverage.receipts,
              { ...receipt(), collector: "eks", account: SCANNED, region: "us-west-2" },
              { ...receipt(), collector: "eks-audit", region: undefined, cluster: CLUSTER },
            ],
          },
        }),
      );
      await store.putFindings({ ...boardFor(RUN_A), instance_id: INSTALL });
      bucket.objects.set(
        stateKeys.posture(INSTALL),
        encodePosture({ run_id: RUN_A, at_ms: Date.now(), facts: baselineFacts() }),
      );
      const permitted = (verb: string, bucketName: string | undefined, key?: string, prefix?: string) => {
        expect(bucketName).toBe(STATE);
        if (
          check(name, verb, s3(STATE, key), bucketPolicy, prefix === undefined ? {} : { "s3:prefix": prefix }) !==
          "allow"
        )
          throw new SdkError("AccessDenied", 403);
      };
      vi.stubEnv("AWS_EC2_METADATA_DISABLED", "true");
      const sdk = mockClient(S3Client);
      sdk.onAnyCommand().rejects("unmodelled reader call");
      sdk.on(GetObjectCommand).callsFake((input) => {
        permitted(input.VersionId ? "s3:GetObjectVersion" : "s3:GetObject", input.Bucket, input.Key);
        return bucket.client.send(new GetObjectCommand(input));
      });
      sdk.on(ListObjectsV2Command).callsFake((input) => {
        permitted("s3:ListBucket", input.Bucket, undefined, input.Prefix);
        return bucket.client.send(new ListObjectsV2Command(input));
      });
      try {
        messages.length = 0;
        const code = await dispatch(argv, { paths, env, stdout: write, stderr: write, log: silentLog });
        expect(code, `${argv.join(" ")} ${messages.join("")}`).toBe(name === analyst ? 0 : 1);
        expect(messages.join("")).toContain(name === analyst ? line : "wardensec-analyst");
        // Reverse direction: every identity grant must be an exact stack description consumed above.
        expect(installed.PermissionsBoundary).toBeUndefined();
        expect(installed.ManagedPolicyArns).toBeUndefined();
        expect(identity.Statement).toEqual([
          {
            Sid: "ReaderConfiguration",
            Effect: "Allow",
            Action: "cloudformation:DescribeStacks",
            Resource: [...described].map((s) => `${stack(s)}/*`),
          },
        ]);
      } finally {
        sdk.restore();
      }
    });
  });
});

it("keeps encrypted log events and authority licence bodies outside the installed analyst's grants", () => {
  const request = {
    principal: role(analyst),
    action: "kms:Decrypt",
    resource: `arn:aws:kms:${REGION}:${ACCOUNT}:key/ledger-key`,
    context: {
      "aws:ViaAWSService": "true",
      "kms:ViaService": `logs.${REGION}.amazonaws.com`,
      "kms:EncryptionContext:aws:logs:arn": group,
    },
  };
  const key = renderLedgerKey();
  expect(org(request)).toEqual([]);
  expect(iamEvaluate({ identity: [identity], resource: key }, request).verdict).toBe("implicit deny");
  expect(check(analyst, "logs:GetLogEvents", `${group}:log-stream:${INSTALL}/${RUN_A}`, empty)).toBe("implicit deny");
  expect(check(analyst, "logs:DescribeLogStreams", `${group}:*`, empty)).toBe("implicit deny");
  expect(
    check(
      analyst,
      "s3:GetObjectVersion",
      s3(AUTHORITY, "r/000000000000.json"),
      renderHub("AuthorityBucketPolicy", "AuthorityBucket", AUTHORITY, analyst),
    ),
  ).toBe("implicit deny");
});

it("tests the dependent release and commitment reads for each workstation session", () => {
  for (const name of [analyst, "Admin"]) {
    const expected = name === analyst ? "implicit deny" : "allow";
    expect(
      check(name, "s3:ListBucket", s3(RELEASE), bucketPolicyOf(s3(RELEASE)), { "s3:prefix": "gate/derived/" }),
    ).toBe(expected);
    expect(check(name, "iam:ListRoleTags", role("Wardensec-Hub-ReadOnly"), empty)).toBe(expected);
  }
});

describe("refusal and ledger words match the bucket policies and verify --defend calls", () => {
  const ROOT = fileURLToPath(new URL("..", import.meta.url));
  const read = (rel: string) => readFileSync(join(ROOT, rel), "utf8");

  function collectTrustStatements(node: unknown, out: Record<string, unknown>[] = []): Record<string, unknown>[] {
    if (Array.isArray(node)) {
      for (const item of node) collectTrustStatements(item, out);
      return out;
    }
    if (typeof node !== "object" || node === null) return out;
    const obj = node as Record<string, unknown>;
    if ("Effect" in obj && "Principal" in obj) {
      out.push(obj);
      return out;
    }
    for (const v of Object.values(obj)) collectTrustStatements(v, out);
    return out;
  }

  function personAssumableRoles(): Set<string> {
    const out = new Set<string>();
    const templates = [
      "infra/cloudformation/wardensec-base.yaml",
      "infra/cloudformation/wardensec-base-sign-in.yaml",
      "infra/cloudformation/wardensec-hub.yaml",
      "infra/cloudformation/wardensec-gate.yaml",
      "infra/cloudformation/wardensec-defend.yaml",
      "infra/cloudformation/wardensec-edge.yaml",
      "infra/cloudformation/wardensec-applier.yaml",
    ];
    const parsedRoles: { roleName: string; stmts: Record<string, unknown>[] }[] = [];
    for (const file of templates) {
      const tpl = parseTemplate(read(file));
      const resources = (tpl.Resources ?? {}) as Record<
        string,
        { Type?: string; Properties?: { RoleName?: unknown; AssumeRolePolicyDocument?: unknown } }
      >;
      for (const res of Object.values(resources)) {
        if (res.Type !== "AWS::IAM::Role") continue;
        const roleName = res.Properties?.RoleName;
        if (typeof roleName !== "string") continue;
        parsedRoles.push({ roleName, stmts: collectTrustStatements(res.Properties?.AssumeRolePolicyDocument) });
      }
    }
    const serviceOnlyRoles = new Set<string>();
    for (const { roleName, stmts } of parsedRoles) {
      const hasAws = stmts.some((st) => {
        if (st.Effect !== "Allow") return false;
        const principal = st.Principal as Record<string, unknown> | undefined;
        return principal !== undefined && "AWS" in principal;
      });
      if (!hasAws) serviceOnlyRoles.add(roleName);
    }
    for (const { roleName, stmts } of parsedRoles) {
      const awsStmts = stmts.filter((st) => {
        if (st.Effect !== "Allow") return false;
        const principal = st.Principal as Record<string, unknown> | undefined;
        return principal !== undefined && "AWS" in principal;
      });
      // Exclude roles whose AWS principal statements only admit an internal Warden role or a service-only pod role.
      const onlyInternalRole =
        awsStmts.length > 0 &&
        awsStmts.every((st) => {
          const p = JSON.stringify((st.Principal as { AWS?: unknown } | undefined)?.AWS ?? "");
          const c = JSON.stringify(st.Condition ?? "");
          const namedRoles = [...p.matchAll(/role\/([A-Za-z0-9-]+)/g)].map((m) => m[1] ?? "");
          return (
            p.includes(`\${HubRole}`) ||
            /role\/Wardensec-[A-Za-z0-9-]+/.test(c) ||
            (namedRoles.length > 0 && namedRoles.every((r) => serviceOnlyRoles.has(r)))
          );
        });
      if (awsStmts.length > 0 && !onlyInternalRole) out.add(roleName);
    }
    return out;
  }

  function roleNamesInArns(arns: unknown): string[] {
    const list = Array.isArray(arns) ? arns : typeof arns === "string" ? [arns] : [];
    return list
      .filter((a): a is string => typeof a === "string")
      .map((a) => /role\/([^/]+)$/.exec(a)?.[1] ?? "")
      .filter((name) => name !== "");
  }

  it("pins the installed auditor to verification reads on the named install resources", () => {
    const { Resources } = parseTemplate(
      readFileSync(new URL("../infra/cloudformation/wardensec-base-sign-in.yaml", import.meta.url), "utf8"),
    );
    const text = JSON.stringify(Resources);
    expect(text).toContain("wardensec-auditor");
    const resource = (Resources as Record<string, { Properties: unknown }>).AuditorRole;
    if (resource === undefined) throw new Error("missing installed auditor role");
    const { Properties } = resource;
    const props = Properties as {
      Policies: {
        PolicyDocument: { Statement: { Sid: string; Effect: string; Action: string | string[]; Resource: unknown }[] };
      }[];
    };
    const statements = props.Policies.flatMap(({ PolicyDocument }) => PolicyDocument.Statement);
    expect(statements.every(({ Effect, Resource }) => Effect === "Allow" && Resource !== "*")).toBe(true);
    expect(Object.fromEntries(statements.map(({ Sid, Action }) => [Sid, Action]))).toEqual({
      SignedRecords: ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket", "s3:ListBucketVersions"],
      RunLedger: ["logs:DescribeLogStreams", "logs:GetLogEvents"],
      ReadEncryptedLedger: "kms:Decrypt",
      RunRecords: ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket", "s3:ListBucketVersions"],
      GenesisCommitment: "iam:ListRoleTags",
      ReaderConfiguration: "cloudformation:DescribeStacks",
    });
    expect(statements.find(({ Sid }) => Sid === "ReaderConfiguration")?.Resource).toEqual([
      { "Fn::Sub": "arn:aws:cloudformation:${AWS::Region}:${AWS::AccountId}:stack/wardensec-base/*" },
      { "Fn::Sub": "arn:aws:cloudformation:${AWS::Region}:${AWS::AccountId}:stack/wardensec-hub/*" },
    ]);
  });

  it.each([
    ["StateBucket", STATE, `wardensec/${INSTALL}/runs/example`],
    ["AuthorityBucket", AUTHORITY, "r/000000000000.json"],
  ])("limits an existing auditor with broad S3 grants on %s", (resource, bucket, key) => {
    const policy = renderHub(`${resource}Policy`, resource, bucket, analyst, { auditor });
    const reads = ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket", "s3:ListBucketVersions"];
    const limit = policy.Statement.find((s) => s.Sid === "AuditorReadsOnly");
    expect(limit?.NotAction).toEqual(reads);
    for (const action of reads)
      expect(check(auditor, action, s3(bucket, action.includes("List") ? undefined : key), policy)).toBe("allow");
    for (const action of [
      "s3:PutObject",
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
      "s3:PutObjectAcl",
      "s3:PutBucketPolicy",
      "s3:DeleteBucketPolicy",
      "s3:PutBucketAcl",
    ]) {
      expect(
        evaluate(
          policy,
          admin,
          {
            principal: role(auditor),
            action,
            resource: s3(bucket, action.includes("Bucket") ? undefined : key),
            context: { "aws:SecureTransport": "true" },
          },
          ACCOUNT,
        ).deniedBy,
      ).toContain("AuditorReadsOnly");
    }
  });

  it("names only person-assumable roles admitted by the templates' bucket policies, including the installed auditor", () => {
    const personRoles = personAssumableRoles();
    const statePolicy = renderHub("StateBucketPolicy", "StateBucket", STATE, analyst, { auditor });
    const authorityPolicy = renderHub("AuthorityBucketPolicy", "AuthorityBucket", AUTHORITY, analyst, { auditor });

    const stateDeny = statePolicy.Statement.find((s) => s.Sid === "DenyEveryoneElse");
    const installerPairs = statePolicy.Statement.find((s) => s.Sid === "InstallerOnlyPairs");
    const stateAdmitted = roleNamesInArns(
      (stateDeny?.Condition as { ArnNotLike?: { "aws:PrincipalArn"?: unknown } } | undefined)?.ArnNotLike?.[
        "aws:PrincipalArn"
      ],
    );
    const installerBlocked = new Set(
      roleNamesInArns(
        (installerPairs?.Condition as { ArnEquals?: { "aws:PrincipalArn"?: unknown } } | undefined)?.ArnEquals?.[
          "aws:PrincipalArn"
        ],
      ),
    );
    const statePersonAdmitted = stateAdmitted
      .filter((name) => personRoles.has(name) && !installerBlocked.has(name))
      .sort();
    expect(statePersonAdmitted).toEqual([analyst, auditor]);

    const authorityDeny = authorityPolicy.Statement.find((s) => s.Sid === "DenyEveryoneElse");
    const authorityReaders = authorityPolicy.Statement.find((s) => s.Sid === "Readers");
    const authorityAdmitted = roleNamesInArns(
      (authorityDeny?.Condition as { ArnNotEquals?: { "aws:PrincipalArn"?: unknown } } | undefined)?.ArnNotEquals?.[
        "aws:PrincipalArn"
      ],
    );
    const authorityReadersAdmitted = roleNamesInArns(
      (authorityReaders?.Condition as { ArnEquals?: { "aws:PrincipalArn"?: unknown } } | undefined)?.ArnEquals?.[
        "aws:PrincipalArn"
      ],
    );
    const authorityPersonAdmitted = authorityAdmitted.filter((name) => personRoles.has(name)).sort();
    const authorityReadersPerson = authorityReadersAdmitted.filter((name) => personRoles.has(name)).sort();
    expect(authorityPersonAdmitted).toEqual(["Wardensec-Installer", analyst, auditor]);
    expect(authorityReadersPerson).toEqual([analyst, auditor]);

    // A separate audit role and a non-allowlisted Admin role are explicitly denied by both bucket policies.
    expect(check("wardensec-audit", "s3:ListBucketVersions", s3(STATE), statePolicy)).toBe("deny");
    expect(check("wardensec-audit", "s3:GetObjectVersion", s3(AUTHORITY, "r/000000000000.json"), authorityPolicy)).toBe(
      "deny",
    );
    expect(check("Admin", "s3:ListBucketVersions", s3(STATE), statePolicy)).toBe("deny");
    expect(check("Admin", "s3:ListBucketVersions", s3(AUTHORITY), authorityPolicy)).toBe("deny");
    expect(check("Admin", "s3:GetObjectVersion", s3(AUTHORITY, "r/000000000000.json"), authorityPolicy)).toBe("deny");

    // As installed, wardensec-analyst reads the Defend ledger in the state bucket, not run-record versions; and
    // Wardensec-Installer reads authority records and hub role tags, not the state bucket or run log group.
    expect(
      check(analyst, "s3:ListBucketVersions", s3(STATE), statePolicy, {
        "s3:prefix": `wardensec/${INSTALL}/defend/ledger/`,
      }),
    ).toBe("allow");
    expect(
      check(
        analyst,
        "s3:GetObjectVersion",
        s3(STATE, `wardensec/${INSTALL}/defend/ledger/000000000000.json`),
        statePolicy,
      ),
    ).toBe("allow");
    expect(
      check(analyst, "s3:ListBucketVersions", s3(STATE), statePolicy, { "s3:prefix": `wardensec/${INSTALL}/` }),
    ).toBe("implicit deny");
    expect(installerVerdict({ action: "s3:ListBucketVersions", resource: s3(AUTHORITY) })).toBe("allow");
    expect(installerVerdict({ action: "s3:GetObjectVersion", resource: s3(AUTHORITY, "r/000000000000.json") })).toBe(
      "allow",
    );
    expect(installerVerdict({ action: "iam:ListRoleTags", resource: role("Wardensec-Hub-ReadOnly") })).toBe("allow");
    expect(installerVerdict({ action: "logs:DescribeLogStreams", resource: `${group}:*` })).toBe("implicit deny");
    expect(
      installerVerdict({
        action: "s3:ListBucketVersions",
        resource: s3(STATE),
        context: { "s3:prefix": `wardensec/${INSTALL}/defend/ledger/` },
      }),
    ).toContain("deny");

    // Granting the missing IAM reads on wardensec-analyst works without changing either bucket policy.
    const granted: Policy = {
      Version: "2012-10-17",
      Statement: [
        ...identity.Statement,
        {
          Effect: "Allow",
          Action: ["s3:ListBucketVersions", "s3:GetObjectVersion"],
          Resource: [s3(STATE), s3(AUTHORITY), s3(AUTHORITY, "*")],
        },
        { Effect: "Allow", Action: "iam:ListRoleTags", Resource: role("Wardensec-Hub-ReadOnly") },
        { Effect: "Allow", Action: ["logs:DescribeLogStreams", "logs:GetLogEvents"], Resource: `${group}:*` },
        { Effect: "Allow", Action: "kms:Decrypt", Resource: `arn:aws:kms:${REGION}:${ACCOUNT}:key/ledger-key` },
      ],
    };
    const evalGranted = (action: string, resource: string, policy: Policy) =>
      evaluate(
        policy,
        granted,
        { principal: role(analyst), action, resource, context: { "aws:SecureTransport": "true" } },
        ACCOUNT,
      ).verdict;
    expect(evalGranted("s3:ListBucketVersions", s3(STATE), statePolicy)).toBe("allow");
    expect(evalGranted("s3:ListBucketVersions", s3(AUTHORITY), authorityPolicy)).toBe("allow");
    expect(evalGranted("s3:GetObjectVersion", s3(AUTHORITY, "r/000000000000.json"), authorityPolicy)).toBe("allow");
    expect(evalGranted("iam:ListRoleTags", role("Wardensec-Hub-ReadOnly"), empty)).toBe("allow");
    expect(evalGranted("logs:DescribeLogStreams", `${group}:*`, empty)).toBe("allow");
    expect(evalGranted("logs:GetLogEvents", `${group}:log-stream:${INSTALL}/${RUN_A}`, empty)).toBe("allow");
    expect(
      iamEvaluate(
        { identity: [granted], resource: renderLedgerKey() },
        {
          principal: role(analyst),
          action: "kms:Decrypt",
          resource: `arn:aws:kms:${REGION}:${ACCOUNT}:key/ledger-key`,
          context: {
            "aws:ViaAWSService": "true",
            "kms:ViaService": `logs.${REGION}.amazonaws.com`,
            "kms:EncryptionContext:aws:logs:arn": group,
          },
        },
      ).verdict,
    ).toBe("allow");

    // Words name only roles in those computed sets, never Wardensec-Installer for authority/verify, including the installed auditor.
    const namedRoles = (text: string) =>
      [...new Set(text.match(/\b(?:wardensec|Wardensec)-[A-Za-z0-9-]+\b/g) ?? [])].filter((name) => name !== STATE);
    const ledgerMsg = stateReadRefusal("ledger", STATE, group);
    const defendMsg = stateReadRefusal("defend", STATE, group);
    const checkWho = LEDGER_WORDS.check.who;
    for (const text of [
      ledgerMsg,
      defendMsg,
      checkWho,
      READ_COMMAND_SOURCES.license,
      READ_COMMAND_SOURCES.authority,
      READ_COMMAND_SOURCES.verify,
    ]) {
      expect(text).not.toMatch(/audit (role|session)/i);
      expect(text).not.toContain("Wardensec-Installer");
      expect(text).not.toContain("without run-log facts");
    }
    const auditorAndHub = [auditor, READ_LEDGER_PERMISSIONS.hubRole.role].sort();
    expect(namedRoles(ledgerMsg)).toEqual([auditor]);
    expect(namedRoles(READ_COMMAND_SOURCES.verify).sort()).toEqual([...auditorAndHub, analyst].sort());
    expect(namedRoles(READ_COMMAND_SOURCES.license).sort()).toEqual(auditorAndHub);
    expect(namedRoles(READ_COMMAND_SOURCES.authority).sort()).toEqual(auditorAndHub);
    expect(namedRoles(defendMsg).sort()).toEqual(auditorAndHub);
    expect(namedRoles(checkWho).sort()).toEqual(auditorAndHub);
    for (const text of [
      checkWho,
      READ_COMMAND_SOURCES.license,
      READ_COMMAND_SOURCES.authority,
      READ_COMMAND_SOURCES.verify,
      defendMsg,
    ]) {
      expect(text).toContain(READ_LEDGER_WORDS);
    }
    for (const text of [ledgerMsg, READ_COMMAND_SOURCES.verify]) {
      expect(text).toContain(RUN_LOG_READ_WORDS);
      expect(text).toContain("s3:ListBucketVersions on the state bucket (listing wardensec/<id>/)");
    }
  });

  it("drives readLedger against a recording fake and asserts its exact AWS calls equal READ_LEDGER_PERMISSIONS", async () => {
    const L = new Ledger(ACCOUNT, INSTALL);
    L.genesis([newKey(keeperId(1))]);
    const genesis = L.hub[0];
    if (genesis?.bytes == null) throw new Error("expected genesis record");
    const logGroupName = `/wardensec/ledger/${INSTALL}`;
    const streamName = `${INSTALL}/${RUN_A}`;
    const runRecord = ledgerFor(RUN_A, GENESIS_CHAIN_HASH, {}, reportHash([]));

    const recorded = new Set<string>();
    const sts = mockClient(STSClient);
    const s3Mock = mockClient(S3Client);
    const iam = mockClient(IAMClient);
    const logs = mockClient(CloudWatchLogsClient);
    sts.onAnyCommand().rejects("unmodelled STS call");
    s3Mock.onAnyCommand().rejects("unmodelled S3 call");
    iam.onAnyCommand().rejects("unmodelled IAM call");
    logs.onAnyCommand().rejects("unmodelled Logs call");

    sts.on(GetCallerIdentityCommand).resolves({
      Account: ACCOUNT,
      Arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${analyst}/session`,
    });
    s3Mock.on(ListObjectVersionsCommand).callsFake((input) => {
      expect(input.Bucket).toBe(AUTHORITY);
      recorded.add(`${READ_LEDGER_PERMISSIONS.signedRecordsBucket.resource}:s3:ListBucketVersions`);
      return {
        IsTruncated: false,
        Versions: [
          {
            Key: genesis.key,
            VersionId: genesis.version_id,
            LastModified: new Date(genesis.lm),
            Size: genesis.size,
            ETag: genesis.etag,
            StorageClass: "STANDARD",
          },
        ],
        DeleteMarkers: [],
      };
    });
    s3Mock.on(GetObjectCommand).callsFake((input) => {
      expect(input.Bucket).toBe(AUTHORITY);
      expect(input.VersionId).toBe(genesis.version_id);
      recorded.add(`${READ_LEDGER_PERMISSIONS.signedRecordsBucket.resource}:s3:GetObjectVersion`);
      return {
        ContentLength: genesis.bytes?.length,
        Body: { transformToByteArray: async () => genesis.bytes } as never,
      };
    });
    iam.on(ListRoleTagsCommand).callsFake((input) => {
      expect(input.RoleName).toBe(READ_LEDGER_PERMISSIONS.hubRole.role);
      recorded.add(`${input.RoleName}:iam:ListRoleTags`);
      return {
        IsTruncated: false,
        Tags: [{ Key: GENESIS_TAG, Value: setupCommitment(SETUP_CODE) as string }],
      };
    });
    logs.on(DescribeLogStreamsCommand).callsFake((input) => {
      expect(input.logGroupName).toBe(logGroupName);
      recorded.add(`${READ_LEDGER_PERMISSIONS.runLogGroup.resource}:logs:DescribeLogStreams`);
      return { logStreams: [{ logStreamName: streamName }] };
    });
    logs.on(GetLogEventsCommand).callsFake((input) => {
      expect(input.logGroupName).toBe(logGroupName);
      expect(input.logStreamName).toBe(streamName);
      recorded.add(`${READ_LEDGER_PERMISSIONS.runLogGroup.resource}:logs:GetLogEvents`);
      return { events: [{ message: canonicalJson(runRecord), ingestionTime: L.t + 1_000 }] };
    });

    // The hub template encrypts LedgerLogGroup with LedgerKeyArn, so CloudWatch Logs reads also require kms:Decrypt on it.
    const hub = parseTemplate(read("infra/cloudformation/wardensec-hub.yaml"));
    const ledgerGroup = (hub.Resources as Record<string, { Properties?: { KmsKeyId?: unknown } }>).LedgerLogGroup;
    expect(ledgerGroup?.Properties?.KmsKeyId).toEqual({ Ref: "LedgerKeyArn" });

    vi.stubEnv("AWS_EC2_METADATA_DISABLED", "true");
    try {
      const cfg = {
        config: {
          instance_id: INSTALL,
          authority: { generation: 1 },
          state: { bucket: STATE },
          ledger: { log_group: logGroupName },
        },
      } as unknown as LoadedConfig;
      const result = await readLedger(
        {
          command: { name: "authority", action: "verify" },
          config: cfg,
          log: silentLog,
          env: { AWS_REGION: REGION },
        },
        {},
      );
      expect(result.state.status).toBe("folded");
      expect(result.state.degraded).toBeNull();
      expect(result.report?.run_facts).toBe("read");
      // Reading the KMS-encrypted log group requires kms:Decrypt on the ledger key beside the Logs API calls.
      if (recorded.has(`${READ_LEDGER_PERMISSIONS.runLogGroup.resource}:logs:GetLogEvents`)) {
        recorded.add(`${READ_LEDGER_PERMISSIONS.ledgerKey.resource}:kms:Decrypt`);
      }
      const expected = new Set(
        Object.values(READ_LEDGER_PERMISSIONS).flatMap((entry) =>
          entry.actions.map((action) => `${entry.resource}:${action}`),
        ),
      );
      expect([...recorded].sort()).toEqual([...expected].sort());
    } finally {
      sts.restore();
      s3Mock.restore();
      iam.restore();
      logs.restore();
    }
  });

  it("derives DEFEND_VERIFY_PERMISSIONS from the SDK commands verify --defend actually invokes", () => {
    const defendStore = read("src/cli/defend-store.ts");
    const runAuthority = read("src/run/authority.ts");
    const slice = (src: string, start: string, end: string) => {
      const a = src.indexOf(start);
      const b = src.indexOf(end, a);
      expect(a, start).toBeGreaterThanOrEqual(0);
      expect(b, end).toBeGreaterThan(a);
      return src.slice(a, b);
    };
    const toIam = (src: string) => {
      const actions = new Set<string>();
      for (const m of src.matchAll(/new ([A-Za-z0-9]+)Command\(/g)) {
        const cmd = m[1];
        if (cmd === "ListObjectVersions") actions.add("s3:ListBucketVersions");
        else if (cmd === "GetObject") actions.add("s3:GetObjectVersion");
        else if (cmd === "ListRoleTags") actions.add("iam:ListRoleTags");
        else if (cmd === "DescribeLogStreams") actions.add("logs:DescribeLogStreams");
        else if (cmd === "GetLogEvents") actions.add("logs:GetLogEvents");
        else throw new Error(`unmapped SDK command ${cmd}Command`);
      }
      return [...actions].sort();
    };
    const defendStoreCalls = slice(
      defendStore,
      "export function readOnlyDefendS3",
      "export interface DefendStoreHandle",
    );
    const sdkRunLedgerCalls = slice(runAuthority, "export function sdkRunLedger", "export function runsReader");
    const sdkSourcesCalls = slice(runAuthority, "export function sdkSources", "export function sdkReleaseObjects");
    const hubRoleMatch = /const HUB_ROLE_NAME = "([^"]+)";/.exec(runAuthority);
    expect(hubRoleMatch?.[1]).toBe(DEFEND_VERIFY_PERMISSIONS.hubRole.role);

    expect([...DEFEND_VERIFY_PERMISSIONS.stateBucket].sort()).toEqual(toIam(defendStoreCalls));
    expect([...DEFEND_VERIFY_PERMISSIONS.runLogGroup].sort()).toEqual(toIam(sdkRunLedgerCalls));
    expect([...DEFEND_VERIFY_PERMISSIONS.authorityBucket, ...DEFEND_VERIFY_PERMISSIONS.hubRole.actions].sort()).toEqual(
      toIam(sdkSourcesCalls),
    );

    const defendMsg = stateReadRefusal("defend", STATE, group);
    for (const token of [
      ...DEFEND_VERIFY_PERMISSIONS.stateBucket,
      ...DEFEND_VERIFY_PERMISSIONS.authorityBucket,
      ...DEFEND_VERIFY_PERMISSIONS.hubRole.actions,
      DEFEND_VERIFY_PERMISSIONS.hubRole.role,
      ...DEFEND_VERIFY_PERMISSIONS.runLogGroup,
    ]) {
      expect(defendMsg, token).toContain(token);
    }
  });
});
