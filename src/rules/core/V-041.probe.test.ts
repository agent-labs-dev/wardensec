import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import type { EvidenceRecord, Finding, Sev } from "../../model/index.js";
import { ACCOUNT, OTHER_ACCOUNT } from "../__fixtures__/estate.js";
import { keyArn, signingKeyRecord } from "../__fixtures__/privilege.js";
import { orgRecords } from "../__fixtures__/V-009.js";
import {
  ADMIN_ARN,
  doc,
  h,
  IAM_FULL_ARN,
  MFA_CONDITION,
  roleArn,
  S3_READ_ARN,
  statement,
  type Tree,
  WILDCARD_ADMIN_DOC,
} from "../__fixtures__/V-010.js";
import {
  accessKey,
  awsManagedPolicy,
  customerPolicy,
  eksCluster,
  instanceProfile,
  oidc,
  oidcProvider,
  reportRow,
  role,
  root,
  SIGNING_API,
  trust,
  user,
  v041Input,
} from "../__fixtures__/V-041.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { signingApiRefs } from "../iam/privilege.js";
import { type CheckCode, V041 } from "./V-041.js";

// Acceptance probe: a synthetic IAM cleanup's REMOVE table, shaped with the rule's own builders and run through the
// engine and calibration as a run runs them. Names, account ids, key ids, API ids and issuers are stand-ins (the
// fixture convention: nothing here names a real estate); each identity keeps its row's trust, grants, dates and account
// role, with ACCOUNT as the organisation management account and OTHER_ACCOUNT as a member. The severities are the
// design's arithmetic (with D9 and D12), asserted per identity, and the estate must produce nothing else: a row the
// rule misses, or a keep it reports, is a rule defect. The clock is the first daily run on which row 6's rotated keys
// are 45 full days old.

const MANAGEMENT = ACCOUNT;
const MEMBER = OTHER_ACCOUNT;
const PROBE_NOW = "2026-06-08T06:00:00Z";
const W1 = "eu-west-1";
const W2 = "eu-central-1";

// normalise/evidence.ts resourceEntry: a pattern is "wild:<keyed>", a literal "<keyed>"; h stands in for keyed.
const resource = (value: string): string => (/[*?]/.test(value) ? `wild:${h(value)}` : h(value));
const policyArn = (name: string, account = MANAGEMENT): string => `arn:aws:iam::${account}:policy/${name}`;
const only = (document: Tree): { document: Tree; isDefault: boolean }[] => [{ document, isDefault: true }];

interface Row {
  row: string;
  anchor: EvidenceRecord;
  check: CheckCode;
  severity: Sev;
  facts: Record<string, string | number | boolean>;
}

interface ProbeOpts {
  now?: string;
  // policy.assets.signing_apis carries the API row 1 can invoke.
  signingApiListed?: boolean;
  // allowlists.dormant_by_design carries the break-glass role.
  breakGlassListed?: boolean;
}

interface Probe {
  input: Partial<Input>;
  rows: Row[];
  // Identities the cleanup keeps: no finding may cite them.
  keep: EvidenceRecord[];
  breakGlass: EvidenceRecord;
  invokerLocal: EvidenceRecord;
  rotatedKeys: EvidenceRecord[];
}

function removeRows(opts: ProbeOpts = {}): Probe {
  // Row 1: a condition-free role in a member account that can invoke a listed signing API, used once, on the day it
  // was made. Its only principal is its own account's root, and who in the account would assume it is unread.
  const apiAccess = customerPolicy(
    "signing-api-access",
    only(doc(statement(["execute-api:Invoke"], { resources: [resource(`${SIGNING_API}/*/*/*`)] }))),
    { account: MEMBER, attachments: 3 },
  );
  const invokerLocal = role("signing-api-invoker-local", {
    account: MEMBER,
    trust: trust({ aws: [root(MEMBER)] }),
    attached: [policyArn("signing-api-access", MEMBER)],
    created: "2024-12-23T11:02:14.000Z",
    lastUsed: "2024-12-23T11:10:51.000Z",
  });
  // Keep: the same grant on the live IRSA-bound role, last used on 2026-06-05, and the issuer it trusts.
  const KEEP_ISSUER = "oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLEKEEP00000000000000000000000";
  const invokerProd = role("signing-api-invoker-prod", {
    account: MEMBER,
    trust: trust({ federated: [oidc(KEEP_ISSUER, "eks", MEMBER)] }),
    attached: [policyArn("signing-api-access", MEMBER)],
    created: "2024-12-23T11:02:14.000Z",
    lastUsed: "2026-06-05T17:00:00.000Z",
  });
  const keepIssuer = oidcProvider(KEEP_ISSUER, "eks", MEMBER);

  // Row 2: a console-wizard Glue role holding IAMFullAccess in the management account, never assumed in IAM's window.
  const glueSecrets = customerPolicy(
    "glue-pipeline-secrets",
    only(
      doc(
        statement(["secretsmanager:GetSecretValue"], {
          resources: [resource(`arn:aws:secretsmanager:${W2}:${MANAGEMENT}:secret:pipeline/*`)],
        }),
      ),
    ),
  );
  const glue = role("glue-service-default", {
    trust: trust({ service: ["glue.amazonaws.com"] }),
    attached: [
      IAM_FULL_ARN,
      S3_READ_ARN,
      "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole",
      policyArn("glue-pipeline-secrets"),
    ],
    created: "2021-11-10T00:00:00.000Z",
    lastUsed: null,
  });

  // Row 3: a member-account user whose keys were rotated away, still holding Sign and PutKeyPolicy on a secp256k1
  // signing key whose policy delegates to the account.
  const TRANSFER_KEY = "5e5e5e5e-0005-4005-8005-000000000005";
  const transferKey = signingKeyRecord(TRANSFER_KEY, { account: MEMBER, region: W2 });
  const transferSigning = customerPolicy(
    "transfer-signing",
    only(
      doc(
        statement(
          ["kms:CreateAlias", "kms:GetPublicKey", "kms:PutKeyPolicy", "kms:Sign", "kms:TagResource", "kms:Verify"],
          { resources: [resource(keyArn(TRANSFER_KEY, MEMBER, W2))] },
        ),
        statement(["iam:CreateServiceLinkedRole", "kms:CreateKey"]),
      ),
    ),
    { account: MEMBER },
  );
  const transferSigner = user("transfer-signer", {
    account: MEMBER,
    attached: [policyArn("transfer-signing", MEMBER)],
    created: "2024-01-24T00:00:00.000Z",
  });
  const transferSignerRow = reportRow("transfer-signer", { account: MEMBER, created: "2024-01-24T00:00:00.000Z" });

  // Row 4: two credential-less management-account users. One signs with every key of a region (a pattern resource the
  // classifier takes to reach every signing key the account's grants reach); the other with another region's keys and
  // one named fleet key.
  const APP_KEY = "8e8e8e8e-0008-4008-8008-000000000008";
  const FLEET_KEY = "8f8f8f8f-0008-4008-8008-000000000009";
  const appKey = signingKeyRecord(APP_KEY, { account: MANAGEMENT, region: W2 });
  const fleetKey = signingKeyRecord(FLEET_KEY, { account: MANAGEMENT, region: W2 });
  const keyManager = customerPolicy(
    "key-manager",
    only(
      doc(
        statement(["kms:CreateAlias", "kms:GetPublicKey", "kms:Sign", "kms:Verify"], {
          resources: [resource(`arn:aws:kms:${W2}:${MANAGEMENT}:key/*`)],
        }),
        statement(["kms:CreateKey"]),
      ),
    ),
  );
  const keyManagerDev = customerPolicy(
    "key-manager-dev",
    only(
      doc(
        statement(["kms:Sign"], {
          resources: [resource(`arn:aws:kms:${W1}:${MANAGEMENT}:key/*`), resource(keyArn(FLEET_KEY, MANAGEMENT, W2))],
        }),
      ),
    ),
  );
  const appSignerProd = user("app-signer-prod", {
    attached: [policyArn("key-manager")],
    created: "2023-08-03T00:00:00.000Z",
  });
  const appSignerDev = user("app-signer-dev", {
    attached: [policyArn("key-manager-dev")],
    created: "2023-08-03T00:00:00.000Z",
  });

  // Row 5: a credential-less deploy user whose attached policy has a narrow default and a parked v1 granting * on *.
  const deployScript = customerPolicy("deploy-script", [
    { document: WILDCARD_ADMIN_DOC, isDefault: false },
    {
      document: doc(
        statement(["s3:GetBucketPolicy", "s3:GetObject", "s3:ListBucket", "s3:PutBucketPolicy", "s3:PutObject"], {
          resources: [resource("arn:aws:s3:::example-deploy-state"), resource("arn:aws:s3:::example-deploy-state/*")],
        }),
        statement(["ssm:GetParameter", "ssm:PutParameter"], {
          resources: [resource(`arn:aws:ssm:${W2}:${MANAGEMENT}:parameter/deploy/*`)],
        }),
        statement(["ecr:CompleteLayerUpload", "ecr:PutImage", "ecr:UploadLayerPart"], {
          resources: [resource(`arn:aws:ecr:${W2}:${MANAGEMENT}:repository/deploy-asset`)],
        }),
      ),
      isDefault: true,
    },
  ]);
  const deployUser = user("deploy-script", {
    attached: [policyArn("deploy-script")],
    created: "2024-08-09T00:00:00.000Z",
  });

  // Row 6: two management-account users, each with one Active key created on 2026-04-23 that nothing has used,
  // holding SendMessage on one queue.
  const sendEvents = doc(
    statement(["sqs:SendMessage"], { resources: [resource(`arn:aws:sqs:${W2}:${MANAGEMENT}:app-events`)] }),
  );
  const rotated = (name: string, keyId: string) => ({
    user: user(name, { inline: [sendEvents], created: "2023-04-20T00:00:00.000Z" }),
    key: accessKey(keyId, name, { status: "Active", created: "2026-04-23T09:00:00.000Z", lastUsed: null }),
    row: reportRow(name, { created: "2023-04-20T00:00:00.000Z", keys: [{ active: true }] }),
  });
  const uploadsWriter = rotated("uploads-writer-prod", "AKIAV041ROW06KEY0001");
  const eventsWriter = rotated("events-writer", "AKIAV041ROW06KEY0002");

  // Row 7: two proxy roles for RDS proxies that do not exist, one never used and one last used long
  // ago; each reads one database secret, and RDS is a consumer class Warden does not read.
  const proxyRole = (name: string, secret: string, created: string, lastUsed: string | null): EvidenceRecord =>
    role(name, {
      trust: trust({ service: ["rds.amazonaws.com"] }),
      inline: [
        doc(
          statement(["secretsmanager:GetSecretValue"], {
            resources: [resource(`arn:aws:secretsmanager:${W2}:${MANAGEMENT}:secret:${secret}`)],
          }),
          statement(["kms:Decrypt"], {
            condition: [
              { op: "StringEquals", key: "kms:ViaService", values: [h(`secretsmanager.${W2}.amazonaws.com`)] },
            ],
          }),
        ),
      ],
      created,
      lastUsed,
    });
  const proxyNever = proxyRole(
    "db-proxy-never",
    "rds-db-credentials/example/root-AbCdEf",
    "2025-04-30T18:34:21.000Z",
    null,
  );
  const proxyStale = proxyRole(
    "db-proxy-stale",
    "example-app-db-credentials-GhIjKl",
    "2024-10-11T12:20:29.000Z",
    "2024-10-11T12:31:00.000Z",
  );

  // Row 8: the IRSA issuer of a live cluster that uses Pod Identity only; no role in the account trusts it.
  const PODID_ISSUER = "oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLEPODIDENTITY0000000000000000";
  const podIdIssuer = oidcProvider(PODID_ISSUER, "eks");
  const podIdCluster = eksCluster("pod-identity-cluster", "pod-identity-cluster-role", PODID_ISSUER);
  const podIdClusterRole = role("pod-identity-cluster-role", {
    trust: trust({ service: ["eks.amazonaws.com"] }),
    attached: ["arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"],
    created: "2026-05-04T20:57:09.000Z",
    lastUsed: "2026-06-08T05:00:00.000Z",
  });

  // Row 9: member-account instance profiles emptied when their role was removed.
  const emptied = Array.from({ length: 4 }, (_, i) => instanceProfile(`legacy-node-profile-${i + 1}`, [], MEMBER));

  // A service-linked role idle for over a year in the management account: LOW on its own check, and nothing else.
  const serviceLinked = role("service-linked-rds", {
    trust: trust({ service: ["rds.amazonaws.com"] }),
    roleClass: "service_linked",
    attached: ["arn:aws:iam::aws:policy/aws-service-role/AmazonRDSServiceRolePolicy"],
    created: "2021-11-02T00:00:00.000Z",
    lastUsed: "2025-03-18T00:00:00.000Z",
  });

  // The break-glass role the review proposes: AdministratorAccess in a member account, trusted by one named
  // management-account role under MFA, never used, on a dormant_by_design entry reviewed two days before the clock.
  const breakGlass = role("break-glass-admin", {
    account: MEMBER,
    trust: trust({
      aws: [{ h: h(roleArn("security-break-glass", MANAGEMENT)), account: MANAGEMENT, kind: "role" }],
      condition: MFA_CONDITION,
    }),
    attached: [ADMIN_ARN],
    created: "2026-01-23T00:00:00.000Z",
    lastUsed: null,
  });

  const input: Partial<Input> = {
    clock: { now: opts.now ?? PROBE_NOW },
    evidence: [
      ...orgRecords(),
      apiAccess,
      invokerLocal,
      invokerProd,
      keepIssuer,
      glueSecrets,
      glue,
      transferKey,
      transferSigning,
      transferSigner,
      transferSignerRow,
      appKey,
      fleetKey,
      keyManager,
      keyManagerDev,
      appSignerProd,
      reportRow("app-signer-prod", { created: "2023-08-03T00:00:00.000Z" }),
      appSignerDev,
      reportRow("app-signer-dev", { created: "2023-08-03T00:00:00.000Z" }),
      deployScript,
      deployUser,
      reportRow("deploy-script", { created: "2024-08-09T00:00:00.000Z" }),
      uploadsWriter.user,
      uploadsWriter.key,
      uploadsWriter.row,
      eventsWriter.user,
      eventsWriter.key,
      eventsWriter.row,
      proxyNever,
      proxyStale,
      podIdIssuer,
      podIdCluster,
      podIdClusterRole,
      ...emptied,
      serviceLinked,
      breakGlass,
      awsManagedPolicy(ADMIN_ARN, only(WILDCARD_ADMIN_DOC)),
    ],
    policy: {
      signing_apis_h: opts.signingApiListed === false ? [] : signingApiRefs([SIGNING_API], resource),
      dormant_by_design_h:
        opts.breakGlassListed === false
          ? []
          : [
              {
                h: h(roleArn("break-glass-admin", MEMBER)),
                kind: "break_glass",
                reviewed: "2026-06-06",
                expires: "2026-09-03",
              },
            ],
    },
  };

  const keyRow6 = { key_status: "active", key_use_state: "never", privilege: "scoped", org_role: "management" };
  const rows: Row[] = [
    {
      row: "1",
      anchor: invokerLocal,
      check: "role_idle_consumer_unknown",
      severity: "high",
      facts: { privilege: "funds", org_role: "member", use_state: "idle", consumer_gap: "account_consumers_unread" },
    },
    {
      // Only Glue can assume it, and Glue has not in the tracking window: its own check, LOW raised to HIGH by the
      // admin grant and the management account rather than CRITICAL as "consumer status unknown".
      row: "2",
      anchor: glue,
      check: "role_service_trust_idle",
      severity: "high",
      facts: {
        privilege: "admin",
        org_role: "management",
        use_state: "none_in_tracking_window",
        consumer_gap: "service_consumers_unread",
        trust_services_only: true,
      },
    },
    {
      // An idle user without credentials at the funds tier is HIGH in a member account.
      row: "3",
      anchor: transferSigner,
      check: "user_no_credentials_idle",
      severity: "high",
      facts: { privilege: "funds", org_role: "member", keys_active: 0 },
    },
    {
      row: "4 (region keys)",
      anchor: appSignerProd,
      check: "user_no_credentials_idle",
      severity: "high",
      facts: { privilege: "funds", org_role: "management" },
    },
    {
      row: "4 (fleet key)",
      anchor: appSignerDev,
      check: "user_no_credentials_idle",
      severity: "high",
      facts: { privilege: "funds", org_role: "management" },
    },
    {
      row: "5 (parked version)",
      anchor: deployScript,
      check: "policy_version_broader_than_default",
      severity: "high",
      facts: { broadest_tier: "admin", default_tier: "scoped", attached: true, org_role: "management" },
    },
    {
      row: "5 (user)",
      anchor: deployUser,
      check: "user_no_credentials_idle",
      severity: "low",
      facts: { privilege: "scoped", org_role: "management" },
    },
    {
      row: "6 (first key)",
      anchor: uploadsWriter.key,
      check: "user_access_key_idle",
      severity: "high",
      facts: keyRow6,
    },
    {
      row: "6 (second key)",
      anchor: eventsWriter.key,
      check: "user_access_key_idle",
      severity: "high",
      facts: keyRow6,
    },
    {
      // Only RDS can assume the proxy roles: LOW on the service-trust check rather than MEDIUM as unknown. Both sit at
      // the check's floor in one account, so they report as that account's one aggregate, anchored on the first by eid.
      row: "7 (never used, and last used long ago)",
      anchor: proxyNever.eid < proxyStale.eid ? proxyNever : proxyStale,
      check: "role_service_trust_idle",
      severity: "low",
      facts: {
        identities: 2,
        consumer_gap: "service_consumers_unread",
        trust_services_only: true,
      },
    },
    {
      row: "8",
      anchor: podIdIssuer,
      check: "provider_untrusted",
      severity: "medium",
      facts: { provider_kind: "oidc_eks", trusting_roles: 0, absence_of: "iam.role" },
    },
    ...emptied.map(
      (anchor, i): Row => ({
        row: `9 (profile ${i + 1})`,
        anchor,
        check: "instance_profile_empty",
        severity: "low",
        facts: { roles_held: 0, org_role: "member" },
      }),
    ),
    {
      row: "service-linked",
      anchor: serviceLinked,
      check: "service_linked_role_idle",
      severity: "low",
      facts: { role_class: "service_linked", org_role: "management" },
    },
    {
      row: "break-glass",
      anchor: breakGlass,
      check: "role_management_access_idle",
      severity: "low",
      facts: {
        privilege: "admin",
        org_role: "member",
        dormant_by_design: true,
        dormant_by_design_kind: "break_glass",
        floor_without_allowlist: "medium",
      },
    },
  ];
  return {
    input,
    rows,
    keep: [invokerProd, keepIssuer, podIdClusterRole],
    breakGlass,
    invokerLocal,
    rotatedKeys: [uploadsWriter.key, eventsWriter.key],
  };
}

// The engine's output calibrated as the pipeline calibrates it: severities below are what a reader sees.
function detect(input: Partial<Input>): Finding[] {
  const ctx = buildRuleCtx(RuleCtxInput.parse(v041Input(input)));
  const out = runEngine([V041], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return calibrateAll(out.findings, new Map(), ctx.run.packs).findings;
}

const anchoredOn = (findings: readonly Finding[], record: EvidenceRecord): Finding[] =>
  findings.filter((f) => f.evidence[0]?.ref === record.eid);

describe("V-041 acceptance probe: an IAM cleanup's REMOVE rows", () => {
  it("reports each probed row once, at the severity the design gives, and nothing about what the cleanup keeps", () => {
    const probe = removeRows();
    const findings = detect(probe.input);
    const key = (ref: string | undefined, check: unknown): string => `${ref}|${String(check)}`;
    expect(findings.map((f) => key(f.evidence[0]?.ref, f.facts.check)).sort()).toEqual(
      probe.rows.map((r) => key(r.anchor.eid, r.check)).sort(),
    );
    for (const r of probe.rows) {
      const [f] = anchoredOn(findings, r.anchor).filter((x) => x.facts.check === r.check);
      expect(f?.severity.assigned, `row ${r.row}`).toBe(r.severity);
      expect(f?.facts, `row ${r.row}`).toMatchObject(r.facts);
      expect(f === undefined ? undefined : V041.fingerprint(f), `row ${r.row}`).toBe(f?.fingerprint);
    }
    for (const k of probe.keep) {
      expect(
        findings.filter((f) => f.evidence.some((e) => e.ref === k.eid)),
        k.kind,
      ).toEqual([]);
    }
  });

  it("a service-linked role is LOW from its floor, in the management account and with nothing raised", () => {
    const probe = removeRows();
    const row = probe.rows.find((r) => r.row === "service-linked");
    const fs = row === undefined ? [] : anchoredOn(detect(probe.input), row.anchor);
    expect(fs.map((f) => [f.facts.check, f.severity.floor, f.severity.assigned])).toEqual([
      ["service_linked_role_idle", "low", "low"],
    ]);
  });

  it("the break-glass entry lowers its role by exactly one, and removing the entry restores MEDIUM", () => {
    const listed = removeRows();
    const unlisted = removeRows({ breakGlassListed: false });
    const [lowered] = anchoredOn(detect(listed.input), listed.breakGlass);
    const [plain] = anchoredOn(detect(unlisted.input), unlisted.breakGlass);
    expect([lowered?.facts.check, lowered?.severity.assigned]).toEqual(["role_management_access_idle", "low"]);
    expect([plain?.facts.check, plain?.severity.assigned, plain?.facts.dormant_by_design]).toEqual([
      "role_management_access_idle",
      "medium",
      undefined,
    ]);
  });

  it("row 1 ranks funds only through the configured signing API: without the entry it reads MEDIUM", () => {
    const probe = removeRows({ signingApiListed: false });
    const [f] = anchoredOn(detect(probe.input), probe.invokerLocal);
    expect([f?.facts.check, f?.facts.privilege, f?.severity.assigned]).toEqual([
      "role_idle_consumer_unknown",
      "scoped",
      "medium",
    ]);
  });

  it("row 6's rotated keys are not idle until their 45th day", () => {
    const early = removeRows({ now: "2026-06-06T06:00:00Z" });
    const findings = detect(early.input);
    for (const k of early.rotatedKeys) expect(anchoredOn(findings, k)).toEqual([]);
  });
});
