// V-009 scenario builders: iam.role trust documents, OIDC providers, EKS clusters, Pod Identity associations,
// Organizations accounts and trust-family events, shaped as normalise/kinds.ts (normalisePolicyDocument for the
// trust structure) and normalise/events.ts emit them. Nothing here names a real estate; ids are example-shaped.
import type { z } from "zod";
import type {
  ChangeRecord,
  EventRecord,
  EventRequest,
  EvidenceRecord,
  JsonValue,
  KeyedHash,
  Sev,
} from "../../model/index.js";
import { eidFor, sevRank, sha256Hex } from "../../model/index.js";
import { CHECKS, type CheckCode, V009 } from "../core/V-009.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  type EventOpts,
  event,
  healthyReceipts,
  NOW,
  nextHandle,
  OTHER_ACCOUNT,
  REGION,
  RUN_ID,
  receipt,
} from "./estate.js";

export type RuleFixtureInput = z.input<typeof RuleFixture>;

// Accounts outside the fixture organisation (ACCOUNT and OTHER_ACCOUNT are its members).
export const EXTERNAL_ACCOUNT = "999988887777";
export const EXTERNAL_ACCOUNT2 = "444455556666";
// Keyed hashes the OIDC join runs on: iam.oidc_provider.Url_h == eks.cluster.identity.oidc.issuer_h.
export const ISSUER_H: KeyedHash = "77777777777777777777777777777777";
export const ISSUER_H2: KeyedHash = "88888888888888888888888888888888";
export const IRSA_ISSUER = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE";
export const KNOWN_EXPIRES = "2026-12-01";
export const LAPSED_EXPIRES = "2026-09-01";

// A stand-in for the keyed hash: deterministic, 32 hex, never reversible in the fixture either.
export function h32(seed: string): KeyedHash {
  return sha256Hex(seed).slice(0, 32);
}

// ---- trust documents ---------------------------------------------------------------------------------------

export type PrincipalKind = "root" | "role" | "user" | "assumed_role" | "account" | "id" | "other";
export interface AwsPrincipal {
  h: KeyedHash;
  account: string | null;
  kind: PrincipalKind;
}
export interface FederatedPrincipal {
  h: KeyedHash;
  kind: "oidc" | "saml" | "service" | "web_identity" | "other";
  // keyed(provider host): normalise/evidence.ts emits it for OIDC providers and the fixed web-identity hosts.
  host_h?: KeyedHash;
  service?: string;
}
export interface Condition {
  op: string;
  key: string;
  values: (string | number | boolean)[];
  // keyed(key host) for a host-prefixed key ("<issuer>:sub").
  key_prefix_h?: KeyedHash;
  // "repo" beside a GitHub subject whose every value spells out the repository.
  sub_scope?: string;
}
export interface Statement {
  effect?: "Allow" | "Deny";
  action?: string[];
  any?: boolean;
  aws?: AwsPrincipal[];
  service?: string[];
  federated?: FederatedPrincipal[];
  condition?: Condition[];
}

export const accountRoot = (account: string): AwsPrincipal => ({
  h: h32(`arn:aws:iam::${account}:root`),
  account,
  kind: "root",
});
export const accountRole = (account: string, name: string): AwsPrincipal => ({
  h: h32(`arn:aws:iam::${account}:role/${name}`),
  account,
  kind: "role",
});
// What IAM leaves in a trust document once the named principal is deleted.
export const bareId = (id = "AROAEXAMPLEDELETED0001"): AwsPrincipal => ({ h: h32(id), account: null, kind: "id" });
export const oidcFederated = (issuer = IRSA_ISSUER, account = ACCOUNT): FederatedPrincipal => ({
  h: h32(`arn:aws:iam::${account}:oidc-provider/${issuer}`),
  kind: "oidc",
  host_h: h32(issuer),
});
export const COGNITO_HOST = "cognito-identity.amazonaws.com";
export const cognitoFederated = (): FederatedPrincipal => ({
  h: h32(COGNITO_HOST),
  kind: "web_identity",
  service: COGNITO_HOST,
  host_h: h32(COGNITO_HOST),
});
// The normaliser's shape for an OIDC provider whose host it could not key (a document dropped mid-way).
export const oidcFederatedHostless = (issuer = IRSA_ISSUER, account = ACCOUNT): FederatedPrincipal => ({
  h: h32(`arn:aws:iam::${account}:oidc-provider/${issuer}`),
  kind: "oidc",
});

export const externalIdCondition = (): Condition => ({
  op: "StringEquals",
  key: "sts:ExternalId",
  values: [h32("external-id")],
});
export const subCondition = (values: string[], op = "StringEquals", issuer = IRSA_ISSUER): Condition => ({
  op,
  key: `${issuer}:sub`,
  values,
  key_prefix_h: h32(issuer),
});
export const audCondition = (issuer = IRSA_ISSUER, op = "StringEquals"): Condition => ({
  op,
  key: `${issuer}:aud`,
  values: [h32("sts.amazonaws.com")],
  key_prefix_h: h32(issuer),
});
export const cognitoAud = (op = "StringEquals"): Condition => ({
  op,
  key: `${COGNITO_HOST}:aud`,
  values: [h32("us-east-1:11111111-2222-3333-4444-555555555555")],
  key_prefix_h: h32(COGNITO_HOST),
});
export const cognitoAmr = (): Condition => ({
  op: "ForAnyValue:StringLike",
  key: `${COGNITO_HOST}:amr`,
  values: [h32("authenticated")],
  key_prefix_h: h32(COGNITO_HOST),
});
export const exactSub = (): Condition => subCondition([h32("system:serviceaccount:apps:api")]);
// StringLike on system:serviceaccount:*:* survives as a "wild:<h>" marker (normalise/evidence.ts resourceEntry).
export const wildcardSub = (): Condition => subCondition([`wild:${h32("system:serviceaccount:*:*")}`], "StringLike");
export const requestTagConditions = (): Condition[] => [
  { op: "StringEquals", key: "aws:RequestTag/kubernetes-namespace", values: [h32("apps")] },
  { op: "StringEquals", key: "aws:RequestTag/kubernetes-service-account", values: [h32("api")] },
];
export const sourceAccountCondition = (account = ACCOUNT): Condition => ({
  op: "StringEquals",
  key: "aws:SourceAccount",
  values: [h32(account)],
});

export const POD_IDENTITY_ACTIONS = ["sts:AssumeRole", "sts:TagSession"];
export const WEB_IDENTITY_ACTIONS = ["sts:AssumeRoleWithWebIdentity"];

function statementTree(s: Statement): JsonValue {
  const principal: Record<string, JsonValue> = {};
  if (s.any === true) principal.Any = true;
  if (s.aws !== undefined && s.aws.length > 0) {
    principal.AWS = s.aws.map((p) => ({ h: p.h, account: p.account, kind: p.kind }));
  }
  if (s.service !== undefined && s.service.length > 0) principal.Service = [...s.service].sort();
  if (s.federated !== undefined && s.federated.length > 0) {
    principal.Federated = s.federated.map((f) => ({
      h: f.h,
      kind: f.kind,
      ...(f.host_h === undefined ? {} : { host_h: f.host_h }),
      ...(f.service === undefined ? {} : { service: f.service }),
    }));
  }
  const out: Record<string, JsonValue> = {
    Effect: s.effect ?? "Allow",
    Action: [...(s.action ?? ["sts:AssumeRole"])].sort(),
  };
  if (Object.keys(principal).length > 0) out.Principal = principal;
  if (s.condition !== undefined && s.condition.length > 0) {
    out.Condition = [...s.condition]
      .sort((a, b) => (a.op === b.op ? (a.key < b.key ? -1 : a.key > b.key ? 1 : 0) : a.op < b.op ? -1 : 1))
      .map((c) => ({
        op: c.op,
        key: c.key,
        values: [...c.values].sort(),
        ...(c.key_prefix_h === undefined ? {} : { key_prefix_h: c.key_prefix_h }),
        ...(c.sub_scope === undefined ? {} : { sub_scope: c.sub_scope }),
      }));
  }
  return out;
}

// The trusted structure normalisePolicyDocument leaves under material.AssumeRolePolicyDocument.
export function trustDocument(statements: readonly Statement[]): Record<string, JsonValue> {
  return { Version: "2012-10-17", Statement: statements.map(statementTree) };
}

// ---- records -----------------------------------------------------------------------------------------------

interface RecordOpts {
  account?: string;
  region?: string;
  untrusted?: Record<string, string>;
}

function record(
  kind: EvidenceRecord["kind"],
  stableId: string,
  api: string,
  type: string,
  material: Record<string, JsonValue>,
  opts: RecordOpts & { volatile?: Record<string, JsonValue>; assetClass?: EvidenceRecord["asset_class"] },
): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? REGION;
  return {
    eid: eidFor(kind, account, region, stableId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${stableId}`),
    kind,
    source: { api, account, region, page: 1, response_sha256: sha256Hex(`page|${stableId}`), request: {} },
    resource: { type, stable_id_h: h32(stableId), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: opts.volatile ?? {},
    untrusted: opts.untrusted ?? {},
    fingerprints: {},
    asset_class: opts.assetClass ?? "identity",
    collector_run_id: RUN_ID,
  };
}

// An iam.role as GetAccountAuthorizationDetails → kinds.ts leaves it: the trust document is the only structure
// V-009 reads; the name, path and tags exist only as side-table handles.
export function roleRecord(stableId: string, statements: readonly Statement[], opts: RecordOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const material: Record<string, JsonValue> = {
    Arn_h: h32(`arn:aws:iam::${account}:role/${stableId}`),
    CreateDate: "2025-01-01T00:00:00.000Z",
    MaxSessionDuration: 3600,
    AssumeRolePolicyDocument: trustDocument(statements),
    AttachedManagedPolicies: [],
    RolePolicyList: [],
    InstanceProfileList: [],
  };
  return record("iam.role", stableId, "iam:GetAccountAuthorizationDetails", "AWS::IAM::Role", material, {
    account,
    region: "global",
    volatile: { RoleLastUsed: { LastUsedDate: "2026-09-07T00:00:00.000Z", Region: REGION } },
    untrusted: {
      "material.RoleName": "STR#0101",
      "material.Path": "STR#0102",
      "material.Tags[0].Key": "STR#0103",
      "material.Tags[0].Value": "STR#0104",
      ...opts.untrusted,
    },
  });
}

export function oidcProviderRecord(
  stableId: string,
  urlH: KeyedHash,
  opts: RecordOpts & { clientIds?: number; urlKind?: "eks" | "other" } = {},
): EvidenceRecord {
  // One registered audience is what EKS creates; a second is what makes a `:sub`-only trust decidable only by
  // an `:aud` condition (V-009 web_identity_unbound).
  const clientIds = opts.clientIds ?? 1;
  const material: Record<string, JsonValue> = {
    Url_h: urlH,
    UrlKind: opts.urlKind ?? "eks",
    ClientIDList_h: Array.from({ length: clientIds }, (_, i) => h32(i === 0 ? "sts.amazonaws.com" : `aud-${i}`)),
    ThumbprintList_h: [h32("thumbprint")],
    CreateDate: "2025-02-01T00:00:00.000Z",
  };
  return record("iam.oidc_provider", stableId, "iam:GetOpenIDConnectProvider", "AWS::IAM::OIDCProvider", material, {
    ...opts,
    region: "global",
    untrusted: { "material.Tags[0].Key": "STR#0201", "material.Tags[0].Value": "STR#0202", ...opts.untrusted },
  });
}

export function clusterRecord(stableId: string, issuerH: KeyedHash | null, opts: RecordOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const material: Record<string, JsonValue> = {
    arn_h: h32(`arn:aws:eks:${opts.region ?? REGION}:${account}:cluster/${stableId}`),
    version: "1.33",
    status: "ACTIVE",
    resourcesVpcConfig: { endpointPublicAccess: false, endpointPrivateAccess: true },
    ...(issuerH === null ? {} : { identity: { oidc: { issuer_h: issuerH } } }),
  };
  return record("eks.cluster", stableId, "eks:DescribeCluster", "AWS::EKS::Cluster", material, {
    ...opts,
    assetClass: "none",
    untrusted: { "material.name": "STR#0301", ...opts.untrusted },
  });
}

const K8S_RESERVED = /^(default|kube-system|kube-public|kube-node-lease)$/;

export interface PodIdentitySpec {
  roleH?: KeyedHash;
  namespace?: string;
  serviceAccount?: string;
}

// eks.pod_identity_assoc: a reserved namespace or service-account name stays literal (kinds.ts K8S_RESERVED_NS),
// anything else becomes <field>_h plus a side-table handle.
export function podIdentityRecord(stableId: string, spec: PodIdentitySpec = {}, opts: RecordOpts = {}): EvidenceRecord {
  const namespace = spec.namespace ?? "apps";
  const serviceAccount = spec.serviceAccount ?? "worker";
  const untrusted: Record<string, string> = { ...opts.untrusted };
  const material: Record<string, JsonValue> = {
    roleArn_h: spec.roleH ?? h32(`arn:aws:iam::${opts.account ?? ACCOUNT}:role/${stableId}`),
    clusterName_h: h32("cluster/a"),
    createdAt: "2026-03-01T00:00:00.000Z",
    modifiedAt: "2026-08-15T00:00:00.000Z",
  };
  if (K8S_RESERVED.test(namespace)) material.namespace = namespace;
  else {
    material.namespace_h = h32(namespace);
    untrusted["material.namespace"] = "STR#0401";
  }
  if (K8S_RESERVED.test(serviceAccount)) material.serviceAccount = serviceAccount;
  else {
    material.serviceAccount_h = h32(serviceAccount);
    untrusted["material.serviceAccount"] = "STR#0402";
  }
  return record(
    "eks.pod_identity_assoc",
    stableId,
    "eks:DescribePodIdentityAssociation",
    "AWS::EKS::PodIdentityAssociation",
    material,
    { ...opts, untrusted },
  );
}

export function orgAccountRecord(id: string, status = "ACTIVE"): EvidenceRecord {
  const material: Record<string, JsonValue> = {
    Id: id,
    Status: status,
    JoinedMethod: "CREATED",
    JoinedTimestamp: "2024-01-01T00:00:00.000Z",
  };
  return record("orgs.account", id, "organizations:ListAccounts", "AWS::Organizations::Account", material, {
    account: ACCOUNT,
    region: "global",
    assetClass: "none",
    untrusted: { "material.Name": "STR#0501", "material.Email": "STR#0502" },
  });
}

export function orgOrganizationRecord(master = ACCOUNT): EvidenceRecord {
  const material: Record<string, JsonValue> = { Id_h: h32("o-example"), MasterAccountId: master, FeatureSet: "ALL" };
  return record(
    "orgs.organization",
    "o-example",
    "organizations:DescribeOrganization",
    "AWS::Organizations::Organization",
    material,
    { account: ACCOUNT, region: "global", assetClass: "none" },
  );
}

export function changeOf(rec: EvidenceRecord, kind: ChangeRecord["kind"]): ChangeRecord {
  return {
    eid: rec.eid,
    kind,
    changed_paths:
      kind === "CHANGED"
        ? [{ path: "material.roleArn_h", from_hash: sha256Hex("before"), to_hash: sha256Hex("after") }]
        : [],
  };
}

// ---- events ------------------------------------------------------------------------------------------------

export type TrustEventName =
  | "UpdateAssumeRolePolicy"
  | "CreateOpenIDConnectProvider"
  | "AddClientIDToOpenIDConnectProvider"
  | "CreateSAMLProvider"
  | "CreatePodIdentityAssociation";

export interface TrustEventOpts extends EventOpts {
  request?: EventRequest;
}

export function trustEvent(name: TrustEventName, opts: TrustEventOpts = {}): EventRecord {
  const { request, ...rest } = opts;
  const source = name === "CreatePodIdentityAssociation" ? "eks.amazonaws.com" : "iam.amazonaws.com";
  return { ...event({ ...rest, name, source: rest.source ?? source }), request: request ?? {} };
}

export function updateTrustEvent(opts: TrustEventOpts & { principalAny?: boolean } = {}): EventRecord {
  const { principalAny, ...rest } = opts;
  return trustEvent("UpdateAssumeRolePolicy", {
    ...rest,
    request: {
      roleName: "user-41",
      "policyDocument.sha256": sha256Hex("trust-document"),
      "policyDocument.principal_any": principalAny ?? false,
      ...rest.request,
    },
  });
}

// ---- estates -----------------------------------------------------------------------------------------------

export function orgRecords(): EvidenceRecord[] {
  return [orgOrganizationRecord(ACCOUNT), orgAccountRecord(ACCOUNT), orgAccountRecord(OTHER_ACCOUNT)];
}

// Every clause firing once: ten findings.
// The estate's records of these kinds only, no events: what the checks that read a failed collector would have judged
// (the rule's other checks judge their own reads, so an empty fixture carries nothing they would flag).
function readBy(kinds: readonly string[]): Pick<RuleCtxInput, "evidence" | "changes"> {
  const estate = v009Estate();
  return {
    evidence: (estate.evidence ?? []).filter((e) => kinds.includes(e.kind)),
    changes: estate.changes ?? [],
  };
}

export function v009Estate(): Pick<RuleCtxInput, "evidence" | "events" | "changes"> {
  const added = podIdentityRecord("a-added", { namespace: "apps", serviceAccount: "worker" });
  return {
    evidence: [
      ...orgRecords(),
      roleRecord("vendor-access", [{ aws: [accountRoot(EXTERNAL_ACCOUNT)] }]),
      roleRecord("open-trust", [{ any: true }]),
      roleRecord("stale-trust", [{ aws: [bareId(), accountRole(OTHER_ACCOUNT, "ci")] }]),
      roleRecord("irsa-wild", [
        { action: WEB_IDENTITY_ACTIONS, federated: [oidcFederated()], condition: [wildcardSub(), audCondition()] },
      ]),
      roleRecord("irsa-noaud", [
        { action: WEB_IDENTITY_ACTIONS, federated: [oidcFederated()], condition: [exactSub()] },
      ]),
      roleRecord("pod-identity-open", [{ action: POD_IDENTITY_ACTIONS, service: ["pods.eks.amazonaws.com"] }]),
      oidcProviderRecord("oidc-provider/dangling", ISSUER_H2),
      clusterRecord("cluster/a", ISSUER_H),
      podIdentityRecord("a-default", { namespace: "apps", serviceAccount: "default" }),
      added,
    ],
    changes: [changeOf(added, "NEW")],
    events: [updateTrustEvent({ principalAny: true })],
  };
}

// Nothing to report: in-org trust under ExternalId, bound IRSA, conditioned Pod Identity trust, a provider that
// matches a live cluster, a named service account, an unchanged association, a denied trust write.
export function v009CleanEstate(): Pick<RuleCtxInput, "evidence" | "events" | "changes"> {
  return {
    evidence: [
      ...orgRecords(),
      roleRecord("ci-cross-account", [{ aws: [accountRole(OTHER_ACCOUNT, "ci")], condition: [externalIdCondition()] }]),
      roleRecord("irsa-bound", [
        { action: WEB_IDENTITY_ACTIONS, federated: [oidcFederated()], condition: [exactSub(), audCondition()] },
      ]),
      roleRecord("cognito-bound", [
        { action: WEB_IDENTITY_ACTIONS, federated: [cognitoFederated()], condition: [cognitoAud(), cognitoAmr()] },
      ]),
      roleRecord("pod-identity-tagged", [
        { action: POD_IDENTITY_ACTIONS, service: ["pods.eks.amazonaws.com"], condition: requestTagConditions() },
      ]),
      roleRecord("deny-only", [{ effect: "Deny", any: true }]),
      oidcProviderRecord("oidc-provider/live", ISSUER_H),
      clusterRecord("cluster/a", ISSUER_H),
      podIdentityRecord("a-worker", { namespace: "apps", serviceAccount: "worker" }),
    ],
    changes: [],
    events: [updateTrustEvent({ principalAny: true, error_code: "AccessDenied" })],
  };
}

const FOREIGN_ISSUER = "oidc.eks.us-west-2.amazonaws.com/id/FOREIGN0000000000000000000000000";

// Presence is not restriction: a negated subject and an IfExists audience bind nothing; another provider's keys
// bind nothing here; a fixed web-identity host without its audience is open to every identity pool.
export function v009WebIdentityEstate(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      ...orgRecords(),
      roleRecord("irsa-vacuous", [
        {
          action: WEB_IDENTITY_ACTIONS,
          federated: [oidcFederated()],
          condition: [
            subCondition([h32("system:serviceaccount:apps:api")], "StringNotEquals"),
            audCondition(IRSA_ISSUER, "StringEqualsIfExists"),
          ],
        },
      ]),
      roleRecord("irsa-other-host", [
        {
          action: WEB_IDENTITY_ACTIONS,
          federated: [oidcFederated()],
          condition: [
            subCondition([h32("system:serviceaccount:apps:api")], "StringEquals", FOREIGN_ISSUER),
            audCondition(FOREIGN_ISSUER),
          ],
        },
      ]),
      roleRecord("cognito-open", [{ action: WEB_IDENTITY_ACTIONS, federated: [cognitoFederated()] }]),
    ],
  };
}

const GITHUB_ISSUER = "token.actions.githubusercontent.com";

// Two build roles whose subject ends in a wildcard: one spells out its repository, the other only its owner.
export function v009RepositoryEstate(): Pick<RuleCtxInput, "evidence"> {
  const ci = (id: string, subject: string, scope: Pick<Condition, "sub_scope">): EvidenceRecord =>
    roleRecord(id, [
      {
        action: WEB_IDENTITY_ACTIONS,
        federated: [oidcFederated(GITHUB_ISSUER)],
        condition: [
          { ...subCondition([`wild:${h32(subject)}`], "StringLike", GITHUB_ISSUER), ...scope },
          audCondition(GITHUB_ISSUER),
        ],
      },
    ]);
  return {
    evidence: [
      orgOrganizationRecord(ACCOUNT),
      orgAccountRecord(ACCOUNT),
      ci("ci-one-repository", "repo:acme/app:*", { sub_scope: "repo" }),
      ci("ci-any-repository", "repo:acme/*", {}),
    ],
  };
}

export function knownExternalPolicy(): RuleCtxInput["policy"] {
  return {
    allowlists: {
      known_external_accounts: [
        { id: EXTERNAL_ACCOUNT, reason: "managed security vendor", expires: KNOWN_EXPIRES },
        { id: EXTERNAL_ACCOUNT2, reason: "former auditor", expires: LAPSED_EXPIRES },
      ],
    },
  };
}

export function v009KnownExternalEstate(): Pick<RuleCtxInput, "evidence" | "policy"> {
  return {
    evidence: [
      ...orgRecords(),
      roleRecord("vendor-known", [{ aws: [accountRoot(EXTERNAL_ACCOUNT)], condition: [externalIdCondition()] }]),
      roleRecord("vendor-lapsed", [{ aws: [accountRoot(EXTERNAL_ACCOUNT2)], condition: [externalIdCondition()] }]),
    ],
    policy: knownExternalPolicy(),
  };
}

export function v009EventsEstate(): Pick<RuleCtxInput, "evidence" | "events"> {
  return {
    evidence: orgRecords(),
    events: [
      updateTrustEvent({ principalAny: true, resource_h: h32("arn:aws:iam::123456789012:role/app") }),
      trustEvent("CreateOpenIDConnectProvider", {
        request: { url: h32("token.actions.example.test"), "clientIDList.count": 1 },
      }),
      trustEvent("AddClientIDToOpenIDConnectProvider", {
        request: { openIDConnectProviderArn: "res-77", clientID: h32("sts.amazonaws.com") },
      }),
      trustEvent("CreateSAMLProvider", { request: { name: "res-78" } }),
      trustEvent("CreatePodIdentityAssociation", {
        request: { clusterName: "res-79", namespace: "STR#0601", serviceAccount: "STR#0602", roleArn: "res-80" },
        is_deployer: true,
        type: "AssumedRole",
      }),
    ],
  };
}

// ---- fixture files -----------------------------------------------------------------------------------------

export interface FixtureFile {
  path: string;
  fixture: RuleFixtureInput;
}

// The severity a clause lands at after the rule band clamps its floor (calibration inside [floor, ceiling]).
export function sevOf(code: CheckCode, known = false): Sev {
  const want: Sev = known ? "high" : CHECKS[code].floor;
  const [floor, ceiling] = V009.band;
  if (sevRank(want) < sevRank(floor)) return floor;
  if (sevRank(want) > sevRank(ceiling)) return ceiling;
  return want;
}

const fixture = (
  path: string,
  name: string,
  kind: RuleFixtureInput["kind"],
  input: RuleFixtureInput["input"],
  expect: RuleFixtureInput["expect"],
): FixtureFile => ({ path, fixture: { name, rule_id: "V-009", kind, input, expect } });

export function v009Fixtures(): FixtureFile[] {
  const dir = "fixtures/rules/V-009";
  const partialEks = [
    ...healthyReceipts().filter((r) => r.collector !== "eks"),
    receipt("eks", { status: "PARTIAL", reason: "Throttled" }),
  ];
  return [
    fixture(
      `${dir}/pos/trust-surface-estate.json`,
      "every trust-surface clause fires once across roles, a provider, an association and an event",
      "positive",
      baseInput(v009Estate()),
      {
        findings: 10,
        severities: {
          "check=third_party_no_external_id": sevOf("third_party_no_external_id"),
          "check=principal_any": sevOf("principal_any"),
          "check=bare_principal_id": sevOf("bare_principal_id"),
          "check=web_identity_wildcard_sub": sevOf("web_identity_wildcard_sub"),
          "check=web_identity_unbound": sevOf("web_identity_unbound"),
          "check=pod_identity_trust_unconditioned": sevOf("pod_identity_trust_unconditioned"),
          // Floor HIGH; the provider is an external principal, so adds one.
          "check=oidc_provider_dangling": "critical",
          "check=pod_identity_default_sa": sevOf("pod_identity_default_sa"),
          "check=pod_identity_assoc_diff": sevOf("pod_identity_assoc_diff"),
          "check=trust_event": sevOf("trust_event"),
        },
        facts: [
          { check: "third_party_no_external_id", external_id_condition: false, known_external: false },
          { check: "principal_any", conditioned: false },
          { check: "bare_principal_id", bare_ids: 1 },
          { check: "web_identity_wildcard_sub", sub_wildcard: true, aud_condition: true },
          { check: "web_identity_unbound", sub_condition: true, aud_condition: false },
          { check: "pod_identity_trust_unconditioned", tag_condition: false, source_condition: false },
          { check: "oidc_provider_dangling", live_issuers: 0, clusters_observed: 1, eks_clusters_observed: true },
          { check: "pod_identity_default_sa", default_service_account: true },
          { check: "pod_identity_assoc_diff", change: "NEW" },
          { check: "trust_event", event: "UpdateAssumeRolePolicy", principal_any: true, events: 1 },
        ],
        titles: [
          "Third-party role trust without sts:ExternalId",
          "Role trust to any principal",
          "OIDC provider with no matching EKS cluster issuer",
          "Pod Identity association added",
          "Role trust policy updated",
        ],
      },
    ),
    fixture(
      `${dir}/pos/web-identity-vacuous-and-cognito.json`,
      "vacuous subject and audience operators, another provider's keys, and an open Cognito federation are unbound",
      "positive",
      baseInput(v009WebIdentityEstate()),
      {
        findings: 3,
        severities: { "check=web_identity_unbound": sevOf("web_identity_unbound") },
        facts: [
          { check: "web_identity_unbound", sub_condition: false, aud_condition: false, host_matched: true },
          { check: "web_identity_unbound", sub_condition: false, aud_condition: false, host_matched: false },
          { check: "web_identity_unbound", web_identity_providers: 1, sub_condition: true, aud_condition: false },
        ],
        titles: ["Web-identity trust without a subject or audience condition"],
      },
    ),
    fixture(
      `${dir}/pos/known-external-account.json`,
      "trust to a known external account posts with the allowlist state; a lapsed entry posts again as unknown",
      "positive",
      baseInput(v009KnownExternalEstate()),
      {
        findings: 2,
        // Both trusts carry sts:ExternalId, so neither takes the external-principal modifier: the allowlist floors the
        // known account at HIGH and the check's own floor is HIGH; both land there.
        severities: {
          "known_external=true": "high",
          "known_external=false": sevOf("external_account_trust"),
        },
        facts: [
          { check: "external_account_trust", known_external: true, external_id_condition: true },
          { check: "external_account_trust", known_external: true, external_id_condition: true },
          { check: "external_account_trust", known_external: false, known_external_expired: true },
        ],
        titles: ["Role trust to an account outside the organization"],
      },
    ),
    fixture(
      `${dir}/pos/trust-events.json`,
      "one finding per trust-family event, the deployer flag carried as a fact",
      "positive",
      baseInput(v009EventsEstate()),
      {
        findings: 5,
        severities: { "check=trust_event": sevOf("trust_event") },
        facts: [
          { event: "UpdateAssumeRolePolicy", principal_any: true },
          { event: "CreateOpenIDConnectProvider" },
          { event: "AddClientIDToOpenIDConnectProvider" },
          { event: "CreateSAMLProvider" },
          { event: "CreatePodIdentityAssociation", is_deployer: true },
        ],
        titles: ["OIDC provider created", "SAML provider created", "Pod Identity association created"],
      },
    ),
    fixture(
      `${dir}/pos/oidc-provider-eks-partial.json`,
      "a provider matching no observed cluster while eks is PARTIAL is UNOBSERVED, never dangling and never clean",
      "positive",
      baseInput({
        evidence: [
          ...orgRecords(),
          oidcProviderRecord("oidc-provider/orphan", ISSUER_H2),
          clusterRecord("cluster/a", ISSUER_H),
        ],
        receipts: partialEks,
      }),
      {
        findings: 1,
        unobserved: true,
        facts: [{ check: "oidc_provider_dangling", decidable: false, collector: "eks", eks_clusters_observed: false }],
        titles: ["OIDC provider with no matching EKS cluster issuer"],
      },
    ),
    fixture(
      `${dir}/neg/clean-trust-surface.json`,
      "in-org and conditioned trust, bound IRSA, a live provider, a named service account and a denied write",
      "negative",
      baseInput(v009CleanEstate()),
      { findings: 0 },
    ),
    fixture(
      `${dir}/pos/no-organization-run-accounts.json`,
      "an unconditioned role trust between configured accounts without an organization",
      "positive",
      baseInput({
        evidence: [roleRecord("peer-trust", [{ aws: [accountRoot(OTHER_ACCOUNT)] }])],
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "orgs"),
          receipt("orgs", { status: "SKIPPED", reason: "NoOrganization" }),
        ],
        regions_by_account: { [ACCOUNT]: [REGION], [OTHER_ACCOUNT]: [REGION] },
      }),
      { findings: 1 },
    ),
    fixture(
      `${dir}/empty/iam-receipt-failed.json`,
      "iam collector FAILED: every check that reads it is UNOBSERVED, never clean",
      "empty",
      baseInput({
        ...readBy(["iam.role", "iam.oidc_provider", "orgs.account", "orgs.organization"]),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "iam"),
          receipt("iam", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      { findings: 0, unobserved: true, skipped: true },
    ),
    fixture(
      `${dir}/empty/eks-receipt-failed.json`,
      "eks collector FAILED in the only region: every check that reads it is UNOBSERVED, never clean",
      "empty",
      baseInput({
        ...readBy(["eks.cluster", "eks.pod_identity_assoc", "iam.oidc_provider"]),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "eks"),
          receipt("eks", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      { findings: 0, unobserved: true, skipped: true },
    ),
    fixture(
      `${dir}/pos/repository-scoped-subject.json`,
      "a build role open to one repository is graded by what it can do; one open to every repository of an owner is not",
      "positive",
      baseInput(v009RepositoryEstate()),
      {
        findings: 2,
        severities: {
          "check=web_identity_repo_scoped_sub": "medium",
          "check=web_identity_wildcard_sub": sevOf("web_identity_wildcard_sub"),
        },
        facts: [
          { check: "web_identity_repo_scoped_sub", sub_wildcard: true, aud_condition: true },
          { check: "web_identity_wildcard_sub", sub_wildcard: true, aud_condition: true },
        ],
        titles: [
          "Web-identity trust with a wildcard limited to named repositories",
          "Web-identity trust with a wildcard subject",
        ],
      },
    ),
  ];
}
