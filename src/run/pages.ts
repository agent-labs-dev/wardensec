import { ROOT_REPORT_USER } from "../collectors/aws/iam.js";
import type { RawPage } from "../collectors/aws/types.js";
import type { CollectorId, EvidenceKind, EvidenceSource, IsoDateTime, JsonValue } from "../model/index.js";
import { parseArn } from "../normalise/globs.js";
import { AccountContactsJoin } from "./pages/account-contacts.js";
import { AiSurfaceJoin } from "./pages/ai-surface.js";
import { ApiGatewayJoin } from "./pages/apigateway.js";
import { CicdJoin } from "./pages/cicd-identity.js";
import { CloudHsmJoin } from "./pages/cloudhsm.js";
import { CognitoJoin } from "./pages/cognito.js";
import { ConfigJoin } from "./pages/config.js";
import { Ec2Join } from "./pages/ec2.js";
import { EksJoin } from "./pages/eks.js";
import { EksAuditJoin } from "./pages/eks-audit.js";
import { ElbJoin } from "./pages/elb.js";
import { FlowLogsJoin } from "./pages/flowlogs.js";
import { GuardDutyJoin } from "./pages/guardduty.js";
import { IdentityCenterJoin } from "./pages/identity-center.js";
import { KmsJoin } from "./pages/kms.js";
import { canonicalOrder } from "./pages/order.js";
import { finishOrgs, isOrgsApi, ORGS_PAGE_HANDLERS, orgsJoinState } from "./pages/orgs.js";
import { RdsJoin } from "./pages/rds.js";
import { isResourcePolicyCollector, ResourcePolicyJoin } from "./pages/resource-policies.js";
import { S3Join } from "./pages/s3.js";
import { SsmParametersJoin } from "./pages/ssm-parameters.js";

// Pages → the per-kind items normalise/kinds.ts describes (stage 2 → 3).

export interface KindItem {
  kind: EvidenceKind;
  raw: Record<string, JsonValue>;
  source: EvidenceSource;
  observed_at: IsoDateTime;
}

type Obj = Record<string, JsonValue>;

interface Buffered {
  raw: Obj;
  source: EvidenceSource;
  observed_at: IsoDateTime;
}

// What every per-collector arm exposes: pages in, items out, and the pages that mapped to no kind.
interface JoinArm {
  absorb(page: RawPage): KindItem[];
  finish(): KindItem[];
  readonly unmapped: Record<string, number>;
  // Listed resources that left without an item because a per-resource read never arrived (ec2 attributes).
  readonly unjoined?: Record<string, number>;
}

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

function list(v: JsonValue | undefined): Obj[] {
  if (!Array.isArray(v)) return [];
  return v.flatMap((x) => {
    const o = obj(x);
    return o === undefined ? [] : [o];
  });
}

function str(v: JsonValue | undefined): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

function item(kind: EvidenceKind, raw: Obj, page: Pick<RawPage, "source" | "observed_at">): KindItem {
  return { kind, raw, source: page.source, observed_at: page.observed_at };
}

function buffered(raw: Obj, page: Pick<RawPage, "source" | "observed_at">): Buffered {
  return { raw, source: page.source, observed_at: page.observed_at };
}

export function isEventsPage(page: Pick<RawPage, "collector">): boolean {
  return page.collector === "cloudtrail-events";
}

// The parsed, scrubbed CloudTrail records a LookupEvents page carries (collectors/aws/cloudtrail-events.ts).
export function eventsOf(page: RawPage): Obj[] {
  const body = obj(page.body);
  if (body === undefined) return [];
  return list(body.Events).flatMap((e) => {
    const detail = obj(e.CloudTrailEvent);
    return detail === undefined ? [] : [detail];
  });
}

// The orgs handlers are keyed by API over one join state (run/pages/orgs.ts); this gives them the arm surface.
class OrgsArm implements JoinArm {
  readonly unmapped: Record<string, number> = {};
  private readonly state = orgsJoinState();

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    const api = page.source.api;
    if (isOrgsApi(api)) return ORGS_PAGE_HANDLERS[api](this.state, body, page);
    this.unmapped[api] = (this.unmapped[api] ?? 0) + 1;
    return [];
  }

  finish(): KindItem[] {
    return finishOrgs(this.state);
  }
}

function armFor(collector: CollectorId): JoinArm | null {
  switch (collector) {
    case "orgs":
      return new OrgsArm();
    case "kms":
      return new KmsJoin();
    case "s3":
      return new S3Join();
    case "ec2":
      return new Ec2Join();
    case "rds":
      return new RdsJoin();
    case "eks":
      return new EksJoin();
    case "eks-audit":
      return new EksAuditJoin();
    case "flowlogs":
      return new FlowLogsJoin();
    case "guardduty":
      return new GuardDutyJoin();
    case "config":
      return new ConfigJoin();
    case "ai-surface":
      return new AiSurfaceJoin();
    case "cicd-identity":
      return new CicdJoin();
    case "cognito":
      return new CognitoJoin();
    case "cloudhsm":
      return new CloudHsmJoin();
    case "elb":
      return new ElbJoin();
    case "apigateway":
      return new ApiGatewayJoin();
    case "account-contacts":
      return new AccountContactsJoin();
    case "identity-center":
      return new IdentityCenterJoin();
    case "ssm-parameters":
      return new SsmParametersJoin();
    default:
      return isResourcePolicyCollector(collector) ? new ResourcePolicyJoin(collector) : null;
  }
}

function matchesIamUserName(
  arn: JsonValue | undefined,
  name: JsonValue | undefined,
  account: string,
  reportRow = false,
): boolean {
  const parts = typeof arn === "string" ? parseArn(arn) : null;
  if (
    parts === null ||
    !/^aws(?:-[a-z0-9-]+)?$/.test(parts.partition) ||
    parts.service !== "iam" ||
    parts.region !== "" ||
    parts.account !== account
  )
    return false;
  if (reportRow && name === ROOT_REPORT_USER) return parts.resource === "root";
  return (
    typeof name === "string" &&
    /^[A-Za-z0-9+=,.@_-]{1,64}$/.test(name) &&
    parts.resource.startsWith("user/") &&
    parts.resource.split("/").at(-1) === name
  );
}

function rememberIam(map: Map<string, Buffered>, key: string, raw: Obj, page: RawPage): void {
  map.set(key, buffered(map.has(key) ? { ...raw, IamJoinAmbiguous: true } : raw, page));
}

// One collector × scope: absorbs pages as they stream and joins what the kind specs expect.
export class ScopeJoin {
  private readonly arm: JoinArm | null;
  // Pages that carry no kind (a bare provider list), counted per API.
  private readonly own: Record<string, number> = {};
  private rootReport: Buffered | undefined;
  private rootSummary: Buffered | undefined;
  private readonly users = new Map<string, Buffered>();
  private readonly policies = new Map<string, Buffered>();
  private readonly keys = new Map<string, Buffered>();
  private readonly lastUsed = new Map<string, Obj>();
  private readonly mfa = new Map<string, Obj[]>();
  private readonly versions = new Map<string, JsonValue[]>();
  private readonly trails = new Map<string, Buffered>();
  private readonly trailStatus = new Map<string, Obj>();
  private readonly trailSelectors = new Map<string, Obj>();

  constructor(
    readonly collector: CollectorId,
    private readonly partition = "aws",
  ) {
    this.arm = armFor(collector);
  }

  get unmapped(): Record<string, number> {
    return this.arm === null ? { ...this.own } : { ...this.own, ...this.arm.unmapped };
  }

  get unjoined(): Record<string, number> {
    return { ...this.arm?.unjoined };
  }

  absorb(page: RawPage): KindItem[] {
    if (this.arm !== null) return this.arm.absorb(page);
    const body = obj(page.body);
    if (body === undefined) return [];
    switch (page.source.api) {
      case "accessanalyzer:ListAnalyzers":
        return [item("accessanalyzer.inventory", { ...body, page: page.source.page }, page)];
      case "iam:GetAccountAuthorizationDetails": {
        for (const u of list(body.UserDetailList)) {
          const name = str(u.UserName);
          if (name !== undefined) rememberIam(this.users, name, u, page);
        }
        for (const p of list(body.Policies)) {
          const arn = str(p.Arn);
          if (arn !== undefined) rememberIam(this.policies, arn, p, page);
        }
        // Roles and groups are whole on their page; a user waits for its MFA devices and a policy for its versions.
        return [
          ...list(body.RoleDetailList).map((r) => item("iam.role", r, page)),
          ...list(body.GroupDetailList).map((g) => item("iam.group", g, page)),
        ];
      }
      case "iam:GetCredentialReport": {
        this.rootReport = buffered({}, page);
        const rows = list(body.Rows);
        const counts = new Map<string, number>();
        for (const row of rows) if (typeof row.arn === "string") counts.set(row.arn, (counts.get(row.arn) ?? 0) + 1);
        return rows.flatMap((row) => {
          const root = row.user === ROOT_REPORT_USER;
          const raw: Obj = {
            ...row,
            ...(body.GeneratedTime == null ? {} : { GeneratedTime: body.GeneratedTime }),
            is_root: root,
            ...(typeof row.arn === "string" &&
            ((counts.get(row.arn) ?? 0) > 1 || !matchesIamUserName(row.arn, row.user, page.source.account, true))
              ? { IamJoinAmbiguous: true }
              : {}),
          };
          if (!root) return [item("iam.credential_report", raw, page)];
          this.rootReport = buffered(raw, page);
          return [];
        });
      }
      case "iam:GetAccountSummary": {
        this.rootSummary = buffered(obj(body.SummaryMap) ?? {}, page);
        return [];
      }
      case "iam:ListAccessKeys": {
        for (const k of list(body.AccessKeyMetadata)) {
          const id = str(k.AccessKeyId);
          if (id !== undefined) rememberIam(this.keys, id, k, page);
        }
        return [];
      }
      case "iam:GetAccessKeyLastUsed": {
        const id = str(body.AccessKeyId);
        const used = obj(body.AccessKeyLastUsed);
        if (id !== undefined && used !== undefined) this.lastUsed.set(id, used);
        return [];
      }
      case "iam:ListVirtualMFADevices": {
        for (const d of list(body.VirtualMFADevices)) {
          const user = str(obj(d.User)?.UserName);
          if (user === undefined) continue;
          const entry: Obj = {};
          if (d.SerialNumber !== undefined) entry.SerialNumber = d.SerialNumber;
          if (d.EnableDate !== undefined) entry.EnableDate = d.EnableDate;
          this.mfa.set(user, [...(this.mfa.get(user) ?? []), entry]);
        }
        return [];
      }
      case "iam:GetOpenIDConnectProvider":
        return [item("iam.oidc_provider", body, page)];
      case "iam:GetSAMLProvider":
        return [item("iam.saml_provider", body, page)];
      case "iam:ListInstanceProfiles":
        // One item per profile, leaving on its page. The role list is a set (IAM lets a profile hold one role), put in
        // canonical order so an API answering in another order never moves the material hash.
        return list(body.InstanceProfiles).map((p) =>
          item("iam.instance_profile", { ...p, Roles: canonicalOrder(list(p.Roles)) }, page),
        );
      case "iam:ListPolicyVersions": {
        const arn = str(body.PolicyArn);
        if (arn !== undefined && Array.isArray(body.Versions)) {
          this.versions.set(arn, [...(this.versions.get(arn) ?? []), ...body.Versions]);
        }
        return [];
      }
      case "iam:GetAccountPasswordPolicy": {
        const policy = obj(body.PasswordPolicy) ?? {};
        return [item("iam.password_policy", { ...policy, Exists: body.Exists ?? true }, page)];
      }
      case "cloudtrail:DescribeTrails": {
        for (const t of list(body.trailList)) {
          const arn = str(t.TrailARN);
          if (arn !== undefined) this.trails.set(arn, buffered(t, page));
        }
        return [];
      }
      case "cloudtrail:GetTrailStatus": {
        const arn = str(body.TrailARN);
        if (arn !== undefined) {
          const { TrailARN: _arn, ...status } = body;
          this.trailStatus.set(arn, status);
        }
        return [];
      }
      case "cloudtrail:GetEventSelectors": {
        const arn = str(body.TrailARN);
        if (arn !== undefined) this.trailSelectors.set(arn, body);
        return [];
      }
      default:
        this.own[page.source.api] = (this.own[page.source.api] ?? 0) + 1;
        return [];
    }
  }

  finish(): KindItem[] {
    if (this.arm !== null) return this.arm.finish();
    const out: KindItem[] = [];
    const root = this.rootSummary ?? this.rootReport;
    if (root !== undefined) {
      const summary = this.rootSummary?.raw;
      const raw: Obj = {
        user: ROOT_REPORT_USER,
        arn: `arn:${this.partition}:iam::${root.source.account}:root`,
        ...this.rootReport?.raw,
        is_root: true,
      };
      // The credential report can be cached. A current MFA verdict requires the account summary.
      if (raw.password_enabled !== true && raw.password_enabled !== "true") delete raw.password_enabled;
      delete raw.mfa_active;
      const password = summary?.AccountPasswordPresent;
      if (password === 0 || password === 1) raw.password_enabled = password === 1;
      const keys = summary?.AccountAccessKeysPresent;
      if (typeof keys === "number" && Number.isSafeInteger(keys) && keys >= 0) raw.root_access_keys_present = keys > 0;
      const mfa = summary?.AccountMFAEnabled;
      if (mfa === 0 || mfa === 1) raw.mfa_active = mfa === 1;
      out.push(item("iam.credential_report", raw, root));
      this.rootReport = undefined;
      this.rootSummary = undefined;
    }
    const userIds = new Map<string, number>();
    for (const { raw } of this.users.values()) {
      const id = str(raw.UserId);
      if (id !== undefined) userIds.set(id, (userIds.get(id) ?? 0) + 1);
    }
    for (const [name, u] of this.users) {
      const id = str(u.raw.UserId);
      if ((id !== undefined && (userIds.get(id) ?? 0) > 1) || !matchesIamUserName(u.raw.Arn, name, u.source.account))
        u.raw.IamJoinAmbiguous = true;
      out.push(item("iam.user", { ...u.raw, MFADevices: this.mfa.get(name) ?? [] }, u));
    }
    for (const [id, k] of this.keys) {
      const raw: Obj = { ...k.raw };
      const used = this.lastUsed.get(id);
      if (used !== undefined) raw.AccessKeyLastUsed = used;
      const owner = str(k.raw.UserName);
      const user = owner === undefined ? undefined : this.users.get(owner)?.raw;
      const userId = user?.UserId;
      if (user?.IamJoinAmbiguous === true) raw.IamJoinAmbiguous = true;
      if (userId !== undefined && user?.IamJoinAmbiguous !== true) raw.UserId = userId;
      else delete raw.UserId;
      out.push(item("iam.access_key", raw, k));
    }
    for (const [arn, p] of this.policies) {
      const listed = Array.isArray(p.raw.PolicyVersionList) ? p.raw.PolicyVersionList : [];
      const versions = listed.length > 0 ? listed : (this.versions.get(arn) ?? []);
      out.push(item("iam.policy", { ...p.raw, PolicyVersionList: versions }, p));
    }
    for (const [arn, t] of this.trails) {
      const raw: Obj = { ...t.raw };
      const status = this.trailStatus.get(arn);
      if (status !== undefined) raw.Status = status;
      const selectors = this.trailSelectors.get(arn);
      if (selectors !== undefined) {
        if (selectors.EventSelectors !== undefined) raw.EventSelectors = selectors.EventSelectors;
        if (selectors.AdvancedEventSelectors !== undefined)
          raw.AdvancedEventSelectors = selectors.AdvancedEventSelectors;
      }
      out.push(item("cloudtrail.trail", raw, t));
    }
    this.users.clear();
    this.keys.clear();
    this.policies.clear();
    this.trails.clear();
    return out;
  }
}
