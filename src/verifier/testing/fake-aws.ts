import { FENCE_DOCUMENT } from "../actions/fence.js";
// A fake AWS estate for Defend's tests. Test-only: nothing in the product imports this file.
//
// It is an awslite Transport. The real clients (src/awslite/svc/iam.ts, ec2.ts, autoscaling.ts) send their real
// request bytes to it, and it answers as AWS would from an in-memory estate: IAM roles, users, access keys and managed
// policies; EC2 instances, network interfaces, security groups and their rules; Auto Scaling groups. Every request is
// authorised first, through the `authorise` function the test gives it (tools/defend-iam.ts over the generated
// policies and SCPs), with the request context IAM would build for that call: the caller's session tags, source
// address and endpoint, the resource's tags, the request's tags and tag keys, and the policy or boundary ARN named. A
// refused request changes nothing and answers as AWS refuses. An EC2 request marked DryRun is authorised the same way
// and answers DryRunOperation or UnauthorizedOperation, changing nothing.
//
// Every request is recorded in order, with its caller, operation, parameters and outcome, so a test can hold the exact
// calls an action makes. `intercept` lets a test answer late, lose an answer after the change was made, or throttle.
//
// Modelled where AWS documents no answer (verify in the first cloud run, defend 7): ModifyNetworkInterfaceAttribute is
// authorised on the interface and on each security group it names; Delete*PermissionsBoundary with no boundary set
// succeeds; a role holds at most `managedPolicyQuota` attached policies (AWS's default is 10).

// The awslite transport and credential shapes, restated here so this layer-0 file imports nothing from the network
// client (tools/layers.json): src/awslite/http.ts Transport and src/awslite/sigv4.ts Credentials are assignable to
// and from these.
export interface HttpRequest {
  readonly host: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
}
export interface HttpResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
}
export type Transport = (req: HttpRequest) => Promise<HttpResponse>;
export interface Credentials {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken?: string | undefined;
}

export type Verdict = "allow" | "explicit deny" | "implicit deny";
export type ContextValue = string | readonly string[];

export interface Caller {
  // A name for the call log.
  readonly name: string;
  // The role or user ARN the caller acts as.
  readonly principal: string;
  readonly sessionArn?: string;
  readonly principalTags?: Readonly<Record<string, string>>;
  readonly sourceIp?: string;
  readonly sourceVpce?: string;
  // The inline session policy the session was assumed with (testing/session-gate.ts applies it); absent: none.
  readonly sessionPolicy?: unknown;
}

export interface AuthRequest {
  readonly caller: Caller;
  readonly action: string;
  readonly resource: string;
  readonly context: Readonly<Record<string, ContextValue>>;
}

export type Authorise = (r: AuthRequest) => Verdict;

export type Outcome = "ok" | "refused" | "dry_run_passed" | "dry_run_refused" | "error";

export interface CallRecord {
  readonly caller: string;
  readonly service: "iam" | "ec2" | "autoscaling";
  readonly operation: string;
  readonly params: Readonly<Record<string, string>>;
  readonly outcome: Outcome;
  readonly code: string | null;
}

export interface FakeRole {
  readonly name: string;
  readonly arn: string;
  readonly id: string;
  readonly path: string;
  attached: string[];
  boundary: string | null;
  tags: Map<string, string>;
  maxSessionDuration: number;
}

export interface FakeUser {
  readonly name: string;
  readonly arn: string;
  readonly id: string;
  readonly path: string;
  attached: string[];
  boundary: string | null;
  tags: Map<string, string>;
  keys: Map<string, "Active" | "Inactive">;
  loginProfile: boolean;
}

export interface FakePolicy {
  readonly arn: string;
  readonly name: string;
  readonly id: string;
  readonly path: string;
  document: string;
  version: string;
}

export interface MetadataOptions {
  state?: "applied" | "pending";
  httpTokens: "optional" | "required";
  httpPutResponseHopLimit: number;
  httpEndpoint: "enabled" | "disabled";
  httpProtocolIpv6: "enabled" | "disabled";
  instanceMetadataTags: "enabled" | "disabled";
}

export interface FakeInstance {
  readonly id: string;
  readonly vpcId: string;
  readonly subnetId: string;
  state: string;
  enis: string[];
  metadata: MetadataOptions;
  tags: Map<string, string>;
}

export interface FakeEni {
  readonly id: string;
  readonly vpcId: string;
  readonly subnetId: string;
  groups: string[];
  instanceId: string | null;
  deviceIndex: number;
  tags: Map<string, string>;
  sourceDestCheck: boolean;
}

export interface FakeRule {
  readonly id: string;
  readonly isEgress: boolean;
  readonly protocol: string;
  readonly cidr: string;
}

export interface FakeGroup {
  readonly id: string;
  readonly name: string;
  readonly vpcId: string;
  tags: Map<string, string>;
  rules: FakeRule[];
}

export interface FakeAsg {
  readonly name: string;
  readonly arn: string;
  min: number;
  max: number;
  desired: number;
  instances: Map<string, string>;
  tags: Map<string, string>;
  replacementsLaunched: number;
  /** Load balancers still drain: an instance sent to standby stays `EnteringStandby` until a test moves it on. */
  draining?: boolean;
}

export interface FakeAwsOptions {
  readonly account?: string;
  readonly region?: string;
  readonly authorise: Authorise;
  readonly managedPolicyQuota?: number;
}

// An AWS error: status, code, and the service's envelope.
class Refusal extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(code);
  }
}

const XML_ESCAPES: Readonly<Record<string, string>> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" };
const esc = (s: string): string => s.replace(/[&<>"]/g, (c) => XML_ESCAPES[c] as string);
const hex = (n: number, width = 17): string => n.toString(16).padStart(width, "0");

export class FakeAws {
  /** Inline policies by principal ARN, then policy name. */
  readonly inline = new Map<string, Map<string, string>>();
  readonly account: string;
  readonly region: string;
  readonly calls: CallRecord[] = [];
  readonly roles = new Map<string, FakeRole>();
  readonly users = new Map<string, FakeUser>();
  /** When each access key was last used (ISO time), as GetAccessKeyLastUsed answers; absent: never. */
  readonly keyLastUsed = new Map<string, string>();
  readonly policies = new Map<string, FakePolicy>();
  readonly instances = new Map<string, FakeInstance>();
  readonly enis = new Map<string, FakeEni>();
  readonly groups = new Map<string, FakeGroup>();
  readonly asgs = new Map<string, FakeAsg>();
  /** EBS snapshots, each with the accounts it is shared with (`all` for public) and its tags. */
  readonly snapshots = new Map<string, { readonly id: string; shares: Set<string>; tags: Map<string, string> }>();
  readonly images = new Map<string, { readonly id: string; shares: Set<string>; tags: Map<string, string> }>();
  // Answers each request; a test may wrap it (answer late, lose the answer after the change, throttle).
  intercept: (
    call: { readonly service: string; readonly operation: string },
    run: () => HttpResponse,
  ) => HttpResponse | Promise<HttpResponse> = (_call, run) => run();

  private readonly authorise: Authorise;
  private readonly quota: number;
  private readonly callers = new Map<string, Caller>();
  /** The access key id each recorded call was signed with (the trail a test builds is keyed by it). */
  readonly keyOf = new WeakMap<CallRecord, string>();

  /** The caller an access key id was issued to. */
  callerOfKey(id: string): Caller | undefined {
    return this.callers.get(id);
  }
  private serial = 0;

  constructor(o: FakeAwsOptions) {
    this.account = o.account ?? "111122223333";
    this.region = o.region ?? "eu-west-1";
    this.authorise = o.authorise;
    this.quota = o.managedPolicyQuota ?? 10;
    this.addPolicy(
      `arn:aws:iam::${this.account}:policy/wardensec/Wardensec-Defend-Fence-a2b3c4d5`,
      JSON.stringify(FENCE_DOCUMENT),
    );
  }

  private next(): number {
    this.serial += 1;
    return this.serial;
  }

  // Credentials that make the fake treat each request as this caller's. The key id is all it reads; no signature is
  // checked, because nothing here is a secret.
  credentialsFor(caller: Caller): () => Credentials {
    const id = `ASIAFAKE${hex(this.next(), 12).toUpperCase()}`;
    this.callers.set(id, caller);
    return () => ({
      accessKeyId: id,
      secretAccessKey: "fake-secret-fake-secret-fake-secret-fake",
      sessionToken: "fake",
    });
  }

  // ---- seeding ----------------------------------------------------------------------------------------------------

  addPolicy(arn: string, document: string): FakePolicy {
    const name = arn.slice(arn.lastIndexOf("/") + 1);
    const path = arn.slice(arn.indexOf(":policy") + 7, arn.lastIndexOf("/") + 1) || "/";
    const p: FakePolicy = { arn, name, id: `ANPA${hex(this.next(), 17).toUpperCase()}`, path, document, version: "v1" };
    this.policies.set(arn, p);
    return p;
  }

  addRole(
    name: string,
    o: { tags?: Record<string, string>; attached?: string[]; boundary?: string; path?: string; id?: string } = {},
  ): FakeRole {
    const path = o.path ?? "/";
    const r: FakeRole = {
      name,
      arn: `arn:aws:iam::${this.account}:role${path}${name}`,
      id: o.id ?? `AROA${hex(this.next(), 17).toUpperCase()}`,
      path,
      attached: [...(o.attached ?? [])],
      boundary: o.boundary ?? null,
      tags: new Map(Object.entries(o.tags ?? {})),
      maxSessionDuration: 3600,
    };
    this.roles.set(name, r);
    return r;
  }

  addUser(
    name: string,
    o: { tags?: Record<string, string>; keys?: Record<string, "Active" | "Inactive"> } = {},
  ): FakeUser {
    const u: FakeUser = {
      name,
      arn: `arn:aws:iam::${this.account}:user/${name}`,
      id: `AIDA${hex(this.next(), 17).toUpperCase()}`,
      path: "/",
      attached: [],
      boundary: null,
      tags: new Map(Object.entries(o.tags ?? {})),
      keys: new Map(Object.entries(o.keys ?? {})),
      loginProfile: false,
    };
    this.users.set(name, u);
    return u;
  }

  addSecurityGroup(
    vpcId: string,
    name: string,
    o: { tags?: Record<string, string>; rules?: Omit<FakeRule, "id">[] } = {},
  ): FakeGroup {
    const g: FakeGroup = {
      id: `sg-${hex(this.next())}`,
      name,
      vpcId,
      tags: new Map(Object.entries(o.tags ?? {})),
      rules: (o.rules ?? []).map((r) => ({ ...r, id: `sgr-${hex(this.next())}` })),
    };
    this.groups.set(g.id, g);
    return g;
  }

  // An instance with one interface per entry of `interfaces` (each the group ids it holds).
  addInstance(o: {
    id?: string;
    vpcId: string;
    subnetId: string;
    interfaces: string[][];
    tags?: Record<string, string>;
  }): FakeInstance {
    const id = o.id ?? `i-${hex(this.next())}`;
    const enis = o.interfaces.map((groups, deviceIndex) => {
      const eni: FakeEni = {
        id: `eni-${hex(this.next())}`,
        vpcId: o.vpcId,
        subnetId: o.subnetId,
        groups: [...groups],
        instanceId: id,
        deviceIndex,
        tags: new Map(),
        sourceDestCheck: true,
      };
      this.enis.set(eni.id, eni);
      return eni.id;
    });
    const i: FakeInstance = {
      id,
      vpcId: o.vpcId,
      subnetId: o.subnetId,
      state: "running",
      enis,
      metadata: {
        httpTokens: "required",
        httpPutResponseHopLimit: 2,
        httpEndpoint: "enabled",
        httpProtocolIpv6: "disabled",
        instanceMetadataTags: "disabled",
      },
      tags: new Map(Object.entries(o.tags ?? {})),
    };
    this.instances.set(id, i);
    return i;
  }

  addImage(shares: readonly string[]): { readonly id: string; readonly arn: string } {
    const id = `ami-${String(this.images.size + 1).padStart(17, "0")}`;
    this.images.set(id, { id, shares: new Set(shares), tags: new Map() });
    return { id, arn: `arn:aws:ec2:${this.region}::image/${id}` };
  }

  /** A snapshot of this account, shared with `shares` (account ids, or `all`). */
  addSnapshot(shares: readonly string[]): { readonly id: string; readonly arn: string } {
    const id = `snap-${hex(this.next())}`;
    this.snapshots.set(id, { id, shares: new Set(shares), tags: new Map() });
    return { id, arn: `arn:aws:ec2:${this.region}::snapshot/${id}` };
  }

  addAsg(name: string, o: { min: number; max: number; instances: string[]; tags?: Record<string, string> }): FakeAsg {
    const a: FakeAsg = {
      name,
      arn: `arn:aws:autoscaling:${this.region}:${this.account}:autoScalingGroup:${hex(this.next(), 8)}-0000-4000-8000-${hex(this.next(), 12)}:autoScalingGroupName/${name}`,
      min: o.min,
      max: o.max,
      desired: o.instances.length,
      instances: new Map(o.instances.map((i) => [i, "InService"])),
      tags: new Map(Object.entries(o.tags ?? {})),
      replacementsLaunched: 0,
    };
    this.asgs.set(name, a);
    return a;
  }

  // ---- the transport ---------------------------------------------------------------------------------------------

  readonly transport: Transport = async (req) => {
    const form = new URLSearchParams(req.body.toString("utf8"));
    const operation = form.get("Action") ?? "";
    const service = serviceOf(req);
    const params: Record<string, string> = {};
    for (const [k, v] of form) if (k !== "Action" && k !== "Version") params[k] = v;
    const caller = this.callerOf(req);
    const keyId = /Credential=([A-Z0-9]+)\//.exec(req.headers.authorization ?? "")?.[1] ?? "";
    let outcome: Outcome = "ok";
    let code: string | null = null;
    const run = (): HttpResponse => {
      try {
        if (caller === undefined) throw new Refusal(403, "InvalidClientTokenId");
        const body = this.dispatch(service, operation, form, caller);
        return answer(200, body);
      } catch (e) {
        if (!(e instanceof Refusal)) throw e;
        code = e.code;
        outcome =
          e.code === "DryRunOperation"
            ? "dry_run_passed"
            : e.code === "UnauthorizedOperation" && form.get("DryRun") === "true"
              ? "dry_run_refused"
              : e.code === "AccessDenied" || e.code === "UnauthorizedOperation"
                ? "refused"
                : "error";
        return answer(e.status, errorBody(service, e.code));
      }
    };
    try {
      return await this.intercept({ service, operation }, run);
    } finally {
      // Recorded whether or not the answer reached the caller.
      const record: CallRecord = { caller: caller?.name ?? "unknown", service, operation, params, outcome, code };
      this.keyOf.set(record, keyId);
      this.calls.push(record);
    }
  };

  private callerOf(req: HttpRequest): Caller | undefined {
    const m = /Credential=([A-Z0-9]+)\//.exec(req.headers.authorization ?? "");
    return m === null ? undefined : this.callers.get(m[1] as string);
  }

  // Authorises one (action, resource) for the caller with the context IAM would build. Throws the service's refusal.
  private check(
    service: "iam" | "ec2" | "autoscaling",
    caller: Caller,
    action: string,
    resource: string,
    context: Record<string, ContextValue>,
  ): void {
    const ctx: Record<string, ContextValue> = { "aws:RequestedRegion": this.region, ...context };
    for (const [k, v] of Object.entries(caller.principalTags ?? {})) ctx[`aws:PrincipalTag/${k}`] = v;
    if (caller.sourceIp !== undefined) ctx["aws:SourceIp"] = caller.sourceIp;
    if (caller.sourceVpce !== undefined) ctx["aws:SourceVpce"] = caller.sourceVpce;
    if (this.authorise({ caller, action, resource, context: ctx }) !== "allow") {
      throw new Refusal(403, service === "ec2" ? "UnauthorizedOperation" : "AccessDenied");
    }
  }

  private dispatch(service: string, op: string, f: URLSearchParams, caller: Caller): string {
    if (service === "iam") return this.iam(op, f, caller);
    if (service === "ec2") return this.ec2(op, f, caller);
    if (service === "autoscaling") return this.autoscaling(op, f, caller);
    throw new Refusal(400, "UnknownService");
  }

  // ---- IAM ---------------------------------------------------------------------------------------------------------

  private iam(op: string, f: URLSearchParams, caller: Caller): string {
    const roleOf = (): FakeRole => {
      const r = this.roles.get(f.get("RoleName") ?? "");
      if (r === undefined) throw new Refusal(404, "NoSuchEntity");
      return r;
    };
    const userOf = (): FakeUser => {
      const u = this.users.get(f.get("UserName") ?? "");
      if (u === undefined) throw new Refusal(404, "NoSuchEntity");
      return u;
    };
    const entityOf = (): FakeRole | FakeUser =>
      op.includes("User") || op.includes("AccessKey") || op === "GetLoginProfile" ? userOf() : roleOf();
    const resourceTags = (e: FakeRole | FakeUser): Record<string, string> => {
      const out: Record<string, string> = {};
      for (const [k, v] of e.tags) {
        out[`aws:ResourceTag/${k}`] = v;
        out[`iam:ResourceTag/${k}`] = v;
      }
      return out;
    };
    const auth = (resource: string, ctx: Record<string, ContextValue> = {}) =>
      this.check("iam", caller, `iam:${op}`, resource, ctx);
    const done = (result = "") => queryXml("https://iam.amazonaws.com/doc/2010-05-08/", op, result);

    switch (op) {
      case "ListInstanceProfilesForRole": {
        const r = roleOf();
        auth(r.arn, resourceTags(r));
        return done("<InstanceProfiles></InstanceProfiles><IsTruncated>false</IsTruncated>");
      }
      case "GetRole": {
        const r = roleOf();
        auth(r.arn, resourceTags(r));
        return done(`<Role>${roleXml(r)}</Role>`);
      }
      case "GetUser": {
        const u = userOf();
        auth(u.arn, resourceTags(u));
        return done(`<User>${userXml(u)}</User>`);
      }
      case "ListRoleTags":
      case "ListUserTags": {
        const e = entityOf();
        auth(e.arn, resourceTags(e));
        return done(`<Tags>${tagMembers(e.tags)}</Tags><IsTruncated>false</IsTruncated>`);
      }
      case "ListAttachedRolePolicies":
      case "ListAttachedUserPolicies": {
        const e = entityOf();
        auth(e.arn, resourceTags(e));
        const items = e.attached
          .map(
            (a) =>
              `<member><PolicyName>${esc(a.slice(a.lastIndexOf("/") + 1))}</PolicyName><PolicyArn>${esc(a)}</PolicyArn></member>`,
          )
          .join("");
        return done(`<AttachedPolicies>${items}</AttachedPolicies><IsTruncated>false</IsTruncated>`);
      }
      // A role's inline policy names.
      case "ListRolePolicies": {
        const r = roleOf();
        auth(r.arn, resourceTags(r));
        const names = [...(this.inline.get(r.arn)?.keys() ?? [])].sort();
        return done(
          `<PolicyNames>${names.map((n) => `<member>${esc(n)}</member>`).join("")}</PolicyNames><IsTruncated>false</IsTruncated>`,
        );
      }
      case "PutRolePolicy":
      case "PutUserPolicy":
      case "GetRolePolicy":
      case "GetUserPolicy":
      case "DeleteRolePolicy":
      case "DeleteUserPolicy": {
        const e = entityOf();
        auth(e.arn, resourceTags(e));
        const name = f.get("PolicyName") ?? "";
        const held = this.inline.get(e.arn) ?? new Map<string, string>();
        this.inline.set(e.arn, held);
        if (op.startsWith("Put")) {
          held.set(name, f.get("PolicyDocument") ?? "");
          return done();
        }
        const doc = held.get(name);
        if (doc === undefined) throw new Refusal(404, "NoSuchEntity");
        if (op.startsWith("Delete")) {
          held.delete(name);
          return done();
        }
        const who =
          op === "GetRolePolicy" ? `<RoleName>${esc(e.name)}</RoleName>` : `<UserName>${esc(e.name)}</UserName>`;
        return done(
          `${who}<PolicyName>${esc(name)}</PolicyName><PolicyDocument>${esc(encodeURIComponent(doc))}</PolicyDocument>`,
        );
      }
      case "ListAccessKeys": {
        const u = userOf();
        auth(u.arn, resourceTags(u));
        const items = [...u.keys]
          .map(
            ([id, status]) =>
              `<member><UserName>${esc(u.name)}</UserName><AccessKeyId>${id}</AccessKeyId><Status>${status}</Status></member>`,
          )
          .join("");
        return done(`<AccessKeyMetadata>${items}</AccessKeyMetadata><IsTruncated>false</IsTruncated>`);
      }
      case "GetAccessKeyLastUsed": {
        const id = f.get("AccessKeyId") ?? "";
        const u = [...this.users.values()].find((x) => x.keys.has(id));
        if (u === undefined) throw new Refusal(404, "NoSuchEntity");
        auth(u.arn, resourceTags(u));
        const used = this.keyLastUsed.get(id);
        const last =
          used === undefined
            ? "<ServiceName>N/A</ServiceName><Region>N/A</Region>"
            : `<LastUsedDate>${used}</LastUsedDate><ServiceName>s3</ServiceName><Region>us-east-1</Region>`;
        return done(`<UserName>${esc(u.name)}</UserName><AccessKeyLastUsed>${last}</AccessKeyLastUsed>`);
      }
      case "GetLoginProfile": {
        const u = userOf();
        auth(u.arn, resourceTags(u));
        if (!u.loginProfile) throw new Refusal(404, "NoSuchEntity");
        return done(
          `<LoginProfile><UserName>${esc(u.name)}</UserName><CreateDate>2026-01-01T00:00:00Z</CreateDate></LoginProfile>`,
        );
      }
      case "GetPolicy": {
        const p = this.policies.get(f.get("PolicyArn") ?? "");
        if (p === undefined) throw new Refusal(404, "NoSuchEntity");
        auth(p.arn);
        return done(`<Policy>${policyXml(p, this.attachments(p.arn))}</Policy>`);
      }
      case "GetPolicyVersion": {
        const p = this.policies.get(f.get("PolicyArn") ?? "");
        if (p === undefined || f.get("VersionId") !== p.version) throw new Refusal(404, "NoSuchEntity");
        auth(p.arn);
        return done(
          `<PolicyVersion><Document>${esc(encodeURIComponent(p.document))}</Document><VersionId>${p.version}</VersionId><IsDefaultVersion>true</IsDefaultVersion><CreateDate>2026-01-01T00:00:00Z</CreateDate></PolicyVersion>`,
        );
      }
      case "AttachRolePolicy":
      case "AttachUserPolicy":
      case "DetachRolePolicy":
      case "DetachUserPolicy": {
        const e = entityOf();
        const arn = f.get("PolicyArn") ?? "";
        const ctx: Record<string, ContextValue> = { ...resourceTags(e), "iam:PolicyARN": arn };
        if (e.boundary !== null) ctx["iam:PermissionsBoundary"] = e.boundary;
        auth(e.arn, ctx);
        if (!this.policies.has(arn)) throw new Refusal(404, "NoSuchEntity");
        if (op.startsWith("Attach")) {
          if (!e.attached.includes(arn)) {
            if (e.attached.length >= this.quota) throw new Refusal(409, "LimitExceeded");
            e.attached.push(arn);
          }
        } else {
          if (!e.attached.includes(arn)) throw new Refusal(404, "NoSuchEntity");
          e.attached = e.attached.filter((a) => a !== arn);
        }
        return done();
      }
      case "PutRolePermissionsBoundary":
      case "PutUserPermissionsBoundary": {
        const e = entityOf();
        const arn = f.get("PermissionsBoundary") ?? "";
        auth(e.arn, { ...resourceTags(e), "iam:PermissionsBoundary": arn });
        if (!this.policies.has(arn)) throw new Refusal(404, "NoSuchEntity");
        e.boundary = arn;
        return done();
      }
      case "DeleteRolePermissionsBoundary":
      case "DeleteUserPermissionsBoundary": {
        const e = entityOf();
        const ctx: Record<string, ContextValue> = resourceTags(e);
        if (e.boundary !== null) ctx["iam:PermissionsBoundary"] = e.boundary;
        auth(e.arn, ctx);
        e.boundary = null;
        return done();
      }
      case "TagRole":
      case "TagUser": {
        const e = entityOf();
        const tags = valued(pairs(f, "Tags.member", "Key", "Value"));
        const ctx: Record<string, ContextValue> = { ...resourceTags(e), "aws:TagKeys": tags.map(([k]) => k) };
        for (const [k, v] of tags) ctx[`aws:RequestTag/${k}`] = v;
        auth(e.arn, ctx);
        for (const [k, v] of tags) e.tags.set(k, v);
        return done();
      }
      case "UntagRole":
      case "UntagUser": {
        const e = entityOf();
        const keys = list(f, "TagKeys.member");
        auth(e.arn, { ...resourceTags(e), "aws:TagKeys": keys });
        for (const k of keys) e.tags.delete(k);
        return done();
      }
      case "UpdateAccessKey": {
        const u = userOf();
        auth(u.arn, resourceTags(u));
        const id = f.get("AccessKeyId") ?? "";
        const status = f.get("Status");
        if (!u.keys.has(id)) throw new Refusal(404, "NoSuchEntity");
        if (status !== "Active" && status !== "Inactive") throw new Refusal(400, "ValidationError");
        u.keys.set(id, status);
        return done();
      }
      default:
        throw new Refusal(400, "InvalidAction");
    }
  }

  private attachments(arn: string): number {
    let n = 0;
    for (const e of [...this.roles.values(), ...this.users.values()]) if (e.attached.includes(arn)) n += 1;
    return n;
  }

  // ---- EC2 ---------------------------------------------------------------------------------------------------------

  private ec2(op: string, f: URLSearchParams, caller: Caller): string {
    const arn = (kind: string, id: string) => `arn:aws:ec2:${this.region}:${this.account}:${kind}/${id}`;
    const tagsCtx = (tags: Map<string, string>): Record<string, string> => {
      const out: Record<string, string> = {};
      for (const [k, v] of tags) {
        out[`aws:ResourceTag/${k}`] = v;
        out[`ec2:ResourceTag/${k}`] = v;
      }
      return out;
    };
    const dryRun = f.get("DryRun") === "true";
    // Authorises every (resource, context) the request touches, then answers a dry run.
    const auth = (targets: ReadonlyArray<readonly [string, Record<string, ContextValue>]>, action = `ec2:${op}`) => {
      for (const [resource, ctx] of targets) this.check("ec2", caller, action, resource, ctx);
    };
    const finish = () => {
      if (dryRun) throw new Refusal(412, "DryRunOperation");
    };
    const done = (inner: string) => ec2Xml(op, inner);
    const resourceOf = (id: string): { arn: string; tags: Map<string, string> } => {
      const i = this.instances.get(id);
      if (i !== undefined) return { arn: arn("instance", id), tags: i.tags };
      const n = this.enis.get(id);
      if (n !== undefined) return { arn: arn("network-interface", id), tags: n.tags };
      const g = this.groups.get(id);
      if (g !== undefined) return { arn: arn("security-group", id), tags: g.tags };
      const sn = this.snapshots.get(id);
      if (sn !== undefined) return { arn: `arn:aws:ec2:${this.region}::snapshot/${id}`, tags: sn.tags };
      const image = this.images.get(id);
      if (image !== undefined) return { arn: `arn:aws:ec2:${this.region}::image/${id}`, tags: image.tags };
      throw new Refusal(400, id.startsWith("i-") ? "InvalidInstanceID.NotFound" : "InvalidID");
    };

    switch (op) {
      case "DescribeImageAttribute":
      case "ModifyImageAttribute": {
        const id = f.get("ImageId") ?? "";
        const image = this.images.get(id);
        if (image === undefined) throw new Refusal(400, "InvalidAMIID.NotFound");
        auth([[resourceOf(id).arn, tagsCtx(image.tags)]]);
        if (op === "DescribeImageAttribute") {
          const items = [...image.shares]
            .sort()
            .map((user) => `<item><userId>${user}</userId></item>`)
            .join("");
          return done(`<imageId>${id}</imageId><launchPermission>${items}</launchPermission>`);
        }
        finish();
        for (const [key, user] of f) {
          if (/^LaunchPermission\.Add\.\d+\.UserId$/.test(key)) image.shares.add(user);
          if (/^LaunchPermission\.Remove\.\d+\.UserId$/.test(key)) image.shares.delete(user);
        }
        return done("<return>true</return>");
      }
      // A snapshot's createVolumePermission, its change, and its tags (the unshare hand).
      case "DescribeSnapshotAttribute":
      case "ModifySnapshotAttribute": {
        const sn = this.snapshots.get(f.get("SnapshotId") ?? "");
        if (sn === undefined) throw new Refusal(400, "InvalidSnapshot.NotFound");
        const target = `arn:aws:ec2:${this.region}::snapshot/${sn.id}`;
        auth([[target, tagsCtx(sn.tags)]]);
        if (op === "DescribeSnapshotAttribute") {
          const items = [...sn.shares]
            .sort()
            .map((u) => (u === "all" ? "<item><group>all</group></item>" : `<item><userId>${u}</userId></item>`))
            .join("");
          return done(`<snapshotId>${sn.id}</snapshotId><createVolumePermission>${items}</createVolumePermission>`);
        }
        finish();
        for (const [k, v] of f) {
          const m = /^CreateVolumePermission\.(Add|Remove)\.\d+\.(UserId|Group)$/.exec(k);
          if (m === null) continue;
          if (m[1] === "Add") sn.shares.add(v);
          else sn.shares.delete(v);
        }
        return done("<return>true</return>");
      }
      case "DescribeTags": {
        const id = f.get("Filter.1.Value.1") ?? "";
        const r = resourceOf(id);
        auth([[r.arn, tagsCtx(r.tags)]]);
        const items = [...r.tags]
          .map(([k, v]) => `<item><resourceId>${id}</resourceId><key>${k}</key><value>${v}</value></item>`)
          .join("");
        return done(`<tagSet>${items}</tagSet>`);
      }
      case "DescribeInstances": {
        auth([["*", {}]]);
        const ids = list(f, "InstanceId");
        const found = ids.map((id) => {
          const i = this.instances.get(id);
          if (i === undefined) throw new Refusal(400, "InvalidInstanceID.NotFound");
          return i;
        });
        const items = found.map((i) => this.instanceXml(i)).join("");
        return done(
          `<reservationSet><item><reservationId>r-${hex(1)}</reservationId><ownerId>${this.account}</ownerId><instancesSet>${items}</instancesSet></item></reservationSet>`,
        );
      }
      case "DescribeNetworkInterfaces": {
        auth([["*", {}]]);
        const ids = list(f, "NetworkInterfaceId");
        for (const id of ids) if (!this.enis.has(id)) throw new Refusal(400, "InvalidNetworkInterfaceID.NotFound");
        const filters = filtersOf(f);
        const items = [...this.enis.values()]
          .filter((n) => ids.length === 0 || ids.includes(n.id))
          .filter((n) =>
            filters.every(([name, values]) => {
              if (name === "attachment.instance-id") return n.instanceId !== null && values.includes(n.instanceId);
              if (name === "vpc-id") return values.includes(n.vpcId);
              if (name === "group-id") return n.groups.some((g) => values.includes(g));
              throw new Refusal(400, "InvalidParameterValue");
            }),
          )
          .map((n) => this.eniXml(n))
          .join("");
        return done(`<networkInterfaceSet>${items}</networkInterfaceSet>`);
      }
      case "DescribeSecurityGroups": {
        auth([["*", {}]]);
        const ids = list(f, "GroupId");
        // One id that names no group refuses the whole read.
        for (const id of ids) if (!this.groups.has(id)) throw new Refusal(400, "InvalidGroup.NotFound");
        const filters = filtersOf(f);
        const items = [...this.groups.values()]
          .filter((g) => ids.length === 0 || ids.includes(g.id))
          .filter((g) =>
            filters.every(([name, values]) => {
              if (name === "vpc-id") return values.includes(g.vpcId);
              if (name.startsWith("tag:")) return values.includes(g.tags.get(name.slice(4)) ?? "\u0000");
              throw new Refusal(400, "InvalidParameterValue");
            }),
          )
          .map((g) => {
            const perms = (egress: boolean) =>
              g.rules
                .filter((r) => r.isEgress === egress)
                .map(
                  (r) =>
                    `<item><ipProtocol>${esc(r.protocol)}</ipProtocol><ipRanges><item><cidrIp>${esc(r.cidr)}</cidrIp></item></ipRanges></item>`,
                )
                .join("");
            return `<item><ownerId>${this.account}</ownerId><groupId>${g.id}</groupId><groupName>${esc(g.name)}</groupName><vpcId>${g.vpcId}</vpcId><ipPermissions>${perms(false)}</ipPermissions><ipPermissionsEgress>${perms(true)}</ipPermissionsEgress><tagSet>${tagItems(g.tags)}</tagSet></item>`;
          })
          .join("");
        return done(`<securityGroupInfo>${items}</securityGroupInfo>`);
      }
      case "DescribeSecurityGroupRules": {
        auth([["*", {}]]);
        const ids = filtersOf(f).find(([n]) => n === "group-id")?.[1] ?? [];
        const items = [...this.groups.values()]
          .filter((g) => ids.includes(g.id))
          .flatMap((g) =>
            g.rules.map(
              (r) =>
                `<item><securityGroupRuleId>${r.id}</securityGroupRuleId><groupId>${g.id}</groupId><isEgress>${r.isEgress}</isEgress><ipProtocol>${esc(r.protocol)}</ipProtocol><fromPort>-1</fromPort><toPort>-1</toPort><cidrIpv4>${esc(r.cidr)}</cidrIpv4></item>`,
            ),
          )
          .join("");
        return done(`<securityGroupRuleSet>${items}</securityGroupRuleSet>`);
      }
      case "CreateSecurityGroup": {
        const vpcId = f.get("VpcId") ?? "";
        const name = f.get("GroupName") ?? "";
        const tags = valued(pairs(f, "TagSpecification.1.Tag", "Key", "Value"));
        const req: Record<string, ContextValue> = { "aws:TagKeys": tags.map(([k]) => k) };
        for (const [k, v] of tags) req[`aws:RequestTag/${k}`] = v;
        auth([
          [arn("vpc", vpcId), {}],
          [arn("security-group", "*"), req],
        ]);
        // Tags on create are authorised as ec2:CreateTags with ec2:CreateAction.
        if (tags.length > 0)
          auth([[arn("security-group", "*"), { ...req, "ec2:CreateAction": "CreateSecurityGroup" }]], "ec2:CreateTags");
        finish();
        if ([...this.groups.values()].some((g) => g.vpcId === vpcId && g.name === name)) {
          throw new Refusal(400, "InvalidGroup.Duplicate");
        }
        const g = this.addSecurityGroup(vpcId, name, { tags: Object.fromEntries(tags) });
        // AWS gives a new group one egress rule allowing everything.
        g.rules.push({ id: `sgr-${hex(this.next())}`, isEgress: true, protocol: "-1", cidr: "0.0.0.0/0" });
        return done(`<return>true</return><groupId>${g.id}</groupId>`);
      }
      case "RevokeSecurityGroupEgress": {
        const g = this.groups.get(f.get("GroupId") ?? "");
        if (g === undefined) throw new Refusal(400, "InvalidGroup.NotFound");
        auth([[arn("security-group", g.id), tagsCtx(g.tags)]]);
        finish();
        const ids = list(f, "SecurityGroupRuleId");
        for (const id of ids) {
          if (!g.rules.some((r) => r.id === id && r.isEgress))
            throw new Refusal(400, "InvalidSecurityGroupRuleId.NotFound");
        }
        g.rules = g.rules.filter((r) => !ids.includes(r.id));
        return done("<return>true</return>");
      }
      case "CreateTags":
      case "DeleteTags": {
        const ids = list(f, "ResourceId");
        const tags = pairs(f, "Tag", "Key", "Value");
        const targets = ids.map((id) => {
          const r = resourceOf(id);
          const ctx: Record<string, ContextValue> = { ...tagsCtx(r.tags), "aws:TagKeys": tags.map(([k]) => k) };
          for (const [k, v] of tags) if (v !== undefined) ctx[`aws:RequestTag/${k}`] = v;
          return [r.arn, ctx] as const;
        });
        auth(targets);
        finish();
        for (const id of ids) {
          const r = resourceOf(id);
          for (const [k, v] of tags) {
            if (op === "CreateTags") r.tags.set(k, v ?? "");
            else if (v === undefined || r.tags.get(k) === v) r.tags.delete(k);
          }
        }
        return done("<return>true</return>");
      }
      case "ModifyNetworkInterfaceAttribute": {
        const n = this.enis.get(f.get("NetworkInterfaceId") ?? "");
        if (n === undefined) throw new Refusal(400, "InvalidNetworkInterfaceID.NotFound");
        const groups = list(f, "SecurityGroupId");
        if (groups.length === 0) throw new Refusal(400, "InvalidParameterCombination");
        const gs = groups.map((id) => {
          const g = this.groups.get(id);
          if (g === undefined) throw new Refusal(400, "InvalidGroup.NotFound");
          return g;
        });
        auth([
          [arn("network-interface", n.id), tagsCtx(n.tags)],
          ...gs.map((g) => [arn("security-group", g.id), tagsCtx(g.tags)] as const),
        ]);
        finish();
        if (gs.some((g) => g.vpcId !== n.vpcId)) throw new Refusal(400, "InvalidParameterValue");
        n.groups = [...groups];
        return done("<return>true</return>");
      }
      case "ModifyInstanceMetadataOptions": {
        const i = this.instances.get(f.get("InstanceId") ?? "");
        if (i === undefined) throw new Refusal(400, "InvalidInstanceID.NotFound");
        auth([[arn("instance", i.id), tagsCtx(i.tags)]]);
        finish();
        const m = i.metadata;
        const tokens = f.get("HttpTokens");
        if (tokens === "optional" || tokens === "required") m.httpTokens = tokens;
        const hop = f.get("HttpPutResponseHopLimit");
        if (hop !== null) m.httpPutResponseHopLimit = Number(hop);
        const toggle = (name: string): "enabled" | "disabled" | null => {
          const v = f.get(name);
          return v === "enabled" || v === "disabled" ? v : null;
        };
        m.httpEndpoint = toggle("HttpEndpoint") ?? m.httpEndpoint;
        m.httpProtocolIpv6 = toggle("HttpProtocolIpv6") ?? m.httpProtocolIpv6;
        m.instanceMetadataTags = toggle("InstanceMetadataTags") ?? m.instanceMetadataTags;
        return done(
          `<instanceId>${i.id}</instanceId><instanceMetadataOptions>${metadataXml(m, "pending")}</instanceMetadataOptions>`,
        );
      }
      default:
        throw new Refusal(400, "InvalidAction");
    }
  }

  private instanceXml(i: FakeInstance): string {
    const enis = i.enis
      .map((id) => this.enis.get(id))
      .filter((n): n is FakeEni => n !== undefined)
      .map(
        (n) =>
          `<item><networkInterfaceId>${n.id}</networkInterfaceId><attachment><attachmentId>eni-attach-${n.id.slice(4)}</attachmentId><deviceIndex>${n.deviceIndex}</deviceIndex><networkCardIndex>0</networkCardIndex></attachment><groupSet>${this.groupSet(n.groups)}</groupSet></item>`,
      )
      .join("");
    return `<item><instanceId>${i.id}</instanceId><instanceState><code>16</code><name>${i.state}</name></instanceState><vpcId>${i.vpcId}</vpcId><subnetId>${i.subnetId}</subnetId><networkInterfaceSet>${enis}</networkInterfaceSet><metadataOptions>${metadataXml(i.metadata, i.metadata.state ?? "applied")}</metadataOptions><tagSet>${tagItems(i.tags)}</tagSet></item>`;
  }

  private eniXml(n: FakeEni): string {
    const attachment =
      n.instanceId === null
        ? ""
        : `<attachment><attachmentId>eni-attach-${n.id.slice(4)}</attachmentId><instanceId>${n.instanceId}</instanceId><deviceIndex>${n.deviceIndex}</deviceIndex></attachment>`;
    return `<item><networkInterfaceId>${n.id}</networkInterfaceId><subnetId>${n.subnetId}</subnetId><vpcId>${n.vpcId}</vpcId><ownerId>${this.account}</ownerId><requesterManaged>false</requesterManaged><status>in-use</status><sourceDestCheck>${n.sourceDestCheck}</sourceDestCheck><interfaceType>interface</interfaceType><groupSet>${this.groupSet(n.groups)}</groupSet>${attachment}<tagSet>${tagItems(n.tags)}</tagSet></item>`;
  }

  private groupSet(ids: readonly string[]): string {
    return ids
      .map(
        (id) =>
          `<item><groupId>${id}</groupId><groupName>${esc(this.groups.get(id)?.name ?? "unknown")}</groupName></item>`,
      )
      .join("");
  }

  // ---- Auto Scaling ------------------------------------------------------------------------------------------------

  private autoscaling(op: string, f: URLSearchParams, caller: Caller): string {
    const done = (result: string) => queryXml("http://autoscaling.amazonaws.com/doc/2011-01-01/", op, result);
    const groupOf = (): FakeAsg => {
      const a = this.asgs.get(f.get("AutoScalingGroupName") ?? "");
      if (a === undefined) throw new Refusal(400, "ValidationError");
      return a;
    };
    const tagsCtx = (a: FakeAsg): Record<string, string> => {
      const out: Record<string, string> = {};
      for (const [k, v] of a.tags) {
        out[`aws:ResourceTag/${k}`] = v;
        out[`autoscaling:ResourceTag/${k}`] = v;
      }
      return out;
    };
    const activity = (a: FakeAsg) =>
      `<Activities><member><ActivityId>${hex(this.next(), 8)}-0000-4000-8000-${hex(this.next(), 12)}</ActivityId><AutoScalingGroupName>${esc(a.name)}</AutoScalingGroupName><StatusCode>InProgress</StatusCode></member></Activities>`;

    switch (op) {
      case "DescribeAutoScalingInstances": {
        this.check("autoscaling", caller, `autoscaling:${op}`, "*", {});
        const ids = list(f, "InstanceIds.member");
        const items = [...this.asgs.values()]
          .flatMap((a) =>
            [...a.instances].filter(([id]) => ids.includes(id)).map(([id, state]) => [a, id, state] as const),
          )
          .map(
            ([a, id, state]) =>
              `<member><InstanceId>${id}</InstanceId><AutoScalingGroupName>${esc(a.name)}</AutoScalingGroupName><AvailabilityZone>${this.region}a</AvailabilityZone><LifecycleState>${state}</LifecycleState><HealthStatus>HEALTHY</HealthStatus><ProtectedFromScaleIn>false</ProtectedFromScaleIn></member>`,
          )
          .join("");
        return done(`<AutoScalingInstances>${items}</AutoScalingInstances>`);
      }
      case "DescribeAutoScalingGroups": {
        this.check("autoscaling", caller, `autoscaling:${op}`, "*", {});
        const names = list(f, "AutoScalingGroupNames.member");
        const items = names
          .map((n) => this.asgs.get(n))
          .filter((a): a is FakeAsg => a !== undefined)
          .map(
            (a) =>
              `<member><AutoScalingGroupName>${esc(a.name)}</AutoScalingGroupName><AutoScalingGroupARN>${esc(a.arn)}</AutoScalingGroupARN><MinSize>${a.min}</MinSize><MaxSize>${a.max}</MaxSize><DesiredCapacity>${a.desired}</DesiredCapacity><Instances>${[
                ...a.instances,
              ]
                .map(
                  ([id, s]) => `<member><InstanceId>${id}</InstanceId><LifecycleState>${s}</LifecycleState></member>`,
                )
                .join("")}</Instances><Tags>${[...a.tags]
                .map(([k, v]) => `<member><Key>${esc(k)}</Key><Value>${esc(v)}</Value></member>`)
                .join("")}</Tags></member>`,
          )
          .join("");
        return done(`<AutoScalingGroups>${items}</AutoScalingGroups>`);
      }
      case "EnterStandby":
      case "ExitStandby": {
        const a = groupOf();
        this.check("autoscaling", caller, `autoscaling:${op}`, a.arn, tagsCtx(a));
        const ids = list(f, "InstanceIds.member");
        const from = op === "EnterStandby" ? "InService" : "Standby";
        for (const id of ids) if (a.instances.get(id) !== from) throw new Refusal(400, "ValidationError");
        if (op === "EnterStandby") {
          const decrement = f.get("ShouldDecrementDesiredCapacity") === "true";
          if (decrement && a.desired - ids.length < a.min) throw new Refusal(400, "ValidationError");
          for (const id of ids) a.instances.set(id, a.draining === true ? "EnteringStandby" : "Standby");
          if (decrement) a.desired -= ids.length;
          else {
            // The group launches a replacement for each instance taken out of service.
            for (let n = 0; n < ids.length; n++) {
              a.instances.set(`i-${hex(this.next())}`, "Pending");
              a.replacementsLaunched += 1;
            }
          }
        } else {
          if (a.desired + ids.length > a.max) throw new Refusal(400, "ValidationError");
          for (const id of ids) a.instances.set(id, "InService");
          a.desired += ids.length;
        }
        return done(activity(a));
      }
      default:
        throw new Refusal(400, "InvalidAction");
    }
  }
}

// ---- wire helpers ------------------------------------------------------------------------------------------------

function serviceOf(req: HttpRequest): "iam" | "ec2" | "autoscaling" {
  const prefix = req.host.split(".")[0];
  if (prefix === "iam" || prefix === "ec2" || prefix === "autoscaling") return prefix;
  throw new Error("the fake environment answers IAM, EC2 and Auto Scaling only");
}

function answer(status: number, body: string): HttpResponse {
  return {
    status,
    headers: {
      date: new Date().toUTCString(),
      "content-type": "text/xml",
      "x-amzn-requestid": "f00dfeed-0000-4000-8000-000000000000",
    },
    body: Buffer.from(body, "utf8"),
  };
}

function queryXml(ns: string, op: string, result: string): string {
  const body = result === "" ? "" : `<${op}Result>${result}</${op}Result>`;
  return `<${op}Response xmlns="${ns}">${body}<ResponseMetadata><RequestId>f00dfeed-0000-4000-8000-000000000000</RequestId></ResponseMetadata></${op}Response>`;
}

function ec2Xml(op: string, inner: string): string {
  return `<${op}Response xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>f00dfeed-0000-4000-8000-000000000000</requestId>${inner}</${op}Response>`;
}

function errorBody(service: string, code: string): string {
  return service === "ec2"
    ? `<Response><Errors><Error><Code>${code}</Code><Message>${code}</Message></Error></Errors><RequestID>f00dfeed-0000-4000-8000-000000000000</RequestID></Response>`
    : `<ErrorResponse><Error><Type>Sender</Type><Code>${code}</Code><Message>${code}</Message></Error><RequestId>f00dfeed-0000-4000-8000-000000000000</RequestId></ErrorResponse>`;
}

// The values of a numbered list: Prefix.1, Prefix.2, ... in order.
function list(f: URLSearchParams, prefix: string): string[] {
  const out: string[] = [];
  for (let n = 1; f.has(`${prefix}.${n}`); n++) out.push(f.get(`${prefix}.${n}`) as string);
  return out;
}

// Key and value pairs of a numbered list of structures; a value may be absent.
function pairs(f: URLSearchParams, prefix: string, key: string, value: string): Array<[string, string | undefined]> {
  const out: Array<[string, string | undefined]> = [];
  for (let n = 1; f.has(`${prefix}.${n}.${key}`); n++) {
    out.push([f.get(`${prefix}.${n}.${key}`) as string, f.get(`${prefix}.${n}.${value}`) ?? undefined]);
  }
  return out;
}

// Tags whose value is required: an absent value is the empty string, as AWS reads it.
function valued(p: Array<[string, string | undefined]>): Array<[string, string]> {
  return p.map(([k, v]) => [k, v ?? ""]);
}

function filtersOf(f: URLSearchParams): Array<[string, string[]]> {
  const out: Array<[string, string[]]> = [];
  for (let n = 1; f.has(`Filter.${n}.Name`); n++)
    out.push([f.get(`Filter.${n}.Name`) as string, list(f, `Filter.${n}.Value`)]);
  return out;
}

function tagMembers(tags: ReadonlyMap<string, string>): string {
  return [...tags].map(([k, v]) => `<member><Key>${esc(k)}</Key><Value>${esc(v)}</Value></member>`).join("");
}

function tagItems(tags: ReadonlyMap<string, string>): string {
  return [...tags].map(([k, v]) => `<item><key>${esc(k)}</key><value>${esc(v)}</value></item>`).join("");
}

function metadataXml(m: MetadataOptions, state: string): string {
  return `<state>${state}</state><httpTokens>${m.httpTokens}</httpTokens><httpPutResponseHopLimit>${m.httpPutResponseHopLimit}</httpPutResponseHopLimit><httpEndpoint>${m.httpEndpoint}</httpEndpoint><httpProtocolIpv6>${m.httpProtocolIpv6}</httpProtocolIpv6><instanceMetadataTags>${m.instanceMetadataTags}</instanceMetadataTags>`;
}

function boundaryXml(boundary: string | null): string {
  return boundary === null
    ? ""
    : `<PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType><PermissionsBoundaryArn>${esc(boundary)}</PermissionsBoundaryArn></PermissionsBoundary>`;
}

function roleXml(r: FakeRole): string {
  return `<AssumeRolePolicyDocument>%7B%22Statement%22%3A%5B%5D%7D</AssumeRolePolicyDocument><Path>${esc(r.path)}</Path><RoleName>${esc(r.name)}</RoleName><RoleId>${r.id}</RoleId><Arn>${esc(r.arn)}</Arn><CreateDate>2026-01-01T00:00:00Z</CreateDate><MaxSessionDuration>${r.maxSessionDuration}</MaxSessionDuration>${boundaryXml(r.boundary)}<Tags>${tagMembers(r.tags)}</Tags>`;
}

function userXml(u: FakeUser): string {
  return `<Path>${esc(u.path)}</Path><UserName>${esc(u.name)}</UserName><UserId>${u.id}</UserId><Arn>${esc(u.arn)}</Arn><CreateDate>2026-01-01T00:00:00Z</CreateDate>${boundaryXml(u.boundary)}<Tags>${tagMembers(u.tags)}</Tags>`;
}

function policyXml(p: FakePolicy, attachments: number): string {
  return `<PolicyName>${esc(p.name)}</PolicyName><PolicyId>${p.id}</PolicyId><Arn>${esc(p.arn)}</Arn><Path>${esc(p.path)}</Path><DefaultVersionId>${p.version}</DefaultVersionId><AttachmentCount>${attachments}</AttachmentCount><IsAttachable>true</IsAttachable><CreateDate>2026-01-01T00:00:00Z</CreateDate><UpdateDate>2026-01-01T00:00:00Z</UpdateDate>`;
}
