import { CloudTrailClient, LookupEventsCommand } from "@aws-sdk/client-cloudtrail";
import * as Iam from "@aws-sdk/client-iam";
import { AssumeRoleCommand, GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { parseCanonical } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { s3ClientOf } from "../../aws/s3-client.js";
import { queryClient } from "../../awslite/query.js";
import { struct } from "../../awslite/shape.js";
import type { Credentials } from "../../awslite/sigv4.js";
import { cloudFormationClient } from "../../awslite/svc/cloudformation.js";
import { clientOptions } from "../../awslite/svc/service.js";
import { readOnlyDefendS3 } from "../../cli/defend-store.js";
import { createRequestHandler } from "../../net/http.js";
import { loadLedger } from "../../verifier/ledger.js";
import { DefendStore, LEDGER_PREFIX } from "../../verifier/store.js";
import type { DrillNames } from "./names.js";
import type { CallerSession, IamAnswer, ObserverPort, Params, RunPorts, StackPort, TrailLookup } from "./ports.js";
import type { Read, TrailEvent } from "./records.js";
import { isoS, readTrail } from "./records.js";

// The drill's ports over AWS, with the person's own session from the environment (a named profile on our box). The
// caller's sessions are STS sessions of the run's caller role with the run's source identity; the probe is one GetUser
// made with a decoy key. Every IAM call the script makes is one of the commands below, by name, so no call outside the
// script can be sent through here.

type Ctor = new (input: never) => Iam.$Command<never, never, Iam.IAMClientResolvedConfig>;
const IAM_OPS: Readonly<Record<string, Ctor>> = {
  GetAccountSummary: Iam.GetAccountSummaryCommand as never,
  ListAccountAliases: Iam.ListAccountAliasesCommand as never,
  GetAccountPasswordPolicy: Iam.GetAccountPasswordPolicyCommand as never,
  ListUsers: Iam.ListUsersCommand as never,
  ListRoles: Iam.ListRolesCommand as never,
  ListGroups: Iam.ListGroupsCommand as never,
  ListPolicies: Iam.ListPoliciesCommand as never,
  ListInstanceProfiles: Iam.ListInstanceProfilesCommand as never,
  ListSAMLProviders: Iam.ListSAMLProvidersCommand as never,
  ListOpenIDConnectProviders: Iam.ListOpenIDConnectProvidersCommand as never,
  ListVirtualMFADevices: Iam.ListVirtualMFADevicesCommand as never,
  ListServerCertificates: Iam.ListServerCertificatesCommand as never,
  GetRole: Iam.GetRoleCommand as never,
  ListAttachedRolePolicies: Iam.ListAttachedRolePoliciesCommand as never,
  ListRolePolicies: Iam.ListRolePoliciesCommand as never,
  ListRoleTags: Iam.ListRoleTagsCommand as never,
  GetPolicy: Iam.GetPolicyCommand as never,
  ListPolicyVersions: Iam.ListPolicyVersionsCommand as never,
  ListPolicyTags: Iam.ListPolicyTagsCommand as never,
  ListEntitiesForPolicy: Iam.ListEntitiesForPolicyCommand as never,
  CreateUser: Iam.CreateUserCommand as never,
  CreateAccessKey: Iam.CreateAccessKeyCommand as never,
  CreateRole: Iam.CreateRoleCommand as never,
};

interface SdkError {
  readonly name?: string;
  readonly message?: string;
  readonly $metadata?: { readonly requestId?: string };
}

async function answer(send: () => Promise<unknown>): Promise<IamAnswer> {
  try {
    const out = (await send()) as Record<string, unknown> & { $metadata?: { requestId?: string } };
    return { ok: true, request_id: out.$metadata?.requestId ?? null, value: out };
  } catch (e) {
    const x = e as SdkError;
    if (typeof x.name !== "string") throw e;
    // SDK and query responses spell the same missing IAM entity differently.
    const code = x.name === "NoSuchEntityException" ? "NoSuchEntity" : x.name;
    return { ok: false, request_id: x.$metadata?.requestId ?? null, code, message: x.message ?? "" };
  }
}

export interface AwsDrillOptions {
  readonly region: string;
  readonly names: DrillNames;
  readonly env?: NodeJS.ProcessEnv;
}

/** What preflight reads live with the person's session. */
export interface LiveReads {
  readonly caller_identity_arn: string;
  readonly iam_summary: { Users: number; UsersQuota: number; Roles: number; RolesQuota: number };
  readonly leftovers: { readonly objects: readonly string[]; readonly stacks: readonly string[] };
}

export function awsRunPorts(o: AwsDrillOptions): RunPorts & { readonly live: () => Promise<LiveReads> } {
  const env = o.env ?? process.env;
  const handler = createRequestHandler(env);
  const region = o.region;
  const n = o.names;
  const iam = new Iam.IAMClient({ region, requestHandler: handler });
  const sts = new STSClient({ region, requestHandler: handler });
  let creds: Credentials | null = null;
  const fresh = async (): Promise<void> => {
    const c = await iam.config.credentials();
    creds = { accessKeyId: c.accessKeyId, secretAccessKey: c.secretAccessKey, sessionToken: c.sessionToken };
  };
  const svc = { region, credentials: (): Credentials => creds as Credentials };
  const cfn = cloudFormationClient(svc);
  const raw = queryClient({ ...clientOptions("cloudformation", svc), version: "2010-05-15", flavor: "query" });

  const stack: StackPort = {
    async createChangeSet(name, templateBody, token) {
      await fresh();
      const r = await cfn.createChangeSet({
        StackName: name,
        ChangeSetName: `${name}-create`,
        ChangeSetType: "CREATE",
        ClientToken: token,
        Capabilities: ["CAPABILITY_NAMED_IAM"],
        Tags: [],
        Parameters: [],
        Description: `Warden test run ${n.run}`,
        IncludeNestedStacks: false,
        TemplateBody: templateBody,
      });
      return { id: r.id, stack_id: r.stackId };
    },
    async describeChangeSet(id) {
      for (let i = 0; i < 60; i++) {
        await fresh();
        const d = await cfn.describeChangeSet(id, null);
        if (!/PENDING|IN_PROGRESS/.test(d.status))
          return {
            status: d.status,
            rows: d.changes.map((c) => ({ logical: c.logicalId, type: c.resourceType, action: c.action })),
          };
        await new Promise((r) => setTimeout(r, 5000));
      }
      return { status: "TIMED_OUT", rows: [] };
    },
    async executeChangeSet(id, token) {
      await fresh();
      await cfn.executeChangeSet(id, token);
    },
    async deleteChangeSet(id) {
      await fresh();
      await cfn.deleteChangeSet(id);
    },
    async status(stackId) {
      await fresh();
      try {
        return (await cfn.describeStacks(stackId, null)).items[0]?.stackStatus ?? null;
      } catch (e) {
        if ((e as SdkError).name === "ValidationError") return null;
        throw e;
      }
    },
    async resources(stackId) {
      const out: { logical: string; type: string; physical: string | null }[] = [];
      let token: string | null = null;
      do {
        await fresh();
        const page = await cfn.listStackResources(stackId, token);
        for (const x of page.items)
          out.push({ logical: x.logicalResourceId, type: x.resourceType, physical: x.physicalResourceId });
        token = page.next ?? null;
      } while (token !== null);
      return out;
    },
    async deleteStack(stackId, token) {
      // Only this run's own stack, which has no service role: the id CloudFormation gave at its create.
      if (!stackId.startsWith(n.stack_id_prefix)) throw new Error("not this test run's stack");
      await fresh();
      await raw.call("DeleteStack", { StackName: stackId, ClientRequestToken: token }, struct({}));
    },
  };

  const observer: ObserverPort = {
    async keys(user) {
      const a = await answer(() => iam.send(new Iam.ListAccessKeysCommand({ UserName: user })));
      if (!a.ok) return a.code === "NoSuchEntity" ? "gone" : Promise.reject(new Error(a.code));
      const ks = (a.value.AccessKeyMetadata ?? []) as { AccessKeyId?: string; Status?: string }[];
      return ks.map((k) => ({ id: k.AccessKeyId ?? "", status: k.Status === "Inactive" ? "Inactive" : "Active" }));
    },
    async policies(kind, name) {
      const list = await answer(() =>
        kind === "user"
          ? iam.send(new Iam.ListAttachedUserPoliciesCommand({ UserName: name }))
          : iam.send(new Iam.ListAttachedRolePoliciesCommand({ RoleName: name })),
      );
      if (!list.ok) return list.code === "NoSuchEntity" ? "gone" : Promise.reject(new Error(list.code));
      const get = await answer(() =>
        kind === "user"
          ? iam.send(new Iam.GetUserCommand({ UserName: name }))
          : iam.send(new Iam.GetRoleCommand({ RoleName: name })),
      );
      if (!get.ok) return get.code === "NoSuchEntity" ? "gone" : Promise.reject(new Error(get.code));
      const who = (get.value.User ?? get.value.Role) as { PermissionsBoundary?: { PermissionsBoundaryArn?: string } };
      const attached = ((list.value.AttachedPolicies ?? []) as { PolicyArn?: string }[]).map((p) => p.PolicyArn ?? "");
      return { attached, boundary: who.PermissionsBoundary?.PermissionsBoundaryArn ?? null };
    },
    async trust(name) {
      const a = await answer(() => iam.send(new Iam.GetRoleCommand({ RoleName: name })));
      if (!a.ok) return Promise.reject(new Error(a.code));
      const doc = (a.value.Role as { AssumeRolePolicyDocument?: string } | undefined)?.AssumeRolePolicyDocument;
      if (doc === undefined) return Promise.reject(new Error("GetRole named no trust policy"));
      // IAM answers the document URL-encoded.
      return JSON.parse(decodeURIComponent(doc)) as unknown;
    },
    async list(kind, path) {
      const out: { name: string; arn: string }[] = [];
      let marker: string | undefined;
      do {
        const a = await answer(() =>
          kind === "users"
            ? iam.send(new Iam.ListUsersCommand({ PathPrefix: path, Marker: marker }))
            : kind === "roles"
              ? iam.send(new Iam.ListRolesCommand({ PathPrefix: path, Marker: marker }))
              : iam.send(new Iam.ListPoliciesCommand({ PathPrefix: path, Scope: "Local", Marker: marker })),
        );
        if (!a.ok) throw new Error(`${kind} under ${path}: ${a.code}`);
        const rows = (a.value.Users ?? a.value.Roles ?? a.value.Policies ?? []) as Record<string, string>[];
        out.push(...rows.map((x) => ({ name: x.UserName ?? x.RoleName ?? x.PolicyName ?? "", arn: x.Arn ?? "" })));
        marker = a.value.IsTruncated === true ? (a.value.Marker as string | undefined) : undefined;
      } while (marker !== undefined);
      return out;
    },
    deleteKey: (user, id) =>
      answer(() => iam.send(new Iam.DeleteAccessKeyCommand({ UserName: user, AccessKeyId: id }))),
    deleteUser: (name) => answer(() => iam.send(new Iam.DeleteUserCommand({ UserName: name }))),
    deleteRole: (name) => answer(() => iam.send(new Iam.DeleteRoleCommand({ RoleName: name }))),
  };

  return {
    clock: {
      now: () => Date.now(),
      sleepUntil: (ms) => new Promise((r) => setTimeout(r, Math.max(0, ms - Date.now()))),
    },
    stack,
    observer,
    async assume(session): Promise<CallerSession> {
      const r = await sts.send(
        new AssumeRoleCommand({
          RoleArn: n.caller_role_arn,
          RoleSessionName: session,
          SourceIdentity: n.source_identity,
          DurationSeconds: 3600,
        }),
      );
      const c = r.Credentials;
      if (c?.AccessKeyId === undefined || c.SecretAccessKey === undefined) throw new Error("STS gave no credentials");
      const as = new Iam.IAMClient({
        region,
        requestHandler: handler,
        credentials: { accessKeyId: c.AccessKeyId, secretAccessKey: c.SecretAccessKey, sessionToken: c.SessionToken },
      });
      return {
        call(op: string, params: Params) {
          const C = IAM_OPS[op];
          if (C === undefined) throw new Error(`${op} is not a scripted call`);
          return answer(() => as.send(new C(params as never)));
        },
      };
    },
    async probe(key) {
      const as = new Iam.IAMClient({
        region,
        requestHandler: handler,
        credentials: { accessKeyId: key.id, secretAccessKey: key.secret },
        maxAttempts: 1,
      });
      const a = await answer(() => as.send(new Iam.GetUserCommand({})));
      return a.ok ? null : a.code;
    },
    async live() {
      const me = await sts.send(new GetCallerIdentityCommand({}));
      const sum = (await iam.send(new Iam.GetAccountSummaryCommand({}))).SummaryMap ?? {};
      const objects = [
        ...(await observer.list("users", "/wd-drill/")),
        ...(await observer.list("roles", "/wd-drill/")),
        ...(await observer.list("policies", "/wd-drill/")),
      ].map((x) => x.arn);
      await fresh();
      const stacks: string[] = [];
      let token: string | null = null;
      do {
        const page = await cfn.listStacks(token);
        for (const x of page.items) if (x.stackName.startsWith("wd-drill-")) stacks.push(x.stackName);
        token = page.next ?? null;
      } while (token !== null);
      return {
        caller_identity_arn: me.Arn ?? "",
        iam_summary: {
          Users: sum.Users ?? 0,
          UsersQuota: sum.UsersQuota ?? 0,
          Roles: sum.Roles ?? 0,
          RolesQuota: sum.RolesQuota ?? 0,
        },
        leftovers: { objects, stacks },
      };
    },
  };
}

/** CloudTrail's event history over the person's session, one client per Region, every page. */
export function awsTrailLookup(o: { readonly env?: NodeJS.ProcessEnv }): TrailLookup {
  const handler = createRequestHandler(o.env ?? process.env);
  const clients = new Map<string, CloudTrailClient>();
  return {
    async lookup(region, q, fromMs, toMs) {
      let ct = clients.get(region);
      if (ct === undefined) {
        ct = new CloudTrailClient({ region, requestHandler: handler });
        clients.set(region, ct);
      }
      const out: TrailEvent[] = [];
      let token: string | undefined;
      try {
        do {
          const r = await ct.send(
            new LookupEventsCommand({
              StartTime: new Date(fromMs),
              EndTime: new Date(toMs),
              LookupAttributes: [{ AttributeKey: q.key, AttributeValue: q.value }],
              NextToken: token,
              MaxResults: 50,
            }),
          );
          for (const e of r.Events ?? [])
            if (e.CloudTrailEvent !== undefined) out.push(JSON.parse(e.CloudTrailEvent) as TrailEvent);
          token = r.NextToken;
          // LookupEvents answers two calls a second per account and Region.
          if (token !== undefined) await new Promise((res) => setTimeout(res, 600));
        } while (token !== undefined);
      } catch (e) {
        throw new Error(`${region}: ${(e as SdkError).name ?? "LookupEvents failed"}`);
      }
      return out;
    },
  };
}

/** CloudTrail over [from, to] for this run: IAM and STS from the partition's global Region, writes from its Region. */
export function awsTrail(o: AwsDrillOptions, fromMs: number, toMs: number): Promise<Read<TrailEvent>> {
  return readTrail(awsTrailLookup(o), o.names.partition, [o.names.region], fromMs, toMs);
}

/** One install per estate: its state keys all sit under `wardensec/<this name>/` (verifier/store.ts). */
const INSTALL_NAME = "wardensec";

/**
 * Defend's whole ledger from the install's state bucket, with the person's session: the verifier's own load (every
 * entry, the chain, the head, no delete marker or extra version), then every entry as stored, for ledger.ts to check
 * again and read.
 */
export async function awsDefendLedger(o: AwsDrillOptions & { readonly bucket: string }): Promise<Read<Json>> {
  const s3 = s3ClientOf({ region: o.region, requestHandler: createRequestHandler(o.env ?? process.env) });
  const store = new DefendStore({ s3: readOnlyDefendS3(s3), bucket: o.bucket, instance: INSTALL_NAME });
  try {
    const loaded = await loadLedger(store);
    if (!loaded.ok) return { read_at: null, unread: `Defend's ledger: ${loaded.reason}` };
    const scan = await store.scan([LEDGER_PREFIX]);
    if (scan.tampered.length > 0) return { read_at: null, unread: "Defend's ledger: tampered" };
    const out: Json[] = [];
    for (const key of scan.keys) {
      const got = await store.read(key);
      if (got.state !== "present") return { read_at: null, unread: `Defend's ledger: ${key} ${got.state}` };
      const parsed = parseCanonical(got.text);
      if (!parsed.ok) return { read_at: null, unread: `Defend's ledger: ${key} is not canonical JSON` };
      out.push(parsed.value);
    }
    return { read_at: isoS(Date.now()), items: out };
  } catch (e) {
    return { read_at: null, unread: (e as SdkError).name ?? "the ledger could not be read" };
  } finally {
    s3.destroy();
  }
}
