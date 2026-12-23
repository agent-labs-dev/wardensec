import {
  GenerateCredentialReportCommand,
  GetAccessKeyLastUsedCommand,
  GetAccountAuthorizationDetailsCommand,
  GetAccountPasswordPolicyCommand,
  GetAccountSummaryCommand,
  GetCredentialReportCommand,
  GetOpenIDConnectProviderCommand,
  GetSAMLProviderCommand,
  ListAccessKeysCommand,
  ListInstanceProfilesCommand,
  ListOpenIDConnectProvidersCommand,
  ListPolicyVersionsCommand,
  ListSAMLProvidersCommand,
  ListVirtualMFADevicesCommand,
} from "@aws-sdk/client-iam";
import { z } from "zod";
import type { ControlResult } from "../../model/control.js";
import { type ApiName, type IamAction, type JsonValue, sha256Hex } from "../../model/primitives.js";
import { evalC3 } from "../controls.js";
import { ReceiptBuilder } from "../receipt.js";
import { jsonReady, pageBytes, pageDigest, withoutMetadata } from "./json.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  FANOUT_HALTING,
  type PageEnvelope,
  paginate,
  type RequestParams,
  rawPage,
  type SingleSpec,
} from "./paginate.js";
import type { CollectorDeps, CollectorResult, PageSink, ScopeContext } from "./types.js";

// iam collector (catalog, global scope, <GLOBAL_REGION> only [I4]): GetAccountAuthorizationDetails,
// ListInstanceProfiles, credential report, ListAccessKeys + GetAccessKeyLastUsed, GetAccountSummary,
// ListVirtualMFADevices, OIDC/SAML providers, ListPolicyVersions, GetAccountPasswordPolicy.

const GAAD_MAX_ITEMS = 1000;
// IAM's page cap for ListInstanceProfiles: one call per thousand profiles.
const INSTANCE_PROFILES_MAX_ITEMS = 1000;
export const CREDENTIAL_REPORT_POLL = { attempts: 10, interval_ms: 2000 };

export interface IamOptions {
  credential_report_poll?: { attempts: number; interval_ms: number };
}

export interface IamCounts {
  users: number;
  groups: number;
  roles: number;
  instance_profiles: number;
  policies: number;
  access_keys: number;
  credential_report_rows: number;
  virtual_mfa_devices: number;
  oidc_providers: number;
  saml_providers: number;
}

export interface IamResult extends CollectorResult {
  counts: IamCounts;
  c3: ControlResult;
}

// Boundary schemas: loose so the page keeps every field, typed where the collector reads.
const Marked = {
  IsTruncated: z.boolean().optional(),
  Marker: z.string().min(1).optional(),
};
function validMarker(page: { IsTruncated?: boolean | undefined; Marker?: string | undefined }): boolean {
  return page.IsTruncated === true ? page.Marker !== undefined : page.Marker === undefined;
}
const GaadPage = z
  .looseObject({
    UserDetailList: z.array(z.looseObject({ UserName: z.string().optional() })).optional(),
    GroupDetailList: z.array(z.looseObject({})).optional(),
    RoleDetailList: z.array(z.looseObject({})).optional(),
    Policies: z
      .array(z.looseObject({ Arn: z.string().optional(), PolicyVersionList: z.array(z.unknown()).optional() }))
      .optional(),
    ...Marked,
  })
  .refine(validMarker);
type GaadPage = z.infer<typeof GaadPage>;
const GenerateReport = z.looseObject({ State: z.string().optional() });
const CredentialReport = z.looseObject({
  Content: z.instanceof(Uint8Array).optional(),
  ReportFormat: z.string().optional(),
  GeneratedTime: z.date().optional(),
});
const AccessKeysPage = z
  .looseObject({
    AccessKeyMetadata: z.array(
      z.looseObject({
        AccessKeyId: z.string().min(1),
        UserName: z.string().min(1),
        Status: z.enum(["Active", "Inactive", "Expired"]).optional().catch(undefined),
      }),
    ),
    ...Marked,
  })
  .refine(validMarker);
type AccessKeysPage = z.infer<typeof AccessKeysPage>;
const InstanceProfilesPage = z
  .looseObject({ InstanceProfiles: z.array(z.looseObject({})).optional(), ...Marked })
  .refine(validMarker);
type InstanceProfilesPage = z.infer<typeof InstanceProfilesPage>;
const LastUsed = z.looseObject({ AccessKeyLastUsed: z.looseObject({}).optional() });
const Summary = z.looseObject({ SummaryMap: z.record(z.string(), z.number()).optional() });
const VirtualMfaPage = z
  .looseObject({ VirtualMFADevices: z.array(z.looseObject({})).optional(), ...Marked })
  .refine(validMarker);
type VirtualMfaPage = z.infer<typeof VirtualMfaPage>;
const OidcList = z.looseObject({
  OpenIDConnectProviderList: z.array(z.looseObject({ Arn: z.string().optional() })).optional(),
});
const OidcGet = z.looseObject({});
const SamlList = z.looseObject({ SAMLProviderList: z.array(z.looseObject({ Arn: z.string().optional() })).optional() });
const SamlGet = z.looseObject({ SAMLMetadataDocument: z.string().optional() });
const PolicyVersionsPage = z.looseObject({ Versions: z.array(z.unknown()).optional(), ...Marked }).refine(validMarker);
type PolicyVersionsPage = z.infer<typeof PolicyVersionsPage>;
const PasswordPolicy = z.looseObject({ PasswordPolicy: z.looseObject({}).optional() });

// Fields that would carry secret material if a response ever included them; removed at the boundary.
const MFA_CONTENT_FIELDS = ["Base32StringSeed", "QRCodePNG"] as const;

function marker(out: { IsTruncated?: boolean | undefined; Marker?: string | undefined }): string | undefined {
  return out.IsTruncated ? out.Marker : undefined;
}

function isLocalPolicy(arn: string | undefined, account: string): boolean {
  return arn?.includes(`:iam::${account}:policy/`) === true;
}

// A policy this account does not own — AWS-managed, or another account's — keeps its default version alone.
function pruneForeignPolicyVersions(page: Record<string, unknown>, account: string): Record<string, unknown> {
  const policies = page.Policies;
  if (!Array.isArray(policies)) return page;
  return {
    ...page,
    Policies: policies.map((p: unknown) => {
      if (typeof p !== "object" || p === null) return p;
      const policy = p as { Arn?: string; DefaultVersionId?: unknown; PolicyVersionList?: unknown };
      if (isLocalPolicy(policy.Arn, account) || !Array.isArray(policy.PolicyVersionList)) return p;
      // The default by its flag, or by the policy's DefaultVersionId; a list that names no default is kept whole rather
      // than emptied — the document is the read, and losing it is worse than carrying it.
      const kept = policy.PolicyVersionList.filter((v: unknown) => {
        const version = v as { IsDefaultVersion?: unknown; VersionId?: unknown } | null;
        return (
          version?.IsDefaultVersion === true ||
          (typeof policy.DefaultVersionId === "string" && version?.VersionId === policy.DefaultVersionId)
        );
      });
      return kept.length === 0 ? p : { ...policy, PolicyVersionList: kept };
    }),
  };
}

// Minimal RFC 4180 reader for the credential report: header row → objects; quoted fields honoured.
export function parseCsv(text: string): Record<string, string>[] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 1;
        } else quoted = false;
      } else field += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i += 1;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else field += ch;
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  const [header, ...body] = rows;
  if (header === undefined) return [];
  return body
    .filter((r) => r.some((c) => c.length > 0))
    .map((r) => Object.fromEntries(header.map((h, i) => [h, r[i] ?? ""])));
}

export const ROOT_REPORT_USER = "<root_account>";

class Emitter {
  private readonly pageNo = new Map<ApiName, number>();
  constructor(
    private readonly ctx: ScopeContext,
    private readonly sink: PageSink,
  ) {}

  // Pages are numbered per API within the scope so per-entity single calls stay distinguishable.
  async emit<O>(api: ApiName, request: RequestParams, env: PageEnvelope<O>): Promise<void> {
    const n = (this.pageNo.get(api) ?? 0) + 1;
    this.pageNo.set(api, n);
    await this.sink(rawPage("iam", this.ctx, { api, request }, { ...env, page: n }));
  }
}

export async function collectIam(
  ctx: ScopeContext,
  deps: CollectorDeps,
  sink: PageSink,
  opts: IamOptions = {},
): Promise<IamResult> {
  if (ctx.region !== "global") throw new RangeError("iam collector runs on the global scope only (I4)");
  const client = deps.clients.iam(ctx.account);
  const receipt = new ReceiptBuilder("iam", { account: ctx.account, region: "global" }, ctx.clock);
  const emitter = new Emitter(ctx, sink);
  const bucket = `iam/${ctx.account}`;
  const poll = opts.credential_report_poll ?? CREDENTIAL_REPORT_POLL;
  const counts: IamCounts = {
    users: 0,
    groups: 0,
    roles: 0,
    instance_profiles: 0,
    policies: 0,
    access_keys: 0,
    credential_report_rows: 0,
    virtual_mfa_devices: 0,
    oidc_providers: 0,
    saml_providers: 0,
  };
  const budgetLeft = (): boolean => {
    if (ctx.budget.api_calls.remaining > 0) return true;
    receipt.partial("BudgetExhausted");
    receipt.undrained();
    return false;
  };
  const single = async <O extends object>(
    spec: SingleSpec<O>,
    action: IamAction,
    handle: (env: PageEnvelope<O>) => Promise<void> | void,
  ): Promise<"ok" | "not_found" | "failed"> => {
    if (!budgetLeft()) return "failed";
    const r = await callOnce(ctx, receipt, spec);
    if (r.ok) {
      await handle(r.env);
      return "ok";
    }
    if (r.stop === "NotFound") return "not_found";
    absorbSingle(receipt, r, { action });
    return "failed";
  };

  // 1. GetAccountAuthorizationDetails: the primary read; denied ⇒ FAILED(AccessDenied).
  const users: { name: string; id: string }[] = [];
  const policiesNeedingVersions: string[] = [];
  const gaadRequest: RequestParams = { MaxItems: GAAD_MAX_ITEMS };
  const gaad = await paginate<GaadPage>(
    ctx,
    receipt,
    {
      api: "iam:GetAccountAuthorizationDetails",
      bucket,
      request: gaadRequest,
      send: async (m) =>
        GaadPage.parse(
          await client.send(new GetAccountAuthorizationDetailsCommand({ MaxItems: GAAD_MAX_ITEMS, Marker: m })),
        ),
      rejectRepeatedTokens: true,
      nextToken: marker,
      items: (o) =>
        (o.UserDetailList?.length ?? 0) +
        (o.GroupDetailList?.length ?? 0) +
        (o.RoleDetailList?.length ?? 0) +
        (o.Policies?.length ?? 0),
      body: (o) => pruneForeignPolicyVersions(withoutMetadata(o), ctx.account),
    },
    async (env) => {
      const o = env.out;
      counts.users += o.UserDetailList?.length ?? 0;
      counts.groups += o.GroupDetailList?.length ?? 0;
      counts.roles += o.RoleDetailList?.length ?? 0;
      counts.policies += o.Policies?.length ?? 0;
      for (const u of o.UserDetailList ?? [])
        if (u.UserName !== undefined)
          users.push({ name: u.UserName, id: typeof u.Arn === "string" && u.Arn !== "" ? u.Arn : u.UserName });
      for (const p of o.Policies ?? []) {
        if (isLocalPolicy(p.Arn, ctx.account) && (p.PolicyVersionList?.length ?? 0) === 0 && p.Arn !== undefined) {
          policiesNeedingVersions.push(p.Arn);
        }
      }
      await emitter.emit("iam:GetAccountAuthorizationDetails", gaadRequest, env);
    },
  );
  absorb(receipt, gaad, { primary: true, action: "iam:GetAccountAuthorizationDetails" });
  if (receipt.isFailed) {
    return {
      receipt: receipt.finish(),
      counts,
      c3: evalC3({
        account: ctx.account,
        credential_report_users: null,
        authorization_details_users: null,
        authorization_details_exhausted: false,
      }),
    };
  }

  // 1b. Instance profiles. GAAD lists a profile only inside the role it holds, so one that holds none is visible here
  // alone (V-041).
  if (budgetLeft()) {
    const profilesRequest: RequestParams = { MaxItems: INSTANCE_PROFILES_MAX_ITEMS };
    const profiles = await paginate<InstanceProfilesPage>(
      ctx,
      receipt,
      {
        api: "iam:ListInstanceProfiles",
        bucket,
        request: profilesRequest,
        send: async (m) =>
          InstanceProfilesPage.parse(
            await client.send(new ListInstanceProfilesCommand({ MaxItems: INSTANCE_PROFILES_MAX_ITEMS, Marker: m })),
          ),
        nextToken: marker,
        items: (o) => o.InstanceProfiles?.length ?? 0,
      },
      async (env) => {
        counts.instance_profiles += env.out.InstanceProfiles?.length ?? 0;
        await emitter.emit("iam:ListInstanceProfiles", profilesRequest, env);
      },
    );
    absorb(receipt, profiles, { action: "iam:ListInstanceProfiles" });
  }

  // 2. Credential report: generate until COMPLETE, then read; the CSV is parsed at the boundary.
  let reportUsers: number | null = null;
  let generated = false;
  let polls = 0;
  let pollFailed = false;
  for (let attempt = 0; attempt < poll.attempts && budgetLeft(); attempt += 1) {
    polls += 1;
    const r = await callOnce(ctx, receipt, {
      api: "iam:GenerateCredentialReport",
      bucket,
      request: {},
      send: async () => GenerateReport.parse(await client.send(new GenerateCredentialReportCommand({}))),
      items: () => 0,
    });
    if (!r.ok) {
      absorbSingle(receipt, r, { action: "iam:GenerateCredentialReport" });
      pollFailed = true;
      break;
    }
    if (r.env.out.State === "COMPLETE") {
      generated = true;
      break;
    }
    if (attempt + 1 < poll.attempts) await ctx.clock.sleep(poll.interval_ms);
  }
  if (generated) {
    let rows: Record<string, string>[] = [];
    const status = await single(
      {
        api: "iam:GetCredentialReport",
        bucket,
        request: {},
        send: async () => CredentialReport.parse(await client.send(new GetCredentialReportCommand({}))),
        body: (o) => {
          rows = o.Content === undefined ? [] : parseCsv(Buffer.from(o.Content).toString("utf8"));
          return { ReportFormat: o.ReportFormat ?? null, GeneratedTime: o.GeneratedTime ?? null, Rows: rows };
        },
        items: () => rows.length,
      },
      "iam:GetCredentialReport",
      (env) => emitter.emit("iam:GetCredentialReport", {}, env),
    );
    if (status === "ok") {
      counts.credential_report_rows = rows.length;
      reportUsers = rows.filter((r) => r.user !== ROOT_REPORT_USER).length;
    } else if (status === "not_found") {
      receipt.error("iam:GetCredentialReport", "CredentialReportNotPresent");
      receipt.partial("Timeout");
    }
  } else if (polls === poll.attempts && !pollFailed) {
    // Every poll ran and the report never reached COMPLETE; a budget cut is already its own reason.
    receipt.error("iam:GenerateCredentialReport", "CredentialReportNotReady");
    receipt.partial("Timeout");
  }

  // 3. Access keys per user, last-used per key.
  let lastUsedHalted = false;
  for (const { name: userName, id } of users) {
    if (!budgetLeft()) break;
    const keys: string[] = [];
    const listed = await paginate<AccessKeysPage>(
      ctx,
      receipt,
      {
        api: "iam:ListAccessKeys",
        listedResource: id,
        bucket,
        request: {},
        send: async (m) =>
          AccessKeysPage.refine((page) => page.AccessKeyMetadata.every((key) => key.UserName === userName)).parse(
            await client.send(new ListAccessKeysCommand({ UserName: userName, Marker: m })),
          ),
        rejectRepeatedTokens: true,
        nextToken: marker,
        items: (o) => o.AccessKeyMetadata.length,
      },
      async (env) => {
        for (const key of env.out.AccessKeyMetadata) keys.push(key.AccessKeyId);
        await emitter.emit("iam:ListAccessKeys", {}, env);
      },
    );
    if (listed.stop !== "NotFound") absorb(receipt, listed, { action: "iam:ListAccessKeys" });
    if (listed.stop === "AccessDenied") break;
    counts.access_keys += keys.length;
    for (const keyId of keys) {
      if (lastUsedHalted || !budgetLeft()) {
        lastUsedHalted = true;
        receipt.pagesSkipped(1);
        continue;
      }
      const r = await callOnce(ctx, receipt, {
        api: "iam:GetAccessKeyLastUsed",
        listedResource: keyId,
        bucket,
        request: {},
        send: async () => LastUsed.parse(await client.send(new GetAccessKeyLastUsedCommand({ AccessKeyId: keyId }))),
        body: (o) => ({ ...withoutMetadata(o), AccessKeyId: keyId }),
      });
      if (r.ok) {
        await emitter.emit("iam:GetAccessKeyLastUsed", {}, r.env);
        continue;
      }
      if (r.stop === "NotFound") continue;
      absorbSingle(receipt, r, { action: "iam:GetAccessKeyLastUsed" });
      if (FANOUT_HALTING.has(r.stop)) {
        lastUsedHalted = true;
        receipt.pagesSkipped(1);
      }
    }
  }

  // 4. Account summary (root keys, MFA counters for V-022).
  await single(
    {
      api: "iam:GetAccountSummary",
      bucket,
      request: {},
      send: async () => Summary.parse(await client.send(new GetAccountSummaryCommand({}))),
    },
    "iam:GetAccountSummary",
    (env) => emitter.emit("iam:GetAccountSummary", {}, env),
  );

  // 5. Virtual MFA devices; seed and QR fields never leave the boundary.
  if (budgetLeft()) {
    const mfa = await paginate<VirtualMfaPage>(
      ctx,
      receipt,
      {
        api: "iam:ListVirtualMFADevices",
        bucket,
        request: {},
        send: async (m) => VirtualMfaPage.parse(await client.send(new ListVirtualMFADevicesCommand({ Marker: m }))),
        nextToken: marker,
        items: (o) => o.VirtualMFADevices?.length ?? 0,
        body: (o) => ({
          ...withoutMetadata(o),
          VirtualMFADevices: (o.VirtualMFADevices ?? []).map((d) => {
            const copy: Record<string, unknown> = { ...d };
            for (const f of MFA_CONTENT_FIELDS) delete copy[f];
            return copy;
          }),
        }),
      },
      async (env) => {
        counts.virtual_mfa_devices += env.out.VirtualMFADevices?.length ?? 0;
        await emitter.emit("iam:ListVirtualMFADevices", {}, env);
      },
    );
    absorb(receipt, mfa, { action: "iam:ListVirtualMFADevices" });
  }

  // 6. OIDC providers.
  const oidcArns: string[] = [];
  await single(
    {
      api: "iam:ListOpenIDConnectProviders",
      bucket,
      request: {},
      send: async () => OidcList.parse(await client.send(new ListOpenIDConnectProvidersCommand({}))),
      items: (o) => o.OpenIDConnectProviderList?.length ?? 0,
    },
    "iam:ListOpenIDConnectProviders",
    async (env) => {
      for (const p of env.out.OpenIDConnectProviderList ?? []) if (p.Arn !== undefined) oidcArns.push(p.Arn);
      await emitter.emit("iam:ListOpenIDConnectProviders", {}, env);
    },
  );
  counts.oidc_providers = oidcArns.length;
  for (const arn of oidcArns) {
    const status = await single(
      {
        api: "iam:GetOpenIDConnectProvider",
        bucket,
        request: {},
        send: async () =>
          OidcGet.parse(await client.send(new GetOpenIDConnectProviderCommand({ OpenIDConnectProviderArn: arn }))),
        body: (o) => ({ ...withoutMetadata(o), Arn: arn }),
      },
      "iam:GetOpenIDConnectProvider",
      (env) => emitter.emit("iam:GetOpenIDConnectProvider", {}, env),
    );
    if (status === "failed") break;
  }

  // 7. SAML providers; the metadata document is reduced to its digest and size.
  const samlArns: string[] = [];
  await single(
    {
      api: "iam:ListSAMLProviders",
      bucket,
      request: {},
      send: async () => SamlList.parse(await client.send(new ListSAMLProvidersCommand({}))),
      items: (o) => o.SAMLProviderList?.length ?? 0,
    },
    "iam:ListSAMLProviders",
    async (env) => {
      for (const p of env.out.SAMLProviderList ?? []) if (p.Arn !== undefined) samlArns.push(p.Arn);
      await emitter.emit("iam:ListSAMLProviders", {}, env);
    },
  );
  counts.saml_providers = samlArns.length;
  for (const arn of samlArns) {
    const status = await single(
      {
        api: "iam:GetSAMLProvider",
        bucket,
        request: {},
        send: async () => SamlGet.parse(await client.send(new GetSAMLProviderCommand({ SAMLProviderArn: arn }))),
        body: (o) => {
          const { SAMLMetadataDocument, ...rest } = withoutMetadata(o) as { SAMLMetadataDocument?: string };
          return {
            ...rest,
            Arn: arn,
            SAMLMetadataDocumentSha256: SAMLMetadataDocument === undefined ? null : sha256Hex(SAMLMetadataDocument),
            SAMLMetadataDocumentBytes: SAMLMetadataDocument === undefined ? 0 : Buffer.byteLength(SAMLMetadataDocument),
          };
        },
      },
      "iam:GetSAMLProvider",
      (env) => emitter.emit("iam:GetSAMLProvider", {}, env),
    );
    if (status === "failed") break;
  }

  // 8. ListPolicyVersions only where GetAccountAuthorizationDetails omitted the version list.
  for (const arn of policiesNeedingVersions) {
    if (!budgetLeft()) break;
    const versions = await paginate<PolicyVersionsPage>(
      ctx,
      receipt,
      {
        api: "iam:ListPolicyVersions",
        listedResource: arn,
        bucket,
        request: {},
        send: async (m) =>
          PolicyVersionsPage.parse(await client.send(new ListPolicyVersionsCommand({ PolicyArn: arn, Marker: m }))),
        rejectRepeatedTokens: true,
        nextToken: marker,
        items: (o) => o.Versions?.length ?? 0,
        body: (o) => ({ ...withoutMetadata(o), PolicyArn: arn }),
      },
      (env) => emitter.emit("iam:ListPolicyVersions", {}, env),
    );
    if (versions.stop !== "NotFound") absorb(receipt, versions, { action: "iam:ListPolicyVersions" });
    if (versions.stop === "AccessDenied") break;
  }

  // 9. Password policy: NoSuchEntity is the answer "none set".
  const pw = await single(
    {
      api: "iam:GetAccountPasswordPolicy",
      bucket,
      request: {},
      send: async () => PasswordPolicy.parse(await client.send(new GetAccountPasswordPolicyCommand({}))),
      body: (o) => ({ ...withoutMetadata(o), Exists: true }),
      expectNotFound: true,
    },
    "iam:GetAccountPasswordPolicy",
    (env) => emitter.emit("iam:GetAccountPasswordPolicy", {}, env),
  );
  if (pw === "not_found") {
    const body: JsonValue = jsonReady({ PasswordPolicy: null, Exists: false });
    const bytes = pageBytes(body);
    receipt.page(bytes, 1);
    await emitter.emit(
      "iam:GetAccountPasswordPolicy",
      {},
      {
        page: 1,
        out: {},
        body,
        response_sha256: pageDigest(body),
        bytes,
        items: 1,
      },
    );
  }

  // the two user counts agree, or the iam scope is SUSPECT_ZERO.
  const c3 = evalC3({
    account: ctx.account,
    credential_report_users: reportUsers,
    authorization_details_users: gaad.exhausted ? counts.users : null,
    authorization_details_exhausted: gaad.exhausted,
  });
  receipt.control(c3);
  return { receipt: receipt.finish(), counts, c3 };
}
