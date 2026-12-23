import { z } from "zod";
import { parseUnknown } from "../../json/parse.js";
import type { AccountId, Region } from "../../model/primitives.js";
import { IDENTITY_CENTER_ELSEWHERE } from "../../model/receipt.js";
import { ReceiptBuilder } from "../receipt.js";
import { jsonReady, pageBytes, pageDigest } from "./json.js";
import {
  absorb,
  absorbSingle,
  type PageEnvelope,
  paginate,
  rawPage,
  SCOPE_HALTING,
  type SendResult,
  type StopReason,
  sendOnce,
  unnamedDenial,
} from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// identity-center collector (per region; mechanisms `identity_center` and `iam_roles_anywhere`): the two ways a person
// or a workload gets into an account without an IAM user. What leaves the collector is a projection, never the SDK
// answer.

export const IDC_APIS = {
  instances: "sso:ListInstances",
  permissionSets: "sso:ListPermissionSets",
  describe: "sso:DescribePermissionSet",
  managed: "sso:ListManagedPoliciesInPermissionSet",
  customer: "sso:ListCustomerManagedPolicyReferencesInPermissionSet",
  inline: "sso:GetInlinePolicyForPermissionSet",
  accounts: "sso:ListAccountsForProvisionedPermissionSet",
  assignments: "sso:ListAccountAssignments",
  anchors: "rolesanywhere:ListTrustAnchors",
  profiles: "rolesanywhere:ListProfiles",
} as const;

// An organisation's instance and permission sets are bounded by service quotas (500 permission sets); these caps keep a
// hostile or broken answer from fanning out without limit. A cap reached is PARTIAL, never silent.
export const MAX_INSTANCES = 5;
export const MAX_PERMISSION_SETS = 1000;
export const MAX_LIST_PAGES = 50;

// The reads, over the SDK's own answers; the run's factory builds them from its clients.
export interface IdentityCenterReads {
  listInstances(nextToken?: string): Promise<unknown>;
  listPermissionSets(instanceArn: string, nextToken?: string): Promise<unknown>;
  describePermissionSet(instanceArn: string, permissionSetArn: string): Promise<unknown>;
  listManagedPolicies(instanceArn: string, permissionSetArn: string, nextToken?: string): Promise<unknown>;
  listCustomerManagedPolicies(instanceArn: string, permissionSetArn: string, nextToken?: string): Promise<unknown>;
  getInlinePolicy(instanceArn: string, permissionSetArn: string): Promise<unknown>;
  listAccountsForPermissionSet(instanceArn: string, permissionSetArn: string, nextToken?: string): Promise<unknown>;
  listAccountAssignments(
    instanceArn: string,
    accountId: string,
    permissionSetArn: string,
    nextToken?: string,
  ): Promise<unknown>;
  listTrustAnchors(nextToken?: string): Promise<unknown>;
  listProfiles(nextToken?: string): Promise<unknown>;
}

export interface IdentityCenterClientFactory {
  // null: this build or route has no client; the scope is not read and leaves no receipt.
  identityCenter(account: AccountId, region: Region): IdentityCenterReads | null;
}

export interface IdentityCenterDeps {
  clients: IdentityCenterClientFactory;
}

export interface IdentityCenterCounts {
  instances: number;
  permissionSets: number;
  assignments: number;
  trustAnchors: number;
  profiles: number;
}

export interface IdentityCenterResult extends CollectorResult {
  counts: IdentityCenterCounts;
}

export const INSTANCE_STATUSES = ["CREATE_IN_PROGRESS", "DELETE_IN_PROGRESS", "ACTIVE"] as const;
export const PRINCIPAL_TYPES = ["USER", "GROUP"] as const;
export const ANCHOR_SOURCES = ["AWS_ACM_PCA", "CERTIFICATE_BUNDLE", "SELF_SIGNED_REPOSITORY"] as const;
// The identity store's own id shape: a UUID, optionally behind a ten-hex-digit directory prefix.
export const PRINCIPAL_ID = /^([0-9a-f]{10}-)?[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const ACCOUNT_ID = /^\d{12}$/;

const opt = z.string().optional();
const loose = <T extends z.ZodRawShape>(shape: T) => z.looseObject(shape);

const Instances = loose({
  Instances: z.array(loose({ InstanceArn: opt, OwnerAccountId: opt, Status: opt })).optional(),
  NextToken: opt,
});
type Instances = z.infer<typeof Instances>;
const PermissionSets = loose({ PermissionSets: z.array(z.string()).optional(), NextToken: opt });
type PermissionSets = z.infer<typeof PermissionSets>;
const Described = loose({
  PermissionSet: loose({
    Name: opt,
    PermissionSetArn: opt,
    SessionDuration: opt,
    RelayState: opt,
  }).optional(),
});
const Managed = loose({
  AttachedManagedPolicies: z.array(loose({ Arn: opt })).optional(),
  NextToken: opt,
});
type Managed = z.infer<typeof Managed>;
const Customer = loose({
  CustomerManagedPolicyReferences: z.array(loose({ Name: opt })).optional(),
  NextToken: opt,
});
type Customer = z.infer<typeof Customer>;
const Inline = loose({ InlinePolicy: opt });
const Accounts = loose({ AccountIds: z.array(z.string()).optional(), NextToken: opt });
type Accounts = z.infer<typeof Accounts>;
const Assignments = loose({
  AccountAssignments: z
    .array(loose({ AccountId: opt, PermissionSetArn: opt, PrincipalId: opt, PrincipalType: opt }))
    .optional(),
  NextToken: opt,
});
type Assignments = z.infer<typeof Assignments>;
const Anchors = loose({
  trustAnchors: z
    .array(
      loose({
        trustAnchorArn: opt,
        name: opt,
        enabled: z.boolean().optional(),
        source: loose({ sourceType: opt }).optional(),
      }),
    )
    .optional(),
  nextToken: opt,
});
type Anchors = z.infer<typeof Anchors>;
const Profiles = loose({
  profiles: z
    .array(
      loose({
        profileArn: opt,
        name: opt,
        enabled: z.boolean().optional(),
        roleArns: z.array(z.string()).optional(),
        durationSeconds: z.number().optional(),
        requireInstanceProperties: z.boolean().optional(),
        sessionPolicy: opt,
        managedPolicyArns: z.array(z.string()).optional(),
      }),
    )
    .optional(),
  nextToken: opt,
});
type Profiles = z.infer<typeof Profiles>;

const defined = <T extends Record<string, unknown>>(o: T): Partial<T> =>
  Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Partial<T>;

const oneOf = <const T extends readonly string[]>(list: T, v: string | undefined): T[number] | undefined =>
  v !== undefined && (list as readonly string[]).includes(v) ? (v as T[number]) : undefined;

// "PT8H", "PT1H30M", "P1D" to seconds; anything else is unknown (undefined), never guessed.
export function durationSeconds(iso: string | undefined): number | undefined {
  const m = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/.exec(iso ?? "");
  if (m === null || iso === "P" || iso?.endsWith("T")) return undefined;
  const [d, h, mi, s] = [m[1], m[2], m[3], m[4]].map((x) => (x === undefined ? 0 : Number(x)));
  return (d as number) * 86400 + (h as number) * 3600 + (mi as number) * 60 + (s as number);
}

const asList = (v: unknown): unknown[] => (Array.isArray(v) ? v : v === undefined ? [] : [v]);
const hasWildcard = (v: unknown): boolean => asList(v).some((x) => typeof x === "string" && x.includes("*"));
const isFullWildcard = (v: unknown): boolean => asList(v).some((x) => x === "*" || x === "*:*");

// Whether an inline policy document grants administrator: an Allow of every action on every resource (or NotAction on
// every resource, which allows all but a named few; "every resource" is Resource "*" or a NotResource that leaves "*"
// in). The text itself never leaves.
export function inlineFacts(text: string | undefined): { present: boolean; admin: boolean; wildcardAction: boolean } {
  if (text === undefined || text.trim() === "") return { present: false, admin: false, wildcardAction: false };
  let doc: unknown;
  try {
    doc = parseUnknown(text);
  } catch {
    // An unreadable document is present but cannot be proven administrator-wide.
    return { present: true, admin: false, wildcardAction: false };
  }
  const statements = asList((doc as { Statement?: unknown } | null)?.Statement);
  let admin = false;
  let wildcardAction = false;
  for (const s of statements) {
    if (typeof s !== "object" || s === null) continue;
    const st = s as Record<string, unknown>;
    if (st.Effect !== "Allow") continue;
    if (hasWildcard(st.Action)) wildcardAction = true;
    // NotResource that does not exclude "*" allows every resource but a named few: administrator in effect, the way
    // src/graph/eval.ts rule 9 reads it.
    const everyResource =
      isFullWildcard(st.Resource) || (st.NotResource !== undefined && !isFullWildcard(st.NotResource));
    if (everyResource && (isFullWildcard(st.Action) || st.NotAction !== undefined)) admin = true;
  }
  return { present: true, admin, wildcardAction };
}

// ---- projections: the pages' bodies, shared with the self-play estate so a replay cannot be kinder than a run ----

function instanceBody(i: z.infer<typeof Instances>["Instances"] extends (infer E)[] | undefined ? E : never) {
  return defined({
    arn: i.InstanceArn,
    ownerAccountId: i.OwnerAccountId !== undefined && ACCOUNT_ID.test(i.OwnerAccountId) ? i.OwnerAccountId : undefined,
    status: oneOf(INSTANCE_STATUSES, i.Status),
  });
}

function assignmentBody(
  a: z.infer<typeof Assignments>["AccountAssignments"] extends (infer E)[] | undefined ? E : never,
) {
  const type = oneOf(PRINCIPAL_TYPES, a.PrincipalType);
  const id = a.PrincipalId !== undefined && PRINCIPAL_ID.test(a.PrincipalId) ? a.PrincipalId : undefined;
  const account = a.AccountId !== undefined && ACCOUNT_ID.test(a.AccountId) ? a.AccountId : undefined;
  const key =
    type !== undefined && id !== undefined && account !== undefined && a.PermissionSetArn !== undefined
      ? `${account}/${a.PermissionSetArn}/${type}/${id}`
      : undefined;
  return defined({
    key,
    accountId: account,
    permissionSetArn: a.PermissionSetArn,
    principalType: type,
    principalId: id,
  });
}

function anchorBody(a: z.infer<typeof Anchors>["trustAnchors"] extends (infer E)[] | undefined ? E : never) {
  return defined({
    arn: a.trustAnchorArn,
    enabled: a.enabled,
    sourceType: oneOf(ANCHOR_SOURCES, a.source?.sourceType),
    name: a.name,
  });
}

function profileBody(p: z.infer<typeof Profiles>["profiles"] extends (infer E)[] | undefined ? E : never) {
  return defined({
    arn: p.profileArn,
    name: p.name,
    enabled: p.enabled,
    roleArns: p.roleArns,
    durationSeconds: p.durationSeconds,
    requireInstanceProperties: p.requireInstanceProperties,
    // The session policy narrows what a certificate may do; only whether one exists leaves.
    sessionPolicy: p.sessionPolicy === undefined ? undefined : p.sessionPolicy.trim() !== "",
    managedPolicyCount: p.managedPolicyArns?.length ?? 0,
  });
}

export function projectionOfInstances(instances: readonly unknown[]): Record<string, unknown> {
  return { instances: Instances.parse({ Instances: instances }).Instances?.map(instanceBody) ?? [] };
}

export function projectionOfAssignments(assignments: readonly unknown[]): Record<string, unknown> {
  return {
    assignments: Assignments.parse({ AccountAssignments: assignments }).AccountAssignments?.map(assignmentBody) ?? [],
  };
}

export function projectionOfTrustAnchors(anchors: readonly unknown[]): Record<string, unknown> {
  return { trustAnchors: Anchors.parse({ trustAnchors: anchors }).trustAnchors?.map(anchorBody) ?? [] };
}

export function projectionOfProfiles(profiles: readonly unknown[]): Record<string, unknown> {
  return { profiles: Profiles.parse({ profiles }).profiles?.map(profileBody) ?? [] };
}

export interface PermissionSetFacts {
  permissionSetArn: string;
  instanceArn: string;
  name?: string;
  sessionDurationSeconds?: number;
  relayState?: boolean;
}

export interface PermissionPolicyFacts {
  permissionSetArn: string;
  managedPolicies: string[];
  customerManagedCount: number;
  inlinePresent: boolean;
  inlineAdmin: boolean;
  inlineWildcardAction: boolean;
}

export function projectionOfPermissionSet(
  instanceArn: string,
  permissionSetArn: string,
  d: unknown,
): Record<string, unknown> {
  const ps = Described.parse(d).PermissionSet;
  return defined({
    permissionSetArn,
    instanceArn,
    name: ps?.Name,
    sessionDurationSeconds: durationSeconds(ps?.SessionDuration),
    // The relay-state URL is customer text; only whether one is set leaves.
    relayState: ps?.RelayState === undefined ? undefined : ps.RelayState !== "",
  });
}

export function projectionOfPolicies(f: PermissionPolicyFacts): Record<string, unknown> {
  return { ...f, managedPolicies: [...f.managedPolicies].sort() };
}

// The policy page of one permission set, from the three reads' answers: the managed policy ARNs, the count of
// customer-managed references (their names never leave) and the inline policy's text (reduced to facts here).
export function projectionOfPolicySet(
  permissionSetArn: string,
  managedPolicies: readonly string[],
  customerManagedCount: number,
  inlinePolicy: string | undefined,
): Record<string, unknown> {
  const facts = inlineFacts(inlinePolicy);
  return projectionOfPolicies({
    permissionSetArn,
    managedPolicies: [...managedPolicies],
    customerManagedCount,
    inlinePresent: facts.present,
    inlineAdmin: facts.admin,
    inlineWildcardAction: facts.wildcardAction,
  });
}

// A body the collector built itself (a permission set is four reads folded into one): hashed and measured like a page.
function composed(body: Record<string, unknown>): PageEnvelope<Record<string, unknown>> {
  const json = jsonReady(body);
  return { page: 1, out: body, body: json, response_sha256: pageDigest(json), bytes: pageBytes(json), items: 1 };
}

export interface IdentityCenterOptions {
  // Whether an earlier run of this scope read the permission sets of this instance (the baseline's evidence, which holds
  // the instance's ARN as a keyed hash: the caller matches it). A refusal on such an instance is sight this account had
  // and lost (a delegation withdrawn), never a read that cannot apply here.
  read_before?: (instanceArn: string) => boolean;
  // The baseline's own receipt for this scope named a denial of sso:ListPermissionSets: sight was already lost, so a
  // refusal on any instance another account owns stays a denial. The scan after the loss read no permission sets and
  // so leaves read_before empty; this keeps the loss named on every scan after it until the read works again.
  denied_before?: boolean;
}

export async function collectIdentityCenter(
  ctx: ScopeContext,
  deps: IdentityCenterDeps,
  sink: PageSink,
  opts: IdentityCenterOptions = {},
): Promise<IdentityCenterResult> {
  if (ctx.region === "global")
    throw new RangeError("identity-center collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const reads = deps.clients.identityCenter(ctx.account, region);
  if (reads === null) throw new RangeError("identity-center collector was given no client for this scope");
  const receipt = new ReceiptBuilder("identity-center", { account: ctx.account, region }, ctx.clock);
  const sso = `sso/${ctx.account}/${region}`;
  const anywhere = `rolesanywhere/${ctx.account}/${region}`;
  const counts: IdentityCenterCounts = {
    instances: 0,
    permissionSets: 0,
    assignments: 0,
    trustAnchors: 0,
    profiles: 0,
  };
  let read = 0;
  let halted = false;
  const failure: { stop: StopReason | undefined } = { stop: undefined };
  const denied = new Set<string>();

  const fold = (r: Extract<SendResult<unknown>, { ok: false }>, api: string): void => {
    failure.stop ??= r.stop;
    if (SCOPE_HALTING.has(r.stop)) halted = true;
    if (r.stop === "AccessDenied") denied.add(api);
    absorbSingle(receipt, r, { action: api as never });
  };

  // Every page of a list, token by token, as calls (not pages): the caller folds the answers into one body. A refusal
  // `elsewhere` accepts on the first page is not folded as a failure: the caller has declared it not applicable here.
  async function drain<O extends { NextToken?: string | undefined }>(
    api: string,
    bucket: string,
    send: (token?: string) => Promise<O>,
    elsewhere?: (r: Extract<SendResult<unknown>, { ok: false }>) => boolean,
  ): Promise<{ ok: true; outs: O[]; capped: boolean } | { ok: false; notApplicable?: true }> {
    const outs: O[] = [];
    let token: string | undefined;
    for (let n = 0; n < MAX_LIST_PAGES; n += 1) {
      const t = token;
      const r = await sendOnce(ctx, receipt, bucket, { api: api as never, send: () => send(t) });
      if (!r.ok) {
        if (n === 0 && elsewhere?.(r) === true) return { ok: false, notApplicable: true };
        fold(r, api);
        return { ok: false };
      }
      outs.push(r.out);
      token = r.out.NextToken;
      if (token === undefined || token === "") return { ok: true, outs, capped: false };
    }
    receipt.undrained();
    receipt.partial("PaginationIncomplete");
    return { ok: true, outs, capped: true };
  }

  // ---- Roles Anywhere ----
  const anchors = await paginate<Anchors>(
    ctx,
    receipt,
    {
      api: IDC_APIS.anchors,
      bucket: anywhere,
      request: {},
      send: async (token) => Anchors.parse(await reads.listTrustAnchors(token)),
      nextToken: (o) => o.nextToken,
      items: (o) => o.trustAnchors?.length ?? 0,
      body: (o) => ({ trustAnchors: (o.trustAnchors ?? []).map(anchorBody) }),
      maxPages: MAX_LIST_PAGES,
    },
    async (env) => {
      counts.trustAnchors += env.items;
      await sink(rawPage("identity-center", ctx, { api: IDC_APIS.anchors, request: {} }, env));
    },
  );
  absorb(receipt, anchors, { action: IDC_APIS.anchors });
  if (anchors.pages > 0) read += 1;
  if (anchors.stop !== undefined) {
    failure.stop ??= anchors.stop;
    if (SCOPE_HALTING.has(anchors.stop)) halted = true;
  }

  if (!halted) {
    const profiles = await paginate<Profiles>(
      ctx,
      receipt,
      {
        api: IDC_APIS.profiles,
        bucket: anywhere,
        request: {},
        send: async (token) => Profiles.parse(await reads.listProfiles(token)),
        nextToken: (o) => o.nextToken,
        items: (o) => o.profiles?.length ?? 0,
        body: (o) => ({ profiles: (o.profiles ?? []).map(profileBody) }),
        maxPages: MAX_LIST_PAGES,
      },
      async (env) => {
        counts.profiles += env.items;
        await sink(rawPage("identity-center", ctx, { api: IDC_APIS.profiles, request: {} }, env));
      },
    );
    absorb(receipt, profiles, { action: IDC_APIS.profiles });
    if (profiles.pages > 0) read += 1;
    if (profiles.stop !== undefined) {
      failure.stop ??= profiles.stop;
      if (SCOPE_HALTING.has(profiles.stop)) halted = true;
    }
  }

  // ---- IAM Identity Center ----
  const instanceArns: string[] = [];
  // Each instance's owner, as ListInstances named it: an organization's instance seen from a member account is owned by
  // another account.
  const owners = new Map<string, string | undefined>();
  if (!halted) {
    const listed = await paginate<Instances>(
      ctx,
      receipt,
      {
        api: IDC_APIS.instances,
        bucket: sso,
        request: {},
        send: async (token) => Instances.parse(await reads.listInstances(token)),
        nextToken: (o) => o.NextToken,
        items: (o) => o.Instances?.length ?? 0,
        body: (o) => ({ instances: (o.Instances ?? []).map(instanceBody) }),
        maxPages: MAX_LIST_PAGES,
      },
      async (env) => {
        counts.instances += env.items;
        for (const i of env.out.Instances ?? []) {
          if (i.InstanceArn === undefined) continue;
          instanceArns.push(i.InstanceArn);
          owners.set(i.InstanceArn, instanceBody(i).ownerAccountId);
        }
        await sink(rawPage("identity-center", ctx, { api: IDC_APIS.instances, request: {} }, env));
      },
    );
    absorb(receipt, listed, { action: IDC_APIS.instances });
    if (listed.pages > 0) read += 1;
    if (listed.stop !== undefined) {
      failure.stop ??= listed.stop;
      if (SCOPE_HALTING.has(listed.stop)) halted = true;
    }
  }

  let setsSeen = 0;
  for (const instanceArn of instanceArns.slice(0, MAX_INSTANCES)) {
    if (halted) break;
    // Only the instance's owner, or its delegated administrator, reads its permission sets. Another account's instance
    // refused without a named policy layer cannot be read from here: declared not applicable, never a denial. An
    // instance this account owns, an owner AWS did not name, a named layer, an instance an earlier run read, or any
    // instance while the baseline's receipt carried this refusal stays a denial.
    const owner = owners.get(instanceArn);
    const elsewhere = (r: Extract<SendResult<unknown>, { ok: false }>): boolean => {
      if (owner === undefined || owner === ctx.account || !unnamedDenial(r)) return false;
      if (opts.read_before?.(instanceArn) === true || opts.denied_before === true) return false;
      receipt.notApplicable(IDENTITY_CENTER_ELSEWHERE, "permission_sets");
      return true;
    };
    const sets = await drain<PermissionSets>(
      IDC_APIS.permissionSets,
      sso,
      async (t) => PermissionSets.parse(await reads.listPermissionSets(instanceArn, t)),
      elsewhere,
    );
    if (!sets.ok) {
      if (sets.notApplicable === true) continue;
      break;
    }
    const arns = sets.outs.flatMap((o) => o.PermissionSets ?? []);

    for (const psArn of arns) {
      if (halted) break;
      if (setsSeen >= MAX_PERMISSION_SETS) {
        receipt.undrained();
        receipt.partial("PaginationIncomplete");
        break;
      }
      setsSeen += 1;
      if (!denied.has(IDC_APIS.describe)) {
        const d = await sendOnce(ctx, receipt, sso, {
          api: IDC_APIS.describe,
          send: async () => Described.parse(await reads.describePermissionSet(instanceArn, psArn)),
        });
        if (d.ok) {
          counts.permissionSets += 1;
          const env = composed(projectionOfPermissionSet(instanceArn, psArn, d.out));
          receipt.page(env.bytes, 1);
          await sink(rawPage("identity-center", ctx, { api: IDC_APIS.describe, request: {} }, env));
        } else fold(d, IDC_APIS.describe);
      }
      if (halted) break;

      // The three policy reads fold into one page per permission set; a refused one leaves the page out whole, so a
      // rule never reads "no inline policy" from a read that did not happen.
      if (!denied.has(IDC_APIS.managed) && !denied.has(IDC_APIS.customer) && !denied.has(IDC_APIS.inline)) {
        const managed = await drain<Managed>(IDC_APIS.managed, sso, async (t) =>
          Managed.parse(await reads.listManagedPolicies(instanceArn, psArn, t)),
        );
        const customer = managed.ok
          ? await drain<Customer>(IDC_APIS.customer, sso, async (t) =>
              Customer.parse(await reads.listCustomerManagedPolicies(instanceArn, psArn, t)),
            )
          : { ok: false as const };
        const inline =
          managed.ok && customer.ok
            ? await sendOnce(ctx, receipt, sso, {
                api: IDC_APIS.inline,
                expectNotFound: true,
                send: async () => Inline.parse(await reads.getInlinePolicy(instanceArn, psArn)),
              })
            : undefined;
        if (inline !== undefined && !inline.ok && inline.stop !== "NotFound") fold(inline, IDC_APIS.inline);
        if (
          managed.ok &&
          customer.ok &&
          inline !== undefined &&
          (inline.ok || inline.stop === "NotFound") &&
          !managed.capped &&
          !customer.capped
        ) {
          const env = composed(
            projectionOfPolicySet(
              psArn,
              managed.outs.flatMap((o) => (o.AttachedManagedPolicies ?? []).flatMap((p) => (p.Arn ? [p.Arn] : []))),
              customer.outs.reduce((n, o) => n + (o.CustomerManagedPolicyReferences?.length ?? 0), 0),
              inline.ok ? inline.out.InlinePolicy : undefined,
            ),
          );
          receipt.page(env.bytes, 1);
          await sink(rawPage("identity-center", ctx, { api: IDC_APIS.inline, request: {} }, env));
        }
      }
      if (halted) break;

      if (!denied.has(IDC_APIS.accounts) && !denied.has(IDC_APIS.assignments)) {
        const accounts = await drain<Accounts>(IDC_APIS.accounts, sso, async (t) =>
          Accounts.parse(await reads.listAccountsForPermissionSet(instanceArn, psArn, t)),
        );
        if (!accounts.ok) continue;
        for (const accountId of accounts.outs.flatMap((o) => o.AccountIds ?? [])) {
          if (halted || denied.has(IDC_APIS.assignments)) break;
          const r = await paginate<Assignments>(
            ctx,
            receipt,
            {
              api: IDC_APIS.assignments,
              bucket: sso,
              request: {},
              send: async (token) =>
                Assignments.parse(await reads.listAccountAssignments(instanceArn, accountId, psArn, token)),
              nextToken: (o) => o.NextToken,
              items: (o) => o.AccountAssignments?.length ?? 0,
              body: (o) => ({ assignments: (o.AccountAssignments ?? []).map(assignmentBody) }),
              maxPages: MAX_LIST_PAGES,
            },
            async (env) => {
              counts.assignments += env.items;
              await sink(rawPage("identity-center", ctx, { api: IDC_APIS.assignments, request: {} }, env));
            },
          );
          absorb(receipt, r, { action: IDC_APIS.assignments });
          if (r.stop !== undefined) {
            failure.stop ??= r.stop;
            if (r.stop === "AccessDenied") denied.add(IDC_APIS.assignments);
            if (SCOPE_HALTING.has(r.stop)) halted = true;
          }
        }
      }
    }
  }

  // Neither half read anything and something was refused or failed: the scope is FAILED. An empty answer is a read.
  if (read === 0 && failure.stop !== undefined && !receipt.isFailed)
    absorb(receipt, { pages: 0, items: 0, bytes: 0, exhausted: false, stop: failure.stop }, { primary: true });
  return { receipt: receipt.finish(), counts };
}
