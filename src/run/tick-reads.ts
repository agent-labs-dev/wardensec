import {
  GetInstanceProfileCommand,
  GetLoginProfileCommand,
  GetRoleCommand,
  GetUserCommand,
  type IAMClient,
  ListAttachedRolePoliciesCommand,
  type ListAttachedRolePoliciesCommandOutput,
  ListAttachedUserPoliciesCommand,
  type ListAttachedUserPoliciesCommandOutput,
  ListGroupsForUserCommand,
  type ListGroupsForUserCommandOutput,
  ListMFADevicesCommand,
  type ListMFADevicesCommandOutput,
  ListRolePoliciesCommand,
  type ListRolePoliciesCommandOutput,
  ListUserPoliciesCommand,
  type ListUserPoliciesCommandOutput,
} from "@aws-sdk/client-iam";
import {
  GetBucketAclCommand,
  GetBucketOwnershipControlsCommand,
  GetBucketPolicyCommand,
  GetBucketPolicyStatusCommand,
  GetPublicAccessBlockCommand,
  type S3Client,
} from "@aws-sdk/client-s3";
import {
  GetPublicAccessBlockCommand as GetAccountPublicAccessBlockCommand,
  type S3ControlClient,
} from "@aws-sdk/client-s3-control";
import { s3ControlRouted } from "../aws/clients.js";
import { AclOut, OwnershipOut, PabOut, PolicyOut, PolicyStatusOut, S3_ABSENT, scrubAcl } from "../collectors/aws/s3.js";
import type { Region } from "../model/index.js";
import { UnroutedRead } from "./refresh.js";
import { scanReadPass } from "./scan-read.js";
import type { BucketRead, ComposedAnswer } from "./tick-records.js";

// The tick's reads behind a composed record (tick-records.ts COMPOSED_APIS), over the run's SDK clients in the account's
// own session. A principal's lists are read whole, to a bound: a list cut short is a record nobody could vouch for.

/** IAM pages one list may take (100 entries each): a principal with more is left to the sweep. */
export const IAM_LIST_PAGES = 5;

// IAM answers a user with no console password as an error.
const NO_LOGIN = new Set(["NoSuchEntity", "NoSuchEntityException"]);

class ListTooLong extends Error {
  override readonly name = "ListTooLong";
}

/** A bucket read: the answer, null for the absence S3 answers with an error, and any other error thrown. */
async function absentAsNull<T>(absent: readonly string[], read: () => Promise<T>): Promise<T | null> {
  try {
    return await read();
  } catch (e) {
    if (absent.includes((e as { name?: unknown } | null)?.name as string)) return null;
    throw e;
  }
}

export async function readRole(iam: IAMClient, name: string, signal: AbortSignal): Promise<ComposedAnswer> {
  const opts = { abortSignal: signal };
  const role = (await scanReadPass("tick_runtime", () => iam.send(new GetRoleCommand({ RoleName: name }), opts))).Role;
  const attached: unknown[] = [];
  const inline: string[] = [];
  let Marker: string | undefined;
  for (let i = 0; ; i += 1) {
    if (i >= IAM_LIST_PAGES) throw new ListTooLong();
    const out: ListAttachedRolePoliciesCommandOutput = await scanReadPass("tick_runtime", () =>
      iam.send(new ListAttachedRolePoliciesCommand({ RoleName: name, Marker }), opts),
    );
    attached.push(...(out.AttachedPolicies ?? []));
    Marker = out.IsTruncated === true ? out.Marker : undefined;
    if (Marker === undefined) break;
  }
  for (let i = 0; ; i += 1) {
    if (i >= IAM_LIST_PAGES) throw new ListTooLong();
    const out: ListRolePoliciesCommandOutput = await scanReadPass("tick_runtime", () =>
      iam.send(new ListRolePoliciesCommand({ RoleName: name, Marker }), opts),
    );
    inline.push(...(out.PolicyNames ?? []));
    Marker = out.IsTruncated === true ? out.Marker : undefined;
    if (Marker === undefined) break;
  }
  return { kind: "iam.role", role, attached, inline };
}

export async function readUser(iam: IAMClient, name: string, signal: AbortSignal): Promise<ComposedAnswer> {
  const opts = { abortSignal: signal };
  const user = (await scanReadPass("tick_runtime", () => iam.send(new GetUserCommand({ UserName: name }), opts))).User;
  const attached: unknown[] = [];
  const inline: string[] = [];
  const groups: string[] = [];
  const mfa: unknown[] = [];
  let Marker: string | undefined;
  for (let i = 0; ; i += 1) {
    if (i >= IAM_LIST_PAGES) throw new ListTooLong();
    const out: ListAttachedUserPoliciesCommandOutput = await scanReadPass("tick_runtime", () =>
      iam.send(new ListAttachedUserPoliciesCommand({ UserName: name, Marker }), opts),
    );
    attached.push(...(out.AttachedPolicies ?? []));
    Marker = out.IsTruncated === true ? out.Marker : undefined;
    if (Marker === undefined) break;
  }
  for (let i = 0; ; i += 1) {
    if (i >= IAM_LIST_PAGES) throw new ListTooLong();
    const out: ListUserPoliciesCommandOutput = await scanReadPass("tick_runtime", () =>
      iam.send(new ListUserPoliciesCommand({ UserName: name, Marker }), opts),
    );
    inline.push(...(out.PolicyNames ?? []));
    Marker = out.IsTruncated === true ? out.Marker : undefined;
    if (Marker === undefined) break;
  }
  for (let i = 0; ; i += 1) {
    if (i >= IAM_LIST_PAGES) throw new ListTooLong();
    const out: ListGroupsForUserCommandOutput = await scanReadPass("tick_runtime", () =>
      iam.send(new ListGroupsForUserCommand({ UserName: name, Marker }), opts),
    );
    for (const g of out.Groups ?? []) if (g.GroupName !== undefined) groups.push(g.GroupName);
    Marker = out.IsTruncated === true ? out.Marker : undefined;
    if (Marker === undefined) break;
  }
  for (let i = 0; ; i += 1) {
    if (i >= IAM_LIST_PAGES) throw new ListTooLong();
    const out: ListMFADevicesCommandOutput = await scanReadPass("tick_runtime", () =>
      iam.send(new ListMFADevicesCommand({ UserName: name, Marker }), opts),
    );
    mfa.push(...(out.MFADevices ?? []));
    Marker = out.IsTruncated === true ? out.Marker : undefined;
    if (Marker === undefined) break;
  }
  // GetUser names no console password; without it a console user reads as a workload (rules/iam/privilege.ts).
  let login: unknown = null;
  try {
    login =
      (await scanReadPass("tick_runtime", () => iam.send(new GetLoginProfileCommand({ UserName: name }), opts)))
        .LoginProfile ?? null;
  } catch (e) {
    if (!NO_LOGIN.has((e as { name?: unknown } | null)?.name as string)) throw e;
  }
  return { kind: "iam.user", user, attached, inline, groups, mfa, login };
}

export async function readInstanceProfile(iam: IAMClient, name: string, signal: AbortSignal): Promise<ComposedAnswer> {
  const out = await scanReadPass("tick_runtime", () =>
    iam.send(new GetInstanceProfileCommand({ InstanceProfileName: name }), { abortSignal: signal }),
  );
  return { kind: "iam.instance_profile", profile: out.InstanceProfile };
}

/** Keep each validated setting even when another read fails. With no answers, preserve the SDK failure. */
export async function readBucket(s3: S3Client, Bucket: string, signal: AbortSignal): Promise<ComposedAnswer> {
  const opts = { abortSignal: signal };
  let firstError: unknown;
  let answered = false;
  async function setting<T>(absent: readonly string[], read: () => Promise<T>): Promise<BucketRead<T>> {
    signal.throwIfAborted();
    try {
      const result = await absentAsNull(absent, read);
      answered = true;
      return result;
    } catch (error) {
      signal.throwIfAborted();
      firstError ??= error;
      return undefined;
    }
  }
  const pab = await setting(S3_ABSENT.pab, async () =>
    PabOut.parse(await scanReadPass("tick_runtime", () => s3.send(new GetPublicAccessBlockCommand({ Bucket }), opts))),
  );
  const policy_status = await setting(S3_ABSENT.policyStatus, async () =>
    PolicyStatusOut.parse(
      await scanReadPass("tick_runtime", () => s3.send(new GetBucketPolicyStatusCommand({ Bucket }), opts)),
    ),
  );
  const policy = await setting(
    S3_ABSENT.policy,
    async () =>
      PolicyOut.parse(await scanReadPass("tick_runtime", () => s3.send(new GetBucketPolicyCommand({ Bucket }), opts)))
        .Policy,
  );
  const ownership = await setting(S3_ABSENT.ownership, async () =>
    OwnershipOut.parse(
      await scanReadPass("tick_runtime", () => s3.send(new GetBucketOwnershipControlsCommand({ Bucket }), opts)),
    ),
  );
  const acl = await setting([], async () =>
    scrubAcl(
      AclOut.parse(await scanReadPass("tick_runtime", () => s3.send(new GetBucketAclCommand({ Bucket }), opts))),
    ),
  );
  if (!answered) throw firstError;
  return { kind: "s3.bucket", bucket: Bucket, pab, policy_status, policy, ownership, acl };
}

// The account block at home, only for an account whose host config names; any other is refused, never dialled.
export async function readAccountBlock(
  routes: { readonly hosts: readonly string[]; readonly home: Region },
  account: string,
  control: () => S3ControlClient,
  signal: AbortSignal,
): Promise<ComposedAnswer> {
  if (!s3ControlRouted(routes.hosts, routes.home, account)) throw new UnroutedRead("unrouted");
  const pab = await absentAsNull(S3_ABSENT.accountPab, async () =>
    PabOut.parse(
      await scanReadPass("tick_runtime", () =>
        control().send(new GetAccountPublicAccessBlockCommand({ AccountId: account }), { abortSignal: signal }),
      ),
    ),
  );
  return { kind: "s3.account_pab", pab };
}
