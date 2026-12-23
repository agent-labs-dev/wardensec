// What a follow firing contains.
//
// Targets come only from `responseElements`, the fields AWS wrote on success: the minted key's id, the created user's
// or role's ARN and id, the launched instances' ids. Never from request parameters or any text an actor chose. Each
// identifier is held to its closed shape and to the event's own account; one that is not is no target.
//
// A trigger with no act row (an OIDC or SAML provider, a function, an event source mapping, a service credential, an
// access entry, an MFA device, a login profile, a trust change, a grant on another role, an assume out of the estate)
// contains the **creating** source (act.ts) and opens a keeper task naming the exact resource AWS returned. Three of
// them carry no response (UpdateAssumeRolePolicy, AttachRolePolicy, PutRolePolicy) and EnableMFADevice names its user
// only in the request: those tasks name the role or user by the request's name, in IAM's name shape, and only to tell
// a keeper where to look; nothing acts on it.
//
// The fixed policy also covers credentials issued during the cutoff; a web identity
// session into it adds the keeper task to restart the pod and rotate its service-account token.

import type { Json } from "../../authority/kernel/strictjson.js";
import { own } from "../../rules/clauses/event-fields.js";
import type { AuthenticEvent, JsonObject } from "../intake/authentic.js";
import type { DefendTarget } from "../parse.js";
import type { FollowAct, KeeperTaskCode } from "../plan/records.js";
import { type FollowMatch, ROLE_ARN, type SourceAdditions, USER_ARN } from "./match.js";

export interface DerivedTarget {
  readonly act: FollowAct;
  readonly target: DefendTarget;
}

/** A minted access key: its owner's ARN and id are read live from the user name AWS returned (act.ts). */
export interface DerivedKey {
  readonly account: string;
  readonly key_id: string;
  readonly user_name: string;
}

export const FOLLOW_RESOURCE_KINDS = Object.freeze([
  "iam.user",
  "iam.role",
  "ec2.instance",
  "iam.oidc_provider",
  "iam.saml_provider",
  "lambda.function",
  "lambda.event_source_mapping",
  "iam.service_credential",
  "eks.access_entry",
  "iam.mfa_device",
  "iam.login_profile",
  "iam.role_name",
  "iam.user_name",
] as const);
export type FollowResourceKind = (typeof FOLLOW_RESOURCE_KINDS)[number];

/** The exact resource a keeper task names: each part in a closed shape. */
export interface FollowResource {
  readonly account: string;
  readonly region: string;
  readonly kind: FollowResourceKind;
  readonly id: string;
}

export interface DerivedTask {
  readonly code: KeeperTaskCode;
  readonly resource: FollowResource;
}

export interface Derivation {
  readonly targets: readonly DerivedTarget[];
  readonly keys: readonly DerivedKey[];
  readonly tasks: readonly DerivedTask[];
  /** Contain the creating source (it has no act row of its own here, or its response named nothing). */
  readonly contain_source: boolean;
  /** Session issuance during a cutoff, for the follow record. */
  readonly refence:
    | { readonly by: "into"; readonly account_name: string }
    | { readonly by: "caller"; readonly account_name: null }
    | null;
  /** What joins the clause's sources. */
  readonly additions: SourceAdditions;
}

type Fired = Extract<FollowMatch, { fires: true }>;

const ACCESS_KEY = /^AKIA[A-Z0-9]{16}$/;
const USER_ID = /^AIDA[A-Z0-9]{12,28}$/;
const ROLE_ID = /^AROA[A-Z0-9]{12,28}$/;
const INSTANCE_ID = /^i-[0-9a-f]{8,17}$/;
const IAM_NAME = /^[A-Za-z0-9+=,.@_-]{1,64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const CREDENTIAL_ID = /^ACCA[A-Z0-9]{12,28}$/;
const P = "arn:aws(?:-[a-z]+)*";
const R = "[a-z]{2}(?:-[a-z]+)+-[0-9]";
const RESOURCE_ARN: Readonly<Partial<Record<FollowResourceKind, RegExp>>> = {
  "iam.oidc_provider": new RegExp(`^${P}:iam::([0-9]{12}):oidc-provider\\/[A-Za-z0-9._/-]{1,255}$`),
  "iam.saml_provider": new RegExp(`^${P}:iam::([0-9]{12}):saml-provider\\/[A-Za-z0-9._-]{1,128}$`),
  "lambda.function": new RegExp(
    `^${P}:lambda:${R}:([0-9]{12}):function:[A-Za-z0-9_-]{1,64}(?::[A-Za-z0-9$_-]{1,128})?$`,
  ),
  "eks.access_entry": new RegExp(`^${P}:eks:${R}:([0-9]{12}):access-entry\\/[A-Za-z0-9_.@/+=-]{1,200}$`),
  "iam.mfa_device": new RegExp(`^${P}:iam::([0-9]{12}):mfa\\/[A-Za-z0-9+=,.@_/-]{1,512}$`),
};
const ASSUMED = new RegExp(
  `^${P}:sts::([0-9]{12}):assumed-role\\/([A-Za-z0-9+=,.@_-]{1,64})\\/[A-Za-z0-9+=,.@_-]{2,64}$`,
);

/** Which keeper task each no-act-row creation opens, and the response field that names its resource. */
const NO_ROW: Readonly<Record<string, { kind: FollowResourceKind; read: (r: JsonObject | null) => Json | undefined }>> =
  {
    CreateOpenIDConnectProvider: { kind: "iam.oidc_provider", read: (r) => own(r, "openIDConnectProviderArn") },
    CreateSAMLProvider: { kind: "iam.saml_provider", read: (r) => own(r, "sAMLProviderArn") },
    CreateFunction: { kind: "lambda.function", read: (r) => own(r, "functionArn") },
    UpdateFunctionConfiguration: { kind: "lambda.function", read: (r) => own(r, "functionArn") },
    CreateEventSourceMapping: { kind: "lambda.event_source_mapping", read: (r) => own(r, "uUID") },
    CreateServiceSpecificCredential: {
      kind: "iam.service_credential",
      read: (r) => own(obj(own(r, "serviceSpecificCredential")), "serviceSpecificCredentialId"),
    },
    CreateAccessEntry: { kind: "eks.access_entry", read: (r) => own(obj(own(r, "accessEntry")), "accessEntryArn") },
    CreateVirtualMFADevice: {
      kind: "iam.mfa_device",
      read: (r) => own(obj(own(r, "virtualMFADevice")), "serialNumber"),
    },
    CreateLoginProfile: { kind: "iam.login_profile", read: (r) => own(obj(own(r, "loginProfile")), "userName") },
  };

function obj(v: Json | undefined): JsonObject | null {
  return v !== null && v !== undefined && typeof v === "object" && !Array.isArray(v) ? (v as JsonObject) : null;
}
function str(v: Json | undefined, re: RegExp): string | null {
  return typeof v === "string" && re.test(v) ? v : null;
}

/** The partition of the event's region. */
export function partitionOf(region: string): string {
  return region.startsWith("cn-") ? "aws-cn" : region.startsWith("us-gov-") ? "aws-us-gov" : "aws";
}

function resourceOk(kind: FollowResourceKind, id: string, account: string): boolean {
  const re = RESOURCE_ARN[kind];
  if (re !== undefined) return re.exec(id)?.[1] === account;
  if (kind === "lambda.event_source_mapping") return UUID.test(id);
  if (kind === "iam.service_credential") return CREDENTIAL_ID.test(id);
  return IAM_NAME.test(id);
}

const EMPTY: Derivation = Object.freeze({
  targets: [],
  keys: [],
  tasks: [],
  contain_source: false,
  refence: null,
  additions: {},
});

/** What one firing contains, from its event. */
export function deriveFollow(e: AuthenticEvent, m: Fired): Derivation {
  const d = e.detail;
  const resp = obj(own(d, "responseElements"));
  const req = obj(own(d, "requestParameters"));
  const account = e.account;

  if (m.kind === "session_into_fenced") {
    const arn = str(own(obj(own(resp, "assumedRoleUser")), "arn"), ASSUMED);
    const hit = arn === null ? null : ASSUMED.exec(arn);
    if (hit === null) return EMPTY;
    const accountName = `${hit[1]}:${hit[2]}`;
    const tasks: DerivedTask[] =
      m.trigger === "AssumeRoleWithWebIdentity"
        ? [
            {
              code: "restart_pod_token",
              resource: { account: hit[1] as string, region: "global", kind: "iam.role_name", id: hit[2] as string },
            },
          ]
        : [];
    return { ...EMPTY, tasks, refence: { by: "into", account_name: accountName } };
  }
  if (m.kind === "session_by_fenced") return { ...EMPTY, refence: { by: "caller", account_name: null } };

  if (m.kind === "assume_out_of_estate") {
    const hit = ASSUMED.exec(str(own(obj(own(resp, "assumedRoleUser")), "arn"), ASSUMED) ?? "");
    const tasks: DerivedTask[] =
      hit === null
        ? []
        : [
            {
              code: "fix_trust_policy",
              resource: { account: hit[1] as string, region: "global", kind: "iam.role_name", id: hit[2] as string },
            },
          ];
    return { ...EMPTY, tasks, contain_source: true };
  }

  if (m.kind === "grant_on_other" || m.trigger === "UpdateAssumeRolePolicy" || m.trigger === "EnableMFADevice") {
    const field = m.trigger === "EnableMFADevice" ? "userName" : "roleName";
    const name = str(own(req, field), IAM_NAME);
    const code: KeeperTaskCode =
      m.kind === "grant_on_other"
        ? "remove_granted_permission"
        : m.trigger === "UpdateAssumeRolePolicy"
          ? "fix_trust_policy"
          : "delete_attacker_created";
    const kind: FollowResourceKind = field === "userName" ? "iam.user_name" : "iam.role_name";
    const tasks: DerivedTask[] =
      name === null ? [] : [{ code, resource: { account, region: "global", kind, id: name } }];
    return { ...EMPTY, tasks, contain_source: true };
  }

  switch (m.trigger) {
    case "CreateUser": {
      const u = obj(own(resp, "user"));
      const arn = str(own(u, "arn"), USER_ARN);
      const uid = str(own(u, "userId"), USER_ID);
      if (arn === null || uid === null || USER_ARN.exec(arn)?.[1] !== account)
        return { ...EMPTY, contain_source: true };
      const target = { cloud: "aws", account, region: "global", type: "iam.user", arn, unique_id: uid } as DefendTarget;
      return { ...EMPTY, targets: [{ act: "aws.iam.user.quarantine", target }], additions: { principal_arns: [arn] } };
    }
    case "CreateRole": {
      const r = obj(own(resp, "role"));
      const arn = str(own(r, "arn"), ROLE_ARN);
      const rid = str(own(r, "roleId"), ROLE_ID);
      if (arn === null || rid === null || ROLE_ARN.exec(arn)?.[1] !== account)
        return { ...EMPTY, contain_source: true };
      const target = { cloud: "aws", account, region: "global", type: "iam.role", arn, unique_id: rid } as DefendTarget;
      return {
        ...EMPTY,
        targets: [{ act: "aws.iam.role.quarantine", target }],
        additions: { issuer_role_arns: [arn] },
      };
    }
    case "CreateAccessKey": {
      const k = obj(own(resp, "accessKey"));
      const keyId = str(own(k, "accessKeyId"), ACCESS_KEY);
      const userName = str(own(k, "userName"), IAM_NAME);
      if (keyId === null || userName === null) return { ...EMPTY, contain_source: true };
      return {
        ...EMPTY,
        keys: [{ account, key_id: keyId, user_name: userName }],
        additions: { access_key_ids: [keyId] },
      };
    }
    case "RunInstances": {
      const items = own(obj(own(resp, "instancesSet")), "items");
      const ids = Array.isArray(items)
        ? (items as readonly Json[])
            .map((i) => str(own(obj(i), "instanceId"), INSTANCE_ID))
            .filter((x): x is string => x !== null)
        : [];
      if (ids.length === 0) return { ...EMPTY, contain_source: true };
      const partition = partitionOf(e.region);
      const targets = [...new Set(ids)].slice(0, 60).map((instanceId) => ({
        act: "aws.ec2.instance.isolate" as const,
        target: {
          cloud: "aws",
          account,
          region: e.region,
          type: "ec2.instance",
          arn: `arn:${partition}:ec2:${e.region}:${account}:instance/${instanceId}`,
          instance_id: instanceId,
        } as DefendTarget,
      }));
      return { ...EMPTY, targets };
    }
    default: {
      const row = NO_ROW[m.trigger];
      if (row === undefined) return { ...EMPTY, contain_source: true };
      const id = row.read(resp);
      const tasks: DerivedTask[] =
        typeof id === "string" && resourceOk(row.kind, id, account)
          ? [{ code: "delete_attacker_created", resource: { account, region: e.region, kind: row.kind, id } }]
          : [];
      return { ...EMPTY, tasks, contain_source: true };
    }
  }
}
