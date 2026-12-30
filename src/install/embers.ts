// Ember creation. Decoys are made through the SDK, never CloudFormation: no stack, no outputs, no
// `aws:cloudformation:*` system tags, and no tag, permissions boundary or policy of any kind that would mark them.

import { createHash } from "node:crypto";
import { inspect } from "node:util";
import { z } from "zod";
import { type SecretEmber, secretsManagerPath } from "../embers/registry.js";
import { EMBER_TYPE_LABELS, type EmberKind } from "../model/config.js";
import { type AwsActionPair, AwsCallError, type AwsCaller } from "./aws-call.js";

/** The embers tree's whole door: the sampling reads and the creating writes. */
export const EMBER_ACTIONS = [
  ["iam", "ListUsers"],
  ["iam", "ListRoles"],
  ["secretsmanager", "ListSecrets"],
  ["iam", "CreateUser"],
  ["iam", "CreateAccessKey"],
  ["iam", "CreateRole"],
  ["secretsmanager", "CreateSecret"],
  ["secretsmanager", "PutSecretValue"],
  // Metadata only, never the value: what the embers secret holds (see registryState).
  ["secretsmanager", "DescribeSecret"],
] as const satisfies readonly AwsActionPair[];

export const CREATABLE_KINDS = ["access_key", "role", "secret"] as const satisfies readonly EmberKind[];
export type CreatableKind = (typeof CREATABLE_KINDS)[number];

// Fewer existing names than this and a composed name would be a guess, not the estate's own convention.
export const MIN_SAMPLES = 3;
const MAX_SAMPLE_PAGES = 10;
const MAX_ATTEMPTS = 64;
const MAX_COMBINATIONS = 10_000;

// Words that would announce a decoy or the product: never in a composed name, whatever the samples hold.
const FORBIDDEN = /wardensec|ember|decoy|canary|honey|trap|bait|fake|dummy/i;
const IAM_NAME = /^[A-Za-z0-9+=,.@_-]{1,64}$/;
const SECRET_NAME = /^[A-Za-z0-9/_+=.@-]{1,512}$/;
const DELIMS = /([-_./])/;

// ---- sealed values ----

/** A value shown once to the operator: never serialised, logged or inspected. */
export class Sealed<T> {
  readonly #value: T;
  constructor(value: T) {
    this.#value = value;
  }
  reveal(): T {
    return this.#value;
  }
  toJSON(): string {
    return "<sealed>";
  }
  toString(): string {
    return "<sealed>";
  }
  [inspect.custom](): string {
    return "<sealed>";
  }
}

// ---- name sampling ----

function tokens(name: string): string[] {
  return name.split(DELIMS).filter((t) => t !== "");
}

const isDelim = (t: string): boolean => DELIMS.test(t) && t.length === 1;

/**
 * A name in the samples' own convention: a sampled name is the template, and each of its word positions is filled from
 * the words other samples of the same shape carry at that position.
 */
export function composeName(
  samples: readonly string[],
  existing: ReadonlySet<string>,
  random: (n: number) => number,
  valid: RegExp,
): string | null {
  const usable = [...new Set(samples)].filter((s) => valid.test(s) && !FORBIDDEN.test(s));
  if (usable.length < MIN_SAMPLES) return null;
  const taken = new Set([...existing].map((n) => n.toLowerCase()));
  const shapes = usable.map(tokens);
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt += 1) {
    const template = shapes[random(shapes.length)] ?? [];
    const peers = shapes.filter(
      (s) => s.length === template.length && s.every((t, i) => isDelim(t) === isDelim(template[i] ?? "")),
    );
    const words = template.map((t, i) => {
      if (isDelim(t)) return t;
      const pool = peers.map((p) => p[i] ?? "").filter((w) => w !== "" && !FORBIDDEN.test(w));
      return pool[random(pool.length)] ?? t;
    });
    const name = words.join("");
    if (valid.test(name) && !FORBIDDEN.test(name) && !taken.has(name.toLowerCase())) return name;
  }
  // The draws found nothing new: walk every combination, bounded, so a free name is not missed by chance.
  let budget = MAX_COMBINATIONS;
  for (const template of shapes) {
    const peers = shapes.filter(
      (s) => s.length === template.length && s.every((t, i) => isDelim(t) === isDelim(template[i] ?? "")),
    );
    const pools = template.map((t, i) =>
      isDelim(t) ? [t] : [...new Set(peers.map((p) => p[i] ?? ""))].filter((w) => w !== "" && !FORBIDDEN.test(w)),
    );
    const idx = pools.map(() => 0);
    while (budget > 0) {
      budget -= 1;
      const name = pools.map((p, i) => p[idx[i] ?? 0] ?? "").join("");
      if (valid.test(name) && !FORBIDDEN.test(name) && !taken.has(name.toLowerCase())) return name;
      // The next combination, odometer style; all positions wrapped means every one was tried.
      let i = 0;
      for (; i < idx.length; i += 1) {
        const next = ((idx[i] ?? 0) + 1) % Math.max(1, pools[i]?.length ?? 1);
        idx[i] = next;
        if (next !== 0) break;
      }
      if (i === idx.length) break;
    }
  }
  return null;
}

// ---- AWS answers ----

const UsersPage = z.looseObject({
  Users: z.array(z.looseObject({ UserName: z.string() })).optional(),
  IsTruncated: z.boolean().optional(),
  Marker: z.string().optional(),
});
const RolesPage = z.looseObject({
  Roles: z.array(z.looseObject({ RoleName: z.string(), Path: z.string().optional() })).optional(),
  IsTruncated: z.boolean().optional(),
  Marker: z.string().optional(),
});
const SecretsPage = z.looseObject({
  SecretList: z.array(z.looseObject({ Name: z.string().optional() })).optional(),
  NextToken: z.string().optional(),
});
const CreatedUser = z.looseObject({ User: z.looseObject({ UserName: z.string(), Arn: z.string() }) });
const CreatedKey = z.looseObject({
  AccessKey: z.looseObject({ AccessKeyId: z.string().regex(/^AKIA[A-Z0-9]{16}$/), SecretAccessKey: z.string() }),
});
const CreatedRole = z.looseObject({ Role: z.looseObject({ Arn: z.string(), RoleName: z.string() }) });
const CreatedSecret = z.looseObject({ ARN: z.string(), Name: z.string().optional() });
const Written = z.looseObject({ ARN: z.string().optional() });
// The hub's description identifies a secret created with the empty initial version.
export const INITIAL_EMBERS_DESCRIPTION = "Decoy identifiers initialized by Warden with an empty list.";
const Described = z.looseObject({
  Description: z.string().optional(),
  DeletedDate: z.unknown().optional(),
  VersionIdsToStages: z.record(z.string(), z.array(z.string())).optional(),
});

export interface Samples {
  readonly users: readonly string[];
  readonly roles: readonly string[];
  readonly secrets: readonly string[];
}

// Names AWS or a service owns, and the product's own: never a template.
function customerRole(r: { RoleName: string; Path?: string | undefined }): boolean {
  const path = r.Path ?? "/";
  return !path.startsWith("/aws-service-role/") && !path.startsWith("/aws-reserved/") && !/^AWS/i.test(r.RoleName);
}

function customerSecret(name: string): boolean {
  return !name.includes("!") && !name.toLowerCase().startsWith("wardensec/") && !name.startsWith("aws/");
}

/** The account's existing names, read a bounded number of pages per kind. */
export async function sampleNames(aws: AwsCaller): Promise<Samples> {
  const users: string[] = [];
  const roles: string[] = [];
  const secrets: string[] = [];
  let marker: string | undefined;
  for (let page = 0; page < MAX_SAMPLE_PAGES; page += 1) {
    const r: z.infer<typeof UsersPage> = await aws.call(
      "iam",
      "ListUsers",
      marker === undefined ? {} : { Marker: marker },
      UsersPage,
    );
    users.push(...(r.Users ?? []).map((u) => u.UserName));
    if (r.IsTruncated !== true || r.Marker === undefined) break;
    marker = r.Marker;
  }
  marker = undefined;
  for (let page = 0; page < MAX_SAMPLE_PAGES; page += 1) {
    const r: z.infer<typeof RolesPage> = await aws.call(
      "iam",
      "ListRoles",
      marker === undefined ? {} : { Marker: marker },
      RolesPage,
    );
    roles.push(...(r.Roles ?? []).filter(customerRole).map((x) => x.RoleName));
    if (r.IsTruncated !== true || r.Marker === undefined) break;
    marker = r.Marker;
  }
  let token: string | undefined;
  for (let page = 0; page < MAX_SAMPLE_PAGES; page += 1) {
    const r: z.infer<typeof SecretsPage> = await aws.call(
      "secretsmanager",
      "ListSecrets",
      token === undefined ? {} : { NextToken: token },
      SecretsPage,
    );
    for (const s of r.SecretList ?? []) if (s.Name !== undefined && customerSecret(s.Name)) secrets.push(s.Name);
    if (r.NextToken === undefined) break;
    token = r.NextToken;
  }
  return { users, roles, secrets };
}

// ---- the registry's state ----

/**
 * What the install's embers secret holds, told from its version metadata alone: its resource policy lets only the
 * scanner read the value.
 */
export type RegistryState =
  /** The hub's own empty value. */
  | { readonly is: "initial"; readonly version: string }
  /** Its current version has the ID the printed command sets (resetRegistryCommand). */
  | { readonly is: "reset"; readonly version: string }
  /** A set, or a write that is not the printed command's. */
  | { readonly is: "recorded"; readonly version: string }
  /** Its deletion is scheduled, whatever its versions say: it cannot be written, and it may be the last record of a set. */
  | { readonly is: "deleting" }
  | { readonly is: "unread" };

const digest = (text: string): string => createHash("sha256").update(text).digest("hex");

/**
 * The version ID the reset command sets when it writes over `current`. A current version with this ID shows that a write
 * used that command's token. It says nothing about the value written, which Warden does not read.
 */
export const resetToken = (path: string, current: string): string => digest(`embers-empty:${path}:${current}`);

/** The version ID the next set takes, the same for every client that reads this state, so only one can record. */
const setToken = (path: string, state: { readonly is: "initial" | "reset"; readonly version: string }): string =>
  digest(state.is === "initial" ? `embers:${path}` : `embers:${path}:${state.version}`);

/** The part of a DescribeSecret answer the state is told from. */
export interface RegistryMetadata {
  readonly Description?: string | undefined;
  /** Set once the secret is scheduled for deletion. */
  readonly DeletedDate?: unknown;
  readonly VersionIdsToStages?: Readonly<Record<string, readonly string[]>> | undefined;
}

export function registryState(path: string, described: RegistryMetadata): RegistryState {
  if (described.DeletedDate != null) return { is: "deleting" };
  const versions = Object.entries(described.VersionIdsToStages ?? {});
  const at = (stage: string) => versions.filter(([, stages]) => stages.includes(stage));
  const [current, second] = at("AWSCURRENT");
  if (current === undefined || second !== undefined) return { is: "unread" };
  const [version, stages] = current;
  if (
    versions.length === 1 &&
    stages.length === 1 &&
    described.Description === INITIAL_EMBERS_DESCRIPTION &&
    version !== digest(`embers:${path}`)
  )
    return { is: "initial", version };
  if (at("AWSPREVIOUS").some(([previous]) => version === resetToken(path, previous))) return { is: "reset", version };
  return { is: "recorded", version };
}

/** The administrator's command that cancels the registry's scheduled deletion. Its versions stay as they were. */
export const restoreRegistryCommand = (region: string, path: string): string =>
  `aws secretsmanager restore-secret --region ${region} --secret-id ${path}`;

/** The administrator's command that empties the registry over the version read. Repeating it changes nothing. */
export const resetRegistryCommand = (region: string, path: string, current: string): string =>
  `aws secretsmanager put-secret-value --region ${region} --secret-id ${path} --secret-string '{"v":1,"embers":[]}' --client-request-token ${resetToken(path, current)}`;

// ---- creation ----

export interface CreateEmbersInput {
  readonly installId: string;
  /** The account the embers live in: the role's trust names its root, the commonest trust there is. */
  readonly account: string;
  readonly kinds: readonly CreatableKind[];
  /** A uniform integer in [0, n): the name draws and the decoy secret's value. */
  readonly random: (n: number) => number;
}

export interface Bait {
  /** The access key the operator plants where an intruder would look. */
  readonly access_key?: { readonly id: string; readonly secret: string; readonly user: string };
  readonly role?: { readonly arn: string };
  /** The decoy secret's name and value, for the operator to reference where an intruder would look. */
  readonly secret?: { readonly name: string; readonly arn: string; readonly value: string };
}

export interface TypeCount {
  readonly type_label: string;
  readonly n: number;
}

/** What a creation will make, from reads only: the names stay sealed, since they would mark the decoys. */
export interface EmberPlan {
  readonly ok: true;
  readonly path: string;
  readonly account: string;
  readonly kinds: readonly CreatableKind[];
  /** Kinds asked for that this account has too few names of its own to copy. */
  readonly skipped: readonly CreatableKind[];
  readonly names: Sealed<ReadonlyMap<CreatableKind, string>>;
}

/**
 * The embers secret already records a set, is scheduled for deletion, or could not be read: nothing is created, since
 * a second set would overwrite the first's only record and leave its embers in the account with no identifier anywhere.
 */
type RegistryRefusal =
  | { readonly ok: false; readonly reason: "already_recorded"; readonly version: string }
  | { readonly ok: false; readonly reason: "registry_deleting" }
  | { readonly ok: false; readonly reason: "secret_unreadable"; readonly code?: string };

export type PlanRefusal =
  | RegistryRefusal
  | { readonly ok: false; readonly reason: "bad_input" }
  | { readonly ok: false; readonly reason: "sampling_failed"; readonly code: string }
  | { readonly ok: false; readonly reason: "too_few_samples"; readonly skipped: readonly CreatableKind[] };

export type CreateEmbersResult =
  | RegistryRefusal
  | {
      readonly ok: true;
      readonly count: number;
      readonly types: readonly TypeCount[];
      readonly bait: Sealed<Bait>;
    }
  | {
      readonly ok: false;
      readonly reason: "create_failed";
      readonly code: string;
      /** An IAM user created whose access key then failed: in no record, handed over sealed to delete. */
      readonly unrecorded_users?: Sealed<readonly string[]>;
    }
  | {
      /** Some embers were made and recorded, then a creation failed: the Secret holds those made. */
      readonly ok: false;
      readonly reason: "partial";
      readonly code: string;
      readonly count: number;
      readonly types: readonly TypeCount[];
      readonly bait: Sealed<Bait>;
      readonly unrecorded_users?: Sealed<readonly string[]>;
    }
  | {
      /** Embers were made but the Secret write failed: the identifiers are handed over sealed, to record or delete. */
      readonly ok: false;
      readonly reason: "secret_write_failed";
      readonly code: string;
      readonly unrecorded: Sealed<readonly SecretEmber[]>;
      readonly unrecorded_users?: Sealed<readonly string[]>;
      readonly bait: Sealed<Bait>;
    };

function typeCounts(made: readonly SecretEmber[]): readonly TypeCount[] {
  return CREATABLE_KINDS.map((k) => ({ type_label: EMBER_TYPE_LABELS[k], n: made.filter((m) => m.kind === k).length }))
    .filter((t) => t.n > 0)
    .map((t) => Object.freeze(t));
}

const codeOf = (e: unknown): string => (e instanceof AwsCallError ? e.code : "Error");

const ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

function randomText(random: (n: number) => number, length: number): string {
  let out = "";
  for (let i = 0; i < length; i += 1) out += ALNUM[random(ALNUM.length)] ?? "x";
  return out;
}

/** The embers file the scanner reads (src/embers/registry.ts parseEmberSecret). */
export function embersDocument(made: readonly SecretEmber[]): string {
  return JSON.stringify({ v: 1, embers: made.map((e) => ({ kind: e.kind, id: e.id })) });
}

async function readRegistry(aws: AwsCaller, path: string): Promise<RegistryRefusal | { ok: true; token: string }> {
  try {
    const state = registryState(
      path,
      await aws.call("secretsmanager", "DescribeSecret", { SecretId: path }, Described),
    );
    if (state.is === "unread") return { ok: false, reason: "secret_unreadable" };
    if (state.is === "deleting") return { ok: false, reason: "registry_deleting" };
    if (state.is === "recorded") return { ok: false, reason: "already_recorded", version: state.version };
    return { ok: true, token: setToken(path, state) };
  } catch (e) {
    return { ok: false, reason: "secret_unreadable", code: codeOf(e) };
  }
}

/**
 * Reads the registry and the account's names, and chooses a name for each kind asked. A kind whose names cannot be
 * composed is skipped; the plan is refused only when none is left. Writes nothing.
 */
export async function planEmbers(aws: AwsCaller, input: CreateEmbersInput): Promise<EmberPlan | PlanRefusal> {
  let path: string;
  try {
    path = secretsManagerPath(input.installId);
  } catch {
    return { ok: false, reason: "bad_input" };
  }
  const asked = [...new Set(input.kinds)];
  if (!/^[0-9]{12}$/.test(input.account) || asked.length === 0) return { ok: false, reason: "bad_input" };
  if (asked.some((k) => !(CREATABLE_KINDS as readonly string[]).includes(k))) return { ok: false, reason: "bad_input" };
  const registry = await readRegistry(aws, path);
  if (!registry.ok) return registry;

  let samples: Samples;
  try {
    samples = await sampleNames(aws);
  } catch (e) {
    return { ok: false, reason: "sampling_failed", code: codeOf(e) };
  }
  const iamTaken = new Set([...samples.users, ...samples.roles]);
  const names = new Map<CreatableKind, string>();
  for (const kind of asked) {
    const name =
      kind === "access_key"
        ? composeName(samples.users, iamTaken, input.random, IAM_NAME)
        : kind === "role"
          ? composeName(samples.roles, iamTaken, input.random, IAM_NAME)
          : composeName(samples.secrets, new Set(samples.secrets), input.random, SECRET_NAME);
    if (name === null) continue;
    names.set(kind, name);
    if (kind !== "secret") iamTaken.add(name);
  }
  const skipped = asked.filter((k) => !names.has(k));
  if (names.size === 0) return { ok: false, reason: "too_few_samples", skipped };
  const kinds = [...names.keys()];
  return { ok: true, path, account: input.account, kinds, skipped, names: new Sealed(names) };
}

/**
 * Creates the planned embers and writes their identifiers to the install's embers secret. The registry is read again
 * first: a person may have taken any time to confirm the plan. Never a tag, a boundary, a policy, a stack.
 */
export async function createEmbers(
  aws: AwsCaller,
  plan: EmberPlan,
  random: CreateEmbersInput["random"],
): Promise<CreateEmbersResult> {
  const registry = await readRegistry(aws, plan.path);
  if (!registry.ok) return registry;

  const made: SecretEmber[] = [];
  // A user whose access key failed: an IAM user Warden made that no ember id names.
  const orphans: string[] = [];
  const bait: { -readonly [K in keyof Bait]: Bait[K] } = {};
  let failed: string | undefined;
  for (const [kind, name] of plan.names.reveal()) {
    try {
      if (kind === "access_key") {
        const user = await aws.call("iam", "CreateUser", { UserName: name }, CreatedUser);
        let key: z.infer<typeof CreatedKey>;
        try {
          key = await aws.call("iam", "CreateAccessKey", { UserName: user.User.UserName }, CreatedKey);
        } catch (e) {
          orphans.push(user.User.UserName);
          throw e;
        }
        made.push({ kind, id: key.AccessKey.AccessKeyId });
        bait.access_key = {
          id: key.AccessKey.AccessKeyId,
          secret: key.AccessKey.SecretAccessKey,
          user: user.User.UserName,
        };
      } else if (kind === "role") {
        const trust = {
          Version: "2012-10-17",
          Statement: [
            { Effect: "Allow", Principal: { AWS: `arn:aws:iam::${plan.account}:root` }, Action: "sts:AssumeRole" },
          ],
        };
        const role = await aws.call(
          "iam",
          "CreateRole",
          { RoleName: name, AssumeRolePolicyDocument: JSON.stringify(trust) },
          CreatedRole,
        );
        made.push({ kind, id: role.Role.Arn });
        bait.role = { arn: role.Role.Arn };
      } else {
        const value = JSON.stringify({
          username: randomText(random, 10),
          password: randomText(random, 32),
        });
        const secret = await aws.call(
          "secretsmanager",
          "CreateSecret",
          { Name: name, SecretString: value },
          CreatedSecret,
        );
        made.push({ kind, id: secret.ARN });
        bait.secret = { name, arn: secret.ARN, value };
      }
    } catch (e) {
      failed = codeOf(e);
      break;
    }
  }
  const leftover = orphans.length === 0 ? {} : { unrecorded_users: new Sealed(Object.freeze([...orphans])) };
  if (made.length === 0) return { ok: false, reason: "create_failed", code: failed ?? "Error", ...leftover };

  try {
    await aws.call(
      "secretsmanager",
      "PutSecretValue",
      { SecretId: plan.path, SecretString: embersDocument(made), ClientRequestToken: registry.token },
      Written,
    );
  } catch (e) {
    return {
      ok: false,
      reason: "secret_write_failed",
      code: codeOf(e),
      unrecorded: new Sealed(Object.freeze(made.map((m) => Object.freeze({ ...m })))),
      ...leftover,
      bait: new Sealed(Object.freeze(bait)),
    };
  }
  const summary = {
    count: made.length,
    types: typeCounts(made),
    bait: new Sealed<Bait>(Object.freeze(bait)),
    ...leftover,
  };
  if (failed !== undefined) return { ok: false, reason: "partial", code: failed, ...summary };
  return { ok: true, ...summary };
}
