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
  // Metadata only, never the value: whether the embers secret already records a set (see createEmbers).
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

export type CreateEmbersResult =
  | {
      readonly ok: true;
      readonly count: number;
      readonly types: readonly TypeCount[];
      readonly bait: Sealed<Bait>;
    }
  | {
      readonly ok: false;
      readonly reason: "bad_input" | "too_few_samples" | "sampling_failed" | "create_failed";
      readonly kind?: CreatableKind;
      readonly code?: string;
      /** An IAM user created whose access key then failed: in no record, handed over sealed to delete. */
      readonly unrecorded_users?: Sealed<readonly string[]>;
    }
  | {
      /**
       * The embers secret already records a set, or could not be read: nothing is created, since a second set would
       * overwrite the first's only record and leave its embers in the account with no identifier anywhere.
       */
      readonly ok: false;
      readonly reason: "already_recorded" | "secret_unreadable";
      readonly code?: string;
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

/**
 * Samples the account's names, creates one ember per kind asked, and writes the identifiers to the install's embers
 * secret. Refuses before any write when a kind's names cannot be composed. Never a tag, a boundary, a policy, a stack.
 */
export async function createEmbers(aws: AwsCaller, input: CreateEmbersInput): Promise<CreateEmbersResult> {
  let path: string;
  try {
    path = secretsManagerPath(input.installId);
  } catch {
    return { ok: false, reason: "bad_input" };
  }
  const kinds = [...new Set(input.kinds)];
  if (!/^[0-9]{12}$/.test(input.account) || kinds.length === 0) return { ok: false, reason: "bad_input" };
  if (kinds.some((k) => !(CREATABLE_KINDS as readonly string[]).includes(k))) return { ok: false, reason: "bad_input" };

  // One set per install: a set already recorded is never overwritten, since its embers would stay in the account with
  // no identifier anywhere. The hub seeds one empty version; the set gets a fixed version ID so a concurrent
  // write with different identifiers cannot overwrite it. The command reads only staging metadata.
  const versionId = createHash("sha256").update(`embers:${path}`).digest("hex");
  try {
    const d = await aws.call("secretsmanager", "DescribeSecret", { SecretId: path }, Described);
    const versions = d.VersionIdsToStages ?? {};
    const stages = Object.values(versions);
    if (
      Object.hasOwn(versions, versionId) ||
      stages.length > 1 ||
      (d.Description !== INITIAL_EMBERS_DESCRIPTION && stages.some((labels) => labels.includes("AWSCURRENT")))
    ) {
      return { ok: false, reason: "already_recorded" };
    }
    const [initial] = stages;
    if (initial?.length !== 1 || initial[0] !== "AWSCURRENT") {
      return { ok: false, reason: "secret_unreadable" };
    }
  } catch (e) {
    return { ok: false, reason: "secret_unreadable", code: codeOf(e) };
  }

  let samples: Samples;
  try {
    samples = await sampleNames(aws);
  } catch (e) {
    return { ok: false, reason: "sampling_failed", code: codeOf(e) };
  }
  const iamTaken = new Set([...samples.users, ...samples.roles]);
  // Every name first: a kind the estate cannot name stops the act before anything exists.
  const names = new Map<CreatableKind, string>();
  for (const kind of kinds) {
    const name =
      kind === "access_key"
        ? composeName(samples.users, iamTaken, input.random, IAM_NAME)
        : kind === "role"
          ? composeName(samples.roles, iamTaken, input.random, IAM_NAME)
          : composeName(samples.secrets, new Set(samples.secrets), input.random, SECRET_NAME);
    if (name === null) return { ok: false, reason: "too_few_samples", kind };
    names.set(kind, name);
    if (kind !== "secret") iamTaken.add(name);
  }

  const made: SecretEmber[] = [];
  // A user whose access key failed: an IAM user Warden made that no ember id names.
  const orphans: string[] = [];
  const bait: { -readonly [K in keyof Bait]: Bait[K] } = {};
  let failed: string | undefined;
  for (const kind of kinds) {
    const name = names.get(kind) ?? "";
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
            { Effect: "Allow", Principal: { AWS: `arn:aws:iam::${input.account}:root` }, Action: "sts:AssumeRole" },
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
          username: randomText(input.random, 10),
          password: randomText(input.random, 32),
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
      { SecretId: path, SecretString: embersDocument(made), ClientRequestToken: versionId },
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
