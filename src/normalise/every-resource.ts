import type { JsonValue } from "../model/index.js";
import { globMatch, globMeets, type Piece } from "../rules/shared/glob.js";
import { PARTITIONS } from "../rules/shared/regions.js";

// A Resource entry that names every resource of a kind, such as `arn:aws:iam::111122223333:role/*`, stored beside its
// keyed entry: the pattern itself is a hash by the time a rule reads it. An account is kept when the entry names one, and
// so is the Region, or the Region pattern, of an entry held to some. A kind that has Regions keeps the partition they are
// in, or its pattern.
export const RESOURCE_KINDS = [
  "iam:role",
  "iam:user",
  "iam:group",
  "iam:policy",
  "kms:key",
  "secretsmanager:secret",
] as const;
export type ResourceKind = (typeof RESOURCE_KINDS)[number];
// A NotResource is asked about these too: a Deny takes every one of them that it does not leave out.
const GRANT_KINDS = [...RESOURCE_KINDS, "lambda:function", "ec2:instance", "s3:object"] as const;
// The rest of IAM: asked about only to tell what a Deny of an action on them takes.
export const MINOR_KINDS = [
  "iam:instance-profile",
  "iam:mfa",
  "iam:sms-mfa",
  "iam:oidc-provider",
  "iam:saml-provider",
  "iam:server-certificate",
] as const;
export const SPARED_KINDS = [...GRANT_KINDS, ...MINOR_KINDS] as const;
export type SparedKind = (typeof SPARED_KINDS)[number];
// The kinds whose ARN names no Region.
export const regionless = (kind: SparedKind): boolean => /^(?:iam|s3):/.test(kind);

const SEPARATOR: Readonly<Record<string, string>> = { secretsmanager: ":", lambda: ":" };
const ACCOUNT = /^[0-9]{12}$/;
const REGION_PATTERN = /^[a-z0-9*?-]{1,32}$/;
const ANY = /^\*+$/;
// Names no entry can spell out, at the root and under a path: one that matches both has only wildcards after the kind.
// `role/*/*` matches the second alone, for it leaves out every role at the root.
const UNSPELLED = ["\0", `${"\0/".repeat(32)}\0`];

// In an identity policy AWS reads an ARN that stops short of its six parts as one with a wildcard for each that is
// missing. A part that is there and empty is not missing, and a colon inside a variable parts nothing. In the policy of a
// resource it does not, so whoever knows the policy completes its entries, and what is asked of one below reads it as it
// is given.
const PARTS = 6;
export function completeArn(entry: string): string {
  if (!entry.startsWith("arn:")) return entry;
  const parts = entry.replace(/\$\{[^}]*\}/g, "").split(":").length;
  return entry + ":*".repeat(Math.max(0, PARTS - parts));
}

// Empty for a bare `*`, which is every resource there is and is kept as written.
export function everyResourceOf(
  entry: string,
  kinds: readonly SparedKind[] = RESOURCE_KINDS,
): { [key: string]: JsonValue }[] {
  const [arn, partition = "", service = "", region = "", account = "", ...rest] = entry.split(":");
  if (arn !== "arn" || rest.length === 0) return [];
  const named = ACCOUNT.test(account);
  const placed = named || globMatch(account, "\0".repeat(12));
  const resource = rest.join(":");
  const someRegions = region !== "" && !ANY.test(region);
  const somePartitions = !ANY.test(partition);
  // No Region or partition is spelled another way, so such an entry reaches nothing.
  if ((someRegions && !REGION_PATTERN.test(region)) || (somePartitions && !REGION_PATTERN.test(partition))) return [];
  return kinds
    .filter((kind) => {
      // An object's ARN names no account, and a bucket before its key.
      if (kind === "s3:object")
        return (
          globMatch(service, "s3") &&
          [region, account].every((part) => globMatch(part, "")) &&
          UNSPELLED.every((name) => globMatch(resource, `\0/${name}`))
        );
      if (!placed) return false;
      const [owner = "", type = ""] = kind.split(":");
      const prefix = `${type}${SEPARATOR[owner] ?? "/"}`;
      return globMatch(service, owner) && UNSPELLED.every((name) => globMatch(resource, prefix + name));
    })
    .map((kind) => ({
      every_kind: kind,
      ...(somePartitions && !regionless(kind) ? { every_partition: partition } : {}),
      ...(named ? { every_account: account } : {}),
      ...(someRegions ? { every_region: region } : {}),
    }));
}

const OWN_USER = /^arn:aws[a-z-]*:iam::([0-9]{12}|\*):user\/(\*?)\$\{aws:username\}$/;

// What a rule compares with one ARN it knows by its hash.
export const NAMED_KINDS = ["iam:role", "iam:user", "iam:group", "kms:key"] as const satisfies readonly ResourceKind[];

// The six parts of the ARN of a kind, each in every form it takes. A part is held to what AWS writes there, so that no
// wildcard finds the name of one service in the partition, the Region or the resource of another.
const DIGIT: Piece = { takes: /[0-9]/ };
const LETTERS: Piece = { takes: /[a-z-]/, many: true };
const NAME: Piece = { takes: /[^:]/, many: true };
const KEY_ID: Piece = { takes: /[a-z0-9-]/, many: true };
const REGION: Piece[] = [LETTERS, "-", LETTERS, "-", DIGIT];
const partsOf = (kind: (typeof NAMED_KINDS)[number]): Piece[][][] => {
  const [owner = "", type = ""] = kind.split(":");
  return [
    [[..."arn"]],
    PARTITIONS.map((name) => [...name]),
    [[...owner]],
    regionless(kind) ? [[]] : [REGION, [...REGION, DIGIT]],
    [Array<Piece>(12).fill(DIGIT)],
    [[...type, "/", kind === "kms:key" ? KEY_ID : NAME]],
  ];
};
const SHAPES = NAMED_KINDS.map((kind) => {
  const parts = partsOf(kind);
  const whole = parts.reduce((arns, forms) => arns.flatMap((arn) => forms.map((form) => [...arn, ":", ...form])));
  return { kind, parts, whole };
});

// The partition and the Region a pattern is held to, each spelled out or itself a pattern. With fewer than six parts a
// wildcard runs past a colon and the place of a part says nothing: one spelled out is still a whole part of the ARN, and
// of these ARNs only the Region begins with a word and a hyphen, but for a partition.
const REGION_HEAD = /^(?!aws-)[a-z]+-[^*?]*/;
function placeOfPattern(parts: readonly string[]): { partition: string; region: string } {
  if (parts.length === PARTS) return { partition: parts[1] ?? "", region: parts[3] ?? "" };
  const partition = parts.find((part) => PARTITIONS.includes(part)) ?? "*";
  const regional = parts.find((part) => REGION_HEAD.test(part)) ?? "*";
  const head = REGION_HEAD.exec(regional)?.[0] ?? "";
  return { partition, region: head === regional ? regional : `${head}*` };
}

// The kinds of which a pattern, or an entry with a variable, may name some and does not name all. The entry for the
// calling user is said apart.
export function someResourceOf(entry: string): { [key: string]: JsonValue }[] {
  const pattern = entry.replace(/\$\{[^}]*\}/g, "*");
  if (pattern === "*" || !/[*?]/.test(pattern) || OWN_USER.test(entry)) return [];
  const every = new Set(everyResourceOf(entry).map((e) => e.every_kind));
  const parts = pattern.split(":");
  const account = parts.find((part) => ACCOUNT.test(part));
  const { partition, region } = placeOfPattern(parts);
  const held = (part: string): boolean => REGION_PATTERN.test(part) && !ANY.test(part);
  return SHAPES.filter(({ kind, parts: arn, whole }) => {
    if (every.has(kind) || parts.length > PARTS) return false;
    // These ARNs have six parts: a wildcard runs past a colon only in a pattern of fewer.
    if (parts.length < PARTS) return whole.some((shape) => globMeets(pattern, shape));
    return arn.every((forms, i) => forms.some((form) => globMeets(parts[i] ?? "", form)));
  }).map(({ kind }) => ({
    some_kind: kind,
    ...(held(partition) && !regionless(kind) ? { some_partition: partition } : {}),
    ...(account === undefined ? {} : { some_account: account }),
    ...(held(region) && !regionless(kind) ? { some_region: region } : {}),
  }));
}

// The entry that names whichever user is calling, `arn:aws:iam::111122223333:user/${aws:username}`. The variable is the
// name without its path, so the entry reaches a user under one only where a wildcard stands in for it.
export function callingUserOf(entry: string): { [key: string]: JsonValue }[] {
  const [, account, path] = OWN_USER.exec(entry) ?? [];
  if (account === undefined) return [];
  return [
    { self_kind: "user", ...(account === "*" ? {} : { self_account: account }), self_path: path ? "any" : "root" },
  ];
}
