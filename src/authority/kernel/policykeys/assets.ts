// The assets area: what is precious, what is public on purpose, which egress is the organisation's own, and the
// allowlists ("the four asset keys, `network.org_egress_cidrs`, the six allowlists"; the `assets` and `network` keys of
// PolicyFile and every key of Allowlists). Every row here carries a ceiling: a change that quiets states how many
// findings it quiets today and at most how many it may quiet in any run (kernel/effect.ts).
//
// Allowlists lower, never exempt (I7). Adding to one is quiet; removing from one is loud. The same holds for
// `public_by_design` and the organisation's egress ranges. The asset keys raise ranking: adding is loud.
//
// This file imports only sibling kernel files.

import {
  addLouds,
  addQuiets,
  always,
  and,
  cls,
  dayMs,
  described,
  int,
  isoDate,
  isoDateOrDateTime,
  obj,
  oneOf,
  type PolicyRowSpec,
  type RowRefusal,
  type RowVerdict,
  refuse,
  type Transition,
  text,
} from "./row.js";

const ARN_PATTERN = text(/^arn:[a-z-]+:[a-z0-9-]*:[a-z0-9-]*:[0-9*]*:[^\s]{1,1024}$/);
const RESOURCE_REF = text(/^[A-Za-z0-9:/_.*+=@-]{1,2048}$/);
const BUCKET = text(/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/, 63);
const TAG_MATCH = text(/^[^=\s]{1,128}=[^\s]{0,256}$/, 385);
const TOKEN = text(/^[A-Za-z0-9_.:/*+=-]{1,128}$/, 128);
const REASON = text(/^[^\r\n]+$/, 200);
const ACCOUNT_ID = text(/^[0-9]{12}$/, 12);
const EXECUTE_API_ARN = text(
  /^arn:aws(?:-[a-z]+)*:execute-api:(?:\*|[a-z]{2}(?:-[a-z]+)+-[0-9]):[0-9]{12}:[a-z0-9]{10}(?:\/\S{1,1024})?$/,
);
// One identity, named exactly: an IAM role or user, the path's alphabet and the name's, no wildcard anywhere.
const IDENTITY_ARN = text(
  /^arn:aws:iam::[0-9]{12}:(?:role|user)\/(?:[\x21-\x29\x2B-\x3E\x40-\x7E]{1,510}\/)?[A-Za-z0-9+=,.@_-]{1,64}$/,
);
// A deployer principal: the account may be `*`, the name after the last colon may not carry a wildcard.
const DEPLOYER = described(
  (v) => ARN_PATTERN(v) && !/[*?]/.test((v as string).slice((v as string).lastIndexOf(":") + 1)),
  { kind: "text", max: 2048 },
);
const CIDR_V4 =
  /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\/(?:3[0-2]|[12]?[0-9])$/;
// Lower-case groups of one to four hex digits, eight of them, or fewer with one `::` standing for the rest.
function cidrV6(s: string): boolean {
  const m = /^([0-9a-f:]{2,39})\/(12[0-8]|1[01][0-9]|[1-9]?[0-9])$/.exec(s);
  if (m === null) return false;
  const halves = (m[1] as string).split("::");
  if (halves.length > 2) return false;
  const groups = halves.map((h) => (h === "" ? [] : h.split(":")));
  if (!groups.every((g) => g.every((x) => /^[0-9a-f]{1,4}$/.test(x)))) return false;
  const n = groups.reduce((a, g) => a + g.length, 0);
  return halves.length === 2 ? n <= 7 : n === 8;
}
const CIDR = described((v) => text(/^[0-9a-f.:/]+$/, 43)(v) && (CIDR_V4.test(v as string) || cidrV6(v as string)), {
  kind: "text",
  max: 43,
});

/** The widest prefix the organisation's own egress may name, per family. */
export const CIDR_FLOOR = Object.freeze({ v4: 8, v6: 24 });

function cidrFloor(t: Transition): RowRefusal | null {
  if (t.op !== "add" || typeof t.item !== "string") return null;
  const [addr, len] = t.item.split("/");
  const floor = (addr as string).includes(":") ? CIDR_FLOOR.v6 : CIDR_FLOOR.v4;
  return Number(len) < floor ? "cidr_too_wide" : null;
}

const DAY_MS = 86_400_000;
const REVIEW_MAX_DAYS = 90;

// `expires` follows `reviewed` by at most 90 days, as the loader holds it.
function reviewWindow(e: Readonly<Record<string, unknown>>): boolean {
  const r = dayMs(e.reviewed);
  const x = dayMs(e.expires);
  return r !== null && x !== null && x > r && x - r <= REVIEW_MAX_DAYS * DAY_MS;
}

function list(
  key: string,
  check: PolicyRowSpec["check"],
  classify: PolicyRowSpec["classify"],
  uniqueBy?: string,
): PolicyRowSpec {
  return {
    key,
    shape: "list",
    check,
    max_items: 500,
    ceiling: true,
    classify,
    ...(uniqueBy === undefined ? {} : { unique_by: uniqueBy }),
  };
}

// `assets.embers`: the kernel's copy of the loader's EmberRegistry (src/model/config.ts). Register is loud, retire is
// quiet; under one salt a change that both adds and removes is two changes, and a new salt over a standing set is a
// retire and a register. At most as many embers as one `ember.drill` record may name.
export const EMBER_LABELS: Readonly<Record<string, string>> = Object.freeze({
  access_key: "IAM access key",
  role: "IAM role",
  parameter: "SSM parameter",
  secret: "Secrets Manager secret",
  kms_key: "KMS key",
});
export const MAX_EMBERS = 64;
const HEX64 = text(/^[0-9a-f]{64}$/, 64);
const EMBER = and(
  obj({ kind: oneOf(...Object.keys(EMBER_LABELS)), h: HEX64, type_label: text(/^[A-Za-z ]+$/, 64) }),
  (e) => EMBER_LABELS[e.kind as string] === e.type_label,
);
const EMBER_SET = and(
  obj({
    salt: HEX64,
    embers: (v) => Array.isArray(v) && v.length >= 1 && v.length <= MAX_EMBERS && v.every(EMBER),
    count: int(1, MAX_EMBERS),
  }),
  (v) => {
    const hs = (v.embers as readonly { h: string }[]).map((e) => e.h);
    return v.count === hs.length && new Set(hs).size === hs.length;
  },
);

interface EmberSet {
  readonly salt: string;
  readonly embers: readonly { readonly h: string }[];
}

function emberClass(t: Transition): RowVerdict {
  const before = t.before as EmberSet | null;
  const after = t.after as EmberSet | null;
  if (before === null) return cls("loud");
  if (after === null) return cls("quiet");
  if (before.salt !== after.salt) return refuse("split_change");
  const b = new Set(before.embers.map((e) => e.h));
  const a = new Set(after.embers.map((e) => e.h));
  const added = [...a].some((h) => !b.has(h));
  const removed = [...b].some((h) => !a.has(h));
  if (added && removed) return refuse("split_change");
  return cls(removed ? "quiet" : "loud");
}

export const ASSETS_ROWS: readonly PolicyRowSpec[] = [
  list(
    "assets.classes",
    and(
      obj({
        match: obj({}, { arn_pattern: ARN_PATTERN, tag: TAG_MATCH }),
        class: oneOf("identity", "audit_log", "secret_store", "signing_key", "prod_db", "registry", "sensitive_origin"),
      }),
      (v) => Object.keys(v.match as object).length > 0,
    ),
    addLouds,
  ),
  list("assets.sensitive_buckets", BUCKET, addLouds),
  list("assets.public_by_design", RESOURCE_REF, addQuiets),
  // Raises, never lowers: execute-api:Invoke on one ranks as funds.
  list("assets.signing_apis", EXECUTE_API_ARN, addLouds),
  // The decoys, by salted hash. Nothing until a keeper signs a scanner-computed set.
  {
    key: "assets.embers",
    shape: "value",
    check: (v) => v === null || EMBER_SET(v),
    ceiling: true,
    classify: emberClass,
    // Nothing reads the signed set until the ember watcher ships, so the row never says "In effect" before.
    reader: "embers",
  },
  // Traffic from these ranges is the organisation's own. A range wider than /8 (IPv4) or /24 (IPv6) would make much of
  // the internet the organisation's own, so adding one is refused.
  { ...list("network.org_egress_cidrs", CIDR, addQuiets), admit: cidrFloor },
  list("allowlists.deployer_principals", DEPLOYER, addQuiets),
  list(
    "allowlists.known_external_accounts",
    obj({ id: ACCOUNT_ID, reason: REASON, expires: isoDateOrDateTime }),
    addQuiets,
  ),
  list("allowlists.intentionally_public_buckets", BUCKET, addQuiets),
  list(
    "allowlists.weak_imds_asgs",
    obj({ asg_or_lt_tag: TAG_MATCH, max_count: int(0, Number.MAX_SAFE_INTEGER) }),
    addQuiets,
  ),
  // Empty means the organisation's own registries, derived at run time. Removing the last entry falls back to that
  // derived set, which may be wider, so it is quiet.
  list("allowlists.image_registries", text(/^[a-z0-9.-]+(:[0-9]+)?$/, 253), (t: Transition) =>
    t.op === "add" || (t.after as readonly unknown[]).length === 0 ? cls("quiet") : cls("loud"),
  ),
  list(
    "allowlists.dormant_by_design",
    and(
      obj({
        arn: IDENTITY_ARN,
        kind: oneOf("break_glass", "org_access", "bootstrap", "warden"),
        owner: TOKEN,
        reason: REASON,
        reviewed: isoDate,
        expires: isoDate,
      }),
      reviewWindow,
    ),
    addQuiets,
    "arn",
  ),
  list(
    "allowlists.cluster_admins",
    and(obj({ arn: IDENTITY_ARN, owner: TOKEN, reason: REASON, reviewed: isoDate, expires: isoDate }), reviewWindow),
    addQuiets,
    "arn",
  ),
  // Which CDN fronts the estate decides which origin exposure is expected; any change may quiet.
  {
    key: "allowlists.cdn_provider",
    shape: "value",
    check: oneOf("cloudflare", "cloudfront", "fastly", "none"),
    ceiling: true,
    classify: always("quiet"),
  },
];
