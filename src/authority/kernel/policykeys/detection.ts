// The detection area: which rules and detector packs run, the customer rules (`rules.custom`) and the adopted vendor
// rule pack (`rules.vendor_pack`), how a new rule earns the right to post, what the scanner reads of a cluster, which
// GuardDuty protections it reports, the expected Cognito pools and the revocation set (the `rules`, `detectors`,
// `kubernetes`, `guardduty`, `cognito`, `revocations` and `dns` keys of PolicyFile).
//
// This file imports only sibling kernel files and its own data.

import { canon, parseCanonical } from "../canon.js";
import neverQuiet from "../data/never-quiet.json" with { type: "json" };
import { sha256, utf8 } from "../intrinsics.js";
import { EMPTY_PACK, type PackFacts, type PackRef, packDelta, packDeltaClass, readPack } from "../packdelta.js";
import { parseStrict } from "../strictjson.js";
import {
  addLouds,
  addQuiets,
  always,
  and,
  arr,
  bool,
  type Check,
  cls,
  int,
  isoDateTime,
  obj,
  oneOf,
  type PolicyContext,
  type PolicyRowSpec,
  type RowVerdict,
  refuse,
  scale,
  smallerLouder,
  stricter,
  type Transition,
  text,
} from "./row.js";

const RULE_ID = text(/^V-[0-9]{3}[a-z]?$/, 8);
const NEVER_QUIET_RULES: readonly string[] = Object.freeze([...neverQuiet.rules]);
const SELF_CODES: readonly string[] = Object.freeze([...neverQuiet.self_codes]);

const HEX64 = text(/^[0-9a-f]{64}$/, 64);

function hex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// rules.custom
//
// A map from `CR-nnn` to {version, status, severity, body_sha256, body, preview_sha256}, at most 100 entries. The
// entry carries the rule's severity beside the body's hash, so the kernel classes a severity change without reading
// WDC1; the scanner refuses a body whose own severity differs (CUSTOM_RULE_INVALID). The kernel checks the shape only:
// the id, status, severity, the body's size, that it is strict JSON with `lang: "wdc1"`, and that it hashes to
// `body_sha256`. The full language check runs in the console before signing and in the scanner before use.

/** Customer rules may not be critical: critical is reserved for Warden's own rules. */
const CUSTOM_SEVERITIES = ["info", "low", "medium", "high"] as const;
/** A body is at most 8 KiB of printable ASCII, so its length in characters is its length in bytes. */
export const CUSTOM_BODY_MAX_BYTES = 8192;
export const CUSTOM_RULES_MAX = 100;

// A subject never names a vendor rule, a self code or another policy key: the alphabet is `CR-nnn`, and the
// never-quiet lists are held apart by name as well, so a later change to either alphabet cannot let one through.
const notNeverQuiet = (c: Check): Check =>
  Object.assign((v: unknown) => c(v) && !NEVER_QUIET_RULES.includes(v as string) && !SELF_CODES.includes(v as string), {
    spec: c.spec,
  }) as Check;

const CUSTOM_ID = notNeverQuiet(text(/^CR-[0-9]{3}$/, 6));
const PACK_RULE_SUBJECT = /^P-[0-9]{3}$/;

function wdc1Body(entry: Readonly<Record<string, unknown>>): boolean {
  const body = entry.body as string;
  if (hex(sha256(utf8(body))) !== entry.body_sha256) return false;
  const parsed = parseStrict(body);
  if (!parsed.ok) return false;
  const doc = parsed.value;
  return typeof doc === "object" && doc !== null && !Array.isArray(doc) && (doc as { lang?: unknown }).lang === "wdc1";
}

const CUSTOM_ENTRY = and(
  obj({
    version: int(1, 1_000_000),
    status: oneOf("shadow", "live"),
    severity: oneOf(...CUSTOM_SEVERITIES),
    body_sha256: HEX64,
    body: text(/^[\x20-\x7e]+$/, CUSTOM_BODY_MAX_BYTES),
    preview_sha256: HEX64,
  }),
  wdc1Body,
);

type Entry = Readonly<{ status: string; severity: string } & Record<string, unknown>>;

function entryAt(map: unknown, subject: string | undefined): Entry | null {
  const m = map as Readonly<Record<string, Entry>>;
  return subject !== undefined && Object.hasOwn(m, subject) ? (m[subject] as Entry) : null;
}

const sevRank = (s: string): number => (CUSTOM_SEVERITIES as readonly string[]).indexOf(s);

// A high rule turned on now (added live, or made live, or raised to high while live) is the cost-and-load rule's case
// (as applies it): it raises findings that start agent work at once, so it waits a lock and a notice instead of being
// loud. The rule's stricter class there is access, which persists like loud; quiet would decay and drop the rule at its
// expiry.
function onNow(after: Entry, before: Entry | null): RowVerdict {
  const highNow = after.status === "live" && after.severity === "high";
  const wasHighLive = before !== null && before.status === "live" && before.severity === "high";
  return highNow && !wasHighLive ? stricter(cls("loud"), cls("access")) : cls("loud");
}

// Only the entry's severity and version may be mirrored in a replacement body. Comparing the entire
// canonical result also covers fixtures, metadata and fields added in future language revisions.
function mirrorsSeverity(before: Entry, after: Entry): boolean {
  const parsed = parseCanonical(before.body as string);
  if (!parsed.ok || !parsed.value || typeof parsed.value !== "object" || Array.isArray(parsed.value)) return false;
  const doc = parsed.value as Record<string, unknown>;
  return (
    doc.severity === before.severity &&
    doc.version === before.version &&
    canon({ ...doc, severity: after.severity, version: after.version }) === after.body
  );
}

function customClassify(t: Transition): RowVerdict {
  const before = entryAt(t.before, t.subject);
  if (t.op === "unset") return cls("quiet");
  const after = entryAt(t.after, t.subject) as Entry;
  // Adding a rule: in shadow it can only add "would have fired"; live, the cost-and-load rule may hold it.
  if (before === null) return after.status === "shadow" ? cls("loud") : onNow(after, null);
  let raises = false;
  let narrows = false;
  if (before.status !== after.status) {
    if (after.status === "live") raises = true;
    else narrows = true;
  }
  const d = sevRank(after.severity) - sevRank(before.severity);
  if (d > 0) raises = true;
  if (d < 0) narrows = true;
  if (before.preview_sha256 !== after.preview_sha256) narrows = true;
  if (before.body !== after.body) {
    if (d <= 0 || !mirrorsSeverity(before, after)) narrows = true;
  } else if (before.version !== after.version || before.body_sha256 !== after.body_sha256) narrows = true;
  if (raises && narrows) return refuse("split_change");
  if (narrows) return cls("quiet");
  return onNow(after, before);
}

// ---------------------------------------------------------------------------------------------------------------
// rules.vendor_pack
//
// The adopted pack, `{serial, sha256}`, or null for none. The class is a pure function of the two pack bodies, which
// the folder supplies by hash (kernel/packdelta.ts); without them the change is refused. Licence-exempt in every
// state (licstate.ts), like `release.adopt`.

const PACK_REF: Check = Object.assign(
  (v: unknown) => v === null || obj({ serial: int(1, 1_000_000_000), sha256: HEX64 })(v),
  { spec: obj({ serial: int(1, 1_000_000_000), sha256: HEX64 }).spec },
) as Check;

function packAt(ref: unknown, ctx: PolicyContext | undefined): PackFacts | null {
  if (ref === null) return EMPTY_PACK;
  const r = ref as PackRef;
  const bytes = ctx?.bodies?.(r.sha256) ?? null;
  return readPack(r, bytes);
}

function packClassify(t: Transition, ctx?: PolicyContext): RowVerdict {
  const before = packAt(t.before, ctx);
  const after = packAt(t.after, ctx);
  if (before === null || after === null) return refuse("pack_unknown");
  // A pack never names a vendor code rule or a self code: readPack admits only `P-nnn` ids, held here by name too.
  for (const id of after.rules.keys()) {
    if (!PACK_RULE_SUBJECT.test(id) || NEVER_QUIET_RULES.includes(id) || SELF_CODES.includes(id)) {
      return refuse("pack_unknown");
    }
  }
  return cls(packDeltaClass(packDelta(before, after)));
}

// Packs with `core` fixed: adding a pack is loud, removing one quiet, and `core` never leaves.
function packs(key: string, names: readonly string[]): PolicyRowSpec {
  return {
    key,
    shape: "list",
    check: oneOf(...names),
    max_items: names.length,
    classify: (t: Transition) =>
      t.op === "add" ? cls("loud") : t.item === "core" ? refuse("fixed_key") : cls("quiet"),
  };
}

export const DETECTION_ROWS: readonly PolicyRowSpec[] = [
  packs("rules.packs", ["core", "crypto-signing", "cognito", "edge"]),
  // A longer shadow keeps a new rule from posting for longer.
  { key: "rules.shadow_days", shape: "value", check: int(1, 90), classify: smallerLouder },
  // A higher bar holds more rules back from posting; a lower one lets more post.
  { key: "rules.precision_bar", shape: "value", check: int(0, 1000), encoding: "permille", classify: smallerLouder },
  // More reviews delay a shadow rule's posting and a posting rule's measurement alike, so neither way is louder.
  { key: "rules.min_reviews", shape: "value", check: int(1, 100), classify: always("quiet") },
  // live or shadow, with no `off`. Pinning live is loud; pinning shadow is quiet and refused for a rule that is never
  // quiet. Unpinning a shadow rule cannot make it quieter than shadow; unpinning a live one can.
  {
    key: "rules.status",
    shape: "map",
    subject: RULE_ID,
    check: oneOf("live", "shadow"),
    max_items: 500,
    classify: (t: Transition) => {
      if (t.op === "set") {
        if (t.item === "live") return cls("loud");
        return NEVER_QUIET_RULES.includes(t.subject ?? "") ? refuse("never_quiet_rule") : cls("quiet");
      }
      const was = (t.before as Readonly<Record<string, unknown>>)[t.subject ?? ""];
      return cls(was === "shadow" ? "loud" : "quiet");
    },
  },
  {
    key: "rules.custom",
    shape: "map",
    subject: CUSTOM_ID,
    check: CUSTOM_ENTRY,
    max_items: CUSTOM_RULES_MAX,
    classify: customClassify,
    // Read by the rules step's interpreter, not by the scanner's policy projection.
    reader: "rules",
  },
  {
    key: "rules.vendor_pack",
    shape: "value",
    check: PACK_REF,
    classify: packClassify,
    replay: "signed_before",
    reader: "rules",
  },
  // V-048's age limits for an AMI in use and for a running image with fixable high matches. A smaller limit raises more
  // findings, so lowering is loud and raising quiet.
  { key: "vulns.ami_max_age_days", shape: "value", check: int(30, 3650), classify: smallerLouder },
  { key: "vulns.image_max_age_days", shape: "value", check: int(30, 3650), classify: smallerLouder },
  packs("detectors.packs", ["core", "crypto"]),
  {
    key: "kubernetes.configmap_values",
    shape: "value",
    check: oneOf("scan-values", "names-only", "off"),
    classify: scale(["scan-values", "names-only", "off"]),
  },
  {
    key: "guardduty.optional_protections",
    shape: "value",
    check: oneOf("report", "ignore"),
    classify: scale(["report", "ignore"]),
  },
  {
    key: "guardduty.empty_region_exceptions",
    shape: "list",
    check: text(/^\d{12}:[a-z]{2}(-[a-z]+)+-[0-9]$/, 48),
    max_items: 64,
    classify: addQuiets,
  },
  // A pool's declared settings stand in for what the baseline observed, so any change may quiet a finding.
  {
    key: "cognito.pools",
    shape: "map",
    subject: text(/^[a-z]{2}(-[a-z]+)+-[0-9]_[A-Za-z0-9]{5,}$/, 128),
    check: obj(
      {},
      {
        self_signup: bool,
        auth_flows: arr(text(/^ALLOW_[A-Z_]+$/, 64), 16),
        tier_min: oneOf("LITE", "ESSENTIALS", "PLUS"),
      },
    ),
    max_items: 100,
    classify: always("quiet"),
  },
  // V-016's revocation set: a revocation makes any later use an alert.
  {
    key: "revocations",
    shape: "list",
    check: obj({
      kind: oneOf("access_key", "user", "role", "access_entry", "login_profile", "kms_key", "session"),
      id: text(/^[A-Za-z0-9:/_.*+=@-]{1,2048}$/),
      revoked_at: isoDateTime,
    }),
    max_items: 1000,
    classify: addLouds,
  },
  // Phase 3: the loader admits only the empty list, so no change applies.
  { key: "dns.providers", shape: "list", check: () => false, max_items: 0, classify: () => refuse("fixed_key") },
];
