// Bodies for the warrant tests: one valid body for every kind the warrant renders, with the facts the console would
// send beside it. Shared by kernel/describe.test.ts and src/signer/page.test.ts, so the kernel and the signer's port
// are held to the same bodies.

import { createHash, generateKeyPairSync } from "node:crypto";
import { PROOF_RECORD_NOTE } from "../../proof/wdp2/note.js";
import { type AuthorityKind, type KindClass, linkKindForClass } from "../kernel/body.js";
import { canon } from "../kernel/canon.js";
import type { LockRowId } from "../kernel/classes.js";
import type { WarrantFacts } from "../kernel/describe.js";
import { MANAGED_TEMPLATES } from "../kernel/describe-templates.js";
import { TRUST_PATH_FILES } from "../kernel/kinds/release-adopt.js";
import type { Json } from "../kernel/strictjson.js";

import { KNOWN_DRILLS, STATEMENT_SCHEMA } from "../words/proof-statement.js";

export const H = (c: string): string => c.repeat(64);
export const KEEPER_A = "k_01J9Q7AAAAAAAAAAAAAAAAAAAA";
export const KEEPER_B = "k_01J9Q7BBBBBBBBBBBBBBBBBBBB";
export const INSTALL_SHA256 = H("9");
export const CREATED = "2026-10-03T12:00:00Z";

/** The digest of a template this release ships. */
export function templateSha(id: string): string {
  const t = MANAGED_TEMPLATES.find((x) => x.id === id);
  if (t === undefined) throw new Error(`no template ${id}`);
  return t.sha256;
}

export function header(kind: AuthorityKind, floating = false): Record<string, Json> {
  return {
    ctx: "wardensec.authority.v2",
    kind,
    instance_id: "acme-prod",
    hub_account_id: "123456789012",
    generation: 1,
    epoch: 1,
    epoch_root: null,
    link: floating ? { anchor: { seq: 41, hash: H("a") } } : { prev: { seq: 41, hash: H("a") } },
    created: CREATED,
    sign_by: "2026-10-03T12:15:00Z",
    actor: KEEPER_A,
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    note: "Weekly review",
  };
}

// The link follows from the class: a body that signs its class (an `effect`) needs no word about it.
const floats = (own: Record<string, Json>): boolean => {
  const cls = (own.effect as { class?: KindClass } | undefined)?.class;
  return cls !== undefined && cls !== "special" && linkKindForClass(cls) === "anchor";
};

export function bodyText(kind: AuthorityKind, own: Record<string, Json>, floating = floats(own)): string {
  return canon({ ...header(kind, floating), ...own });
}

const spki = (alg: -7 | -8): string =>
  (alg === -8 ? generateKeyPairSync("ed25519") : generateKeyPairSync("ec", { namedCurve: "P-256" })).publicKey
    .export({ type: "spki", format: "der" })
    .toString("base64url");

export const CLAIM_1: Json = {
  credential_id: "Y3JlZGVudGlhbC1vbmU",
  alg: -7,
  spki: spki(-7),
  aaguid: "00000000-0000-0000-0000-000000000000",
};
export const CLAIM_2: Json = {
  credential_id: "Y3JlZGVudGlhbC10d28",
  alg: -8,
  spki: spki(-8),
  aaguid: "ee882879-721c-4913-9775-3dfcce97072a",
  label: "Phone",
};

export function genesisBody(own: Record<string, Json> = {}): string {
  const h = header("genesis");
  return canon({
    ...h,
    link: null,
    setup: { code: "ABCDEFGHIJKLMNOPQRSTUVWX" },
    install: {
      signing_rp_id: "sign.acme.example",
      signing_origin: "https://sign.acme.example",
      console_origin: "https://wardensec.acme.example",
      authority_bucket: "acme-wd-authority",
      release: { version: "1.0.0", release_sha256: H("1"), kernel_sha256: H("2"), seq: 1 },
      // A clear form is signed only where it hashes to the value beside it.
      params: [
        {
          stack: "hub",
          name: "AlertEmail",
          value_sha256: createHash("sha256").update("a@acme.example").digest("hex"),
          shown: "a@acme.example",
        },
      ],
      accepted_gaps: [],
    },
    keeper: { keeper_id: KEEPER_A, email_hmac: H("3"), display: "Ada Founder", credentials: [CLAIM_1] },
    people: [],
    quorum: { quiet: 1, access: 1, root: 1, defend: 1 },
    recovery: { lock_days: 7 },
    signing: { notice_hold: false },
    license: null,
    baseline: "defaults-v1",
    invite: { keeper_id: KEEPER_B, email_hmac: H("5"), display: "Bo Cofounder" },
    ...own,
  });
}

export const GENESIS = genesisBody();

export const INVITE = bodyText("keeper.invite", {
  person: { keeper_id: KEEPER_B, email_hmac: H("b"), display: "Bea Example" },
  expires: "2026-10-09T12:00:00Z",
});

const refTo = (seq: number, text: string, sha: string): Record<string, Json> => ({
  ref: { seq, body_sha256: sha },
  ref_body_c14n: text,
});

const QUIET_EFFECT: Json = {
  class: "quiet",
  before_sha256: H("c"),
  after_sha256: H("d"),
  basis: { run_id: "run-2026-10-03", report_hash: H("e") },
  quiets: ["f-1", "f-2", "f-3"],
  quiets_total: 3,
  ceiling: 8,
};

export interface WarrantCase {
  readonly name: string;
  readonly kind: AuthorityKind;
  readonly text: string;
  readonly facts: WarrantFacts;
  /** Bodies a case refers to, by hash, as the signer's page receives them. */
  readonly sentence: string;
  /** A test run's statement, for the seal and the publication that sign it by its hash. */
  readonly statement?: string;
  readonly proofRecords?: readonly string[];
}

/** A test run's statement as the run builds it (PROOF-DESIGN section 3), the one the seal and publish cases sign. */
const [proofDrill] = KNOWN_DRILLS;
if (proofDrill === undefined) throw new Error("missing drill");
const { title: _title, ...drill } = proofDrill;
export const PROOF_STATEMENT = canon({
  schema: STATEMENT_SCHEMA,
  id: "r7k2m9qa",
  subject: { domain: "example.com" },
  release: { version: "0.4.0-alpha.4", release_txt_sha256: H("a") },
  hosting: "eks",
  drill,
  defend: {
    on: true,
    orders: [{ id: "T1-fresh-key", version: 1, sha256: H("b"), in_force_since: "2026-10-03T08:00:00Z" }],
    caller_plan: "not_signed",
  },
  window: {
    first_move: "2026-10-04T09:10:00Z",
    last_move: "2026-10-04T09:11:00Z",
    ended: "2026-10-04T09:40:00Z",
  },
  caller: { seen_s: 45, signed_s: null, in_force_s: null },
  first_notice_s: 65,
  other_acts: 0,
  cleanup: { made: 25, removed: 25, verified_at: "2026-10-04T09:41:00Z" },
  coverage: { accounts_watched: 1, accounts_in_org: 1, regions: 1, trail_ok: true },
  open_findings: { critical: 0, high: 0, medium: 0, low: 0 },
  validity: { issued: "2026-10-04T09:42:00Z", expires: "2027-01-02T09:42:00Z" },
  order: { record_sha256: H("3"), not_before: "2026-10-04T09:00:00Z", expires: "2026-10-05T09:00:00Z" },
  steps: [
    step("read", 20, 20, 40, null, null),
    step("user", 10, 10, 190, 10, 160),
    step("key", 10, 9, 205, 9, 150),
    step("role", 5, 5, 230, 5, 170),
  ],
});

function step(
  move: string,
  made: number,
  seen: number,
  first: number,
  contained: number | null,
  median: number | null,
) {
  return {
    move,
    made,
    refused_by_your_controls: 0,
    seen,
    first_seen_s: first,
    worst_seen_s: first + 60,
    contained,
    median_contained_s: median,
    worst_contained_s: median === null ? null : median + 60,
    held_for_a_person: contained === null ? null : 0,
    held_reasons: [],
  };
}

export function facts(cls: KindClass, over: Partial<WarrantFacts> = {}): WarrantFacts {
  const lock: LockRowId = "none";
  return {
    class: cls,
    quorum: cls === "special" ? 0 : 1,
    keepers: 2,
    lock_row: lock,
    solo: false,
    signer_key_class: "synced",
    license_blocks: false,
    install_sha256: INSTALL_SHA256,
    ...over,
  };
}

// `sha` names the referenced body's hash; the caller computes it, since this file runs in the kernel's tests and the
// signer's alike.
export function warrantCases(sha: (text: string) => string): WarrantCase[] {
  const ref = (seq: number, text: string) => refTo(seq, text, sha(text));
  const suppress = bodyText("suppress", {
    target: { rule_id: "V-014b", fingerprint: H("1"), ahash: H("2"), max_severity: "high", finding_id: "f-7Hx2" },
    reason: "Known batch job",
    expires: "2026-11-02T12:00:00Z",
    effect: { class: "quiet.narrow", before_sha256: H("c"), after_sha256: H("d") },
  });
  // Only a class more than one approver decides is ever approved, so the record approved is a wide suppression.
  const wide = bodyText("suppress", {
    target: { rule_id: "V-014b", fingerprint: H("1"), ahash: H("2"), max_severity: "high", finding_id: "f-7Hx2" },
    reason: "Known batch job",
    expires: "2026-11-02T12:00:00Z",
    effect: QUIET_EFFECT,
  });
  const accept = bodyText("keeper.accept", { ...ref(42, INVITE), credentials: [CLAIM_1, CLAIM_2] });
  const proofOrder = bodyText("proof.order", {
    note: PROOF_RECORD_NOTE,
    run_id: "r7k2m9qa",
    pack_sha256: drill.sha256,
    boundary_sha256: H("6"),
    change_set_sha256: H("7"),
    scope: { accounts: ["123456789012"], regions: ["eu-west-1"], clusters: [] },
    ceiling_usd_cents: 100,
    lake_line_cents: 0,
    scan_interval_s: 86400,
    anchor: "trail",
    not_before: "2026-10-04T09:00:00Z",
    expires: "2026-10-05T09:00:00Z",
  });
  const statement = PROOF_STATEMENT.replace(H("3"), sha(proofOrder));
  const proofSeal = bodyText("proof.seal", {
    note: PROOF_RECORD_NOTE,
    created: "2026-10-04T09:43:00Z",
    sign_by: "2026-10-04T09:58:00Z",
    ref: { seq: 41, body_sha256: sha(proofOrder) },
    statement_sha256: sha(statement),
  });
  const c = (
    name: string,
    kind: AuthorityKind,
    text: string,
    f: WarrantFacts,
    sentence: string,
    statement?: string,
    proofRecords?: readonly string[],
  ): WarrantCase => ({
    name,
    kind,
    text,
    facts: f,
    sentence,
    ...(statement === undefined ? {} : { statement, proofRecords }),
  });
  return [
    c(
      "keeper.invite",
      "keeper.invite",
      INVITE,
      facts("root", { quorum: 2, lock_row: "root" }),
      "Invite Bea Example to approve changes, until 9 October 2026.",
    ),
    c("keeper.accept", "keeper.accept", accept, facts("special"), "Join as an approver with 2 passkeys."),
    c(
      "keeper.confirm",
      "keeper.confirm",
      bodyText("keeper.confirm", { ...ref(43, accept), spki_sha256: [H("3"), H("4")] }),
      facts("root", { lock_row: "keeper.confirm.census_raise", keepers: 1, solo: true }),
      "Confirm a new approver's 2 passkeys, after comparing every fingerprint with them.",
    ),
    c(
      "keeper.remove",
      "keeper.remove",
      bodyText("keeper.remove", { keeper_id: KEEPER_B, reason: "compromised" }),
      facts("root", { quorum: 2, lock_row: "root" }),
      `Remove approver ${KEEPER_B} as compromised, and end every quieting decision and order they made or approved.`,
    ),
    c(
      "credential.add",
      "credential.add",
      bodyText("credential.add", { credential: CLAIM_1 }),
      facts("root", { lock_row: "credential.add", keepers: 1, solo: true }),
      "Add a passkey to your approver.",
    ),
    c(
      "credential.revoke own",
      "credential.revoke",
      bodyText(
        "credential.revoke",
        { credential_id: "Y3JlZGVudGlhbC1vbmU", spki_sha256: H("3"), reason: "Lost phone" },
        true,
      ),
      facts("restraint"),
      "Revoke your passkey for good.",
    ),
    c(
      "credential.freeze another",
      "credential.freeze",
      bodyText("credential.freeze", { credential_id: "Y3JlZGVudGlhbC1vbmU", reason: "stolen" }, true),
      facts("standdown"),
      "Freeze a passkey for 72 hours; until then it can only take power away.",
    ),
    c(
      "quorum.set",
      "quorum.set",
      bodyText("quorum.set", { quorum: { quiet: 2, access: 2, root: 2, defend: 2 } }),
      facts("root", { quorum: 2, lock_row: "root" }),
      "Set the approvals needed: 2 to quiet, 2 for access, 2 for who decides, 2 for Defend.",
    ),
    c(
      "trust.restrict",
      "trust.restrict",
      bodyText("trust.restrict", { deny_aaguids: ["ee882879-721c-4913-9775-3dfcce97072a"] }),
      facts("root", { lock_row: "root" }),
      "Refuse passkeys of 1 authenticator model.",
    ),
    c(
      "recovery.set",
      "recovery.set",
      bodyText("recovery.set", { lock_days: 14 }),
      facts("root", { lock_row: "root" }),
      "Set the recovery wait to 14 days.",
    ),
    c(
      "witness.bind",
      "witness.bind",
      bodyText("witness.bind", {
        account_id: "210987654321",
        region: "eu-central-1",
        checkpoint_spki: "MCowBQYDK2VwAyEA",
        notice_policy_sha256: H("5"),
        courier_spki: "MFkwEwYHKoZIzj0CAQ",
        address_spki: "MIIBojANBgkqhkiG9w0B",
        seed_sha256: H("6"),
        keeper_role_arn: "arn:aws:iam::210987654321:role/WardensecWitnessKeeper",
      }),
      facts("root", { lock_row: "root.long" }),
      "Bind the Watchdog in account 210987654321, region eu-central-1.",
    ),
    c(
      "people.set viewer",
      "people.set",
      bodyText("people.set", { email_hmac: H("6"), display: "Cam Reader", role: "viewer" }),
      facts("access", { lock_row: "access.viewer" }),
      "Let Cam Reader read the console.",
    ),
    c(
      "policy.change",
      "policy.change",
      bodyText("policy.change", {
        change: { key: "digest.min_severity", op: "set", value: "high" },
        effect: QUIET_EFFECT,
        reason: "Too much mail",
        expires: "2027-01-01T00:00:00Z",
      }),
      facts("quiet", { quorum: 2, lock_row: "quiet" }),
      "Lowest severity in the digest: High and above.",
    ),
    c(
      "policy.change observe.emf detailed",
      "policy.change",
      bodyText("policy.change", {
        change: { key: "observe.emf", op: "set", value: "detailed" },
        effect: { class: "access", before_sha256: H("c"), after_sha256: H("d") },
        reason: "Dashboards",
      }),
      facts("access", { quorum: 2, lock_row: "access" }),
      "Metrics to CloudWatch: Detailed.",
    ),
    c(
      "policy.change export.targets securityhub",
      "policy.change",
      bodyText("policy.change", {
        change: {
          key: "export.targets",
          op: "add",
          value: {
            id: "x-01",
            sink: "securityhub",
            formats: ["asff"],
            content: ["findings"],
            min_severity: "high",
            text_mode: "ids_only",
          },
        },
        effect: { class: "access", before_sha256: H("c"), after_sha256: H("d") },
        reason: "SIEM",
      }),
      facts("access", { quorum: 2, lock_row: "access" }),
      "Where findings are exported: add x-01.",
    ),
    // the setting's headline and its value before and after, in the setting's own words. The value before is a fact the
    // console carries, proven by the body's signed before_sha256.
    c(
      "policy.change llm.enabled with the value before",
      "policy.change",
      bodyText("policy.change", {
        change: { key: "llm.enabled", op: "set", value: false },
        effect: { class: "restraint", before_sha256: sha("true"), after_sha256: sha("false") },
        reason: "Not yet",
      }),
      facts("restraint", { before: true }),
      "Agents may read findings: On to Off.",
    ),
    c(
      "policy.change rules.status for one check",
      "policy.change",
      bodyText("policy.change", {
        change: { key: "rules.status", op: "set", subject: "V-014b", value: "shadow" },
        effect: { class: "quiet", before_sha256: sha("{}"), after_sha256: H("d") },
        reason: "Noisy",
        expires: "2027-01-01T00:00:00Z",
      }),
      facts("quiet", { quorum: 2, lock_row: "quiet", before: {} }),
      "Checks held silent or switched on: V-014b held silent.",
    ),
    c(
      "policy.change agents.proposals remove",
      "policy.change",
      bodyText("policy.change", {
        change: { key: "agents.proposals", op: "remove", value: "suppress" },
        effect: { class: "restraint", before_sha256: H("c"), after_sha256: H("d") },
        reason: "Humans only",
      }),
      facts("restraint"),
      "How the agents' proposals are handled: remove quieting a finding.",
    ),
    c(
      "policy.change agents.models unset",
      "policy.change",
      bodyText("policy.change", {
        change: { key: "agents.models", op: "unset", subject: "triage" },
        effect: { class: "restraint", before_sha256: H("c"), after_sha256: H("d") },
        reason: "Back to the default",
      }),
      facts("restraint"),
      "Models the agents may use: clear triage.",
    ),
    c(
      "suppress",
      "suppress",
      suppress,
      facts("quiet.narrow"),
      "Suppress one finding of rule V-014b for up to 30 days, until 2 November 2026.",
    ),
    c(
      "accept_class",
      "accept_class",
      bodyText("accept_class", {
        class: {
          rule_id: "V-031",
          facts: { image_registry: "public.ecr.aws", privileged: false },
          max_severity: "medium",
        },
        reason: "Base images",
        expires: "2026-12-01T12:00:00Z",
        effect: QUIET_EFFECT,
      }),
      facts("quiet", { quorum: 2, lock_row: "quiet" }),
      "Let rule V-031 pass wherever these facts hold, until 1 December 2026.",
    ),
    // A basis over the list limit names 100 findings and counts the rest, which stay loud.
    c(
      "accept_class with a basis cut at its list limit",
      "accept_class",
      bodyText("accept_class", {
        class: {
          rule_id: "V-031",
          facts: { image_registry: "public.ecr.aws", privileged: false },
          max_severity: "medium",
        },
        reason: "Base images",
        expires: "2026-12-01T12:00:00Z",
        effect: {
          class: "quiet",
          before_sha256: H("c"),
          after_sha256: H("d"),
          basis: { run_id: "run-2026-10-03", report_hash: H("e") },
          quiets: Array.from({ length: 100 }, (_, n) => `f-${n}`),
          quiets_total: 102,
          ceiling: 102,
        },
      }),
      facts("quiet", { quorum: 2, lock_row: "quiet" }),
      "Let rule V-031 pass wherever these facts hold, until 1 December 2026.",
    ),
    c(
      "pass.extend",
      "pass.extend",
      bodyText("pass.extend", {
        ...ref(44, suppress),
        finding: { id: "f-9Kq1", fingerprint: H("7"), ahash: H("8"), severity: "low" },
        effect: { class: "quiet.narrow", before_sha256: H("c"), after_sha256: H("d"), ceiling: 1 },
      }),
      facts("quiet.narrow"),
      "Let one more finding, f-9Kq1, pass under record 44.",
    ),
    c(
      "secret.stage",
      "secret.stage",
      bodyText("secret.stage", { secret: "notify_address", value_id: "sv-01", fingerprint: H("1") }),
      facts("access", { lock_row: "access" }),
      "Stage a webhook address.",
    ),
    c(
      "defend.enable",
      "defend.enable",
      // the full body (the shape genesis carries), every field rendered.
      bodyText("defend.enable", {
        classes: ["identity", "contain"],
        scope: { accounts: ["111122223333"], clusters: [] },
        hold: [{ account_id: "111122223333", mode: "account" }],
        release_keyset_sha256: H("9"),
        settings: { breakglass: [{ arn: "arn:aws:iam::111122223333:role/Admin", unique_id: "AROAEXAMPLEEXAMPLE01" }] },
      }),
      facts("defend", { lock_row: "defend.enable" }),
      "Let Warden act in your accounts and clusters: identity, containment.",
    ),
    c(
      "defend.disable",
      "defend.disable",
      bodyText("defend.disable", {}),
      facts("defend", { lock_row: "defend.disable" }),
      "Turn Defend off.",
    ),
    c(
      "defend.pause",
      "defend.pause",
      bodyText("defend.pause", { reason: "Investigating" }, true),
      facts("standdown"),
      "Pause Defend now.",
    ),
    c(
      "defend.resume",
      "defend.resume",
      bodyText("defend.resume", {}),
      facts("defend", { lock_row: "defend.resume" }),
      "Resume Defend.",
    ),
    c(
      "defend.order_end",
      "defend.order_end",
      bodyText("defend.order_end", { ref: { seq: 39, body_sha256: H("3") } }, true),
      facts("standdown"),
      "End the standing order at record 39.",
    ),
    c(
      "defend.order_review",
      "defend.order_review",
      bodyText("defend.order_review", {
        ref: { seq: 39, body_sha256: H("3") },
        report: { would_fire: 2, sha256: H("4") },
      }),
      facts("loud"),
      "I opened the rehearsal report of the standing order at record 39: 2 would-have-fired events. Let it act.",
    ),
    c(
      "license.install",
      "license.install",
      bodyText("license.install", { license: "WDL1.eyJ2IjoxfQ.c2lnbmF0dXJl" }, true),
      facts("restraint", { license_blocks: true }),
      "Install a license.",
    ),
    c(
      "approve",
      "approve",
      bodyText("approve", ref(45, wide)),
      facts("quiet", { quorum: 2, lock_row: "quiet" }),
      "Approve record 45.",
    ),
    c(
      "withdraw",
      "withdraw",
      bodyText("withdraw", ref(45, suppress), true),
      facts("restraint"),
      "Cancel your own record 45 before it takes effect.",
    ),
    c(
      "veto",
      "veto",
      bodyText("veto", { ...ref(45, suppress), reason: "Not this one" }, true),
      facts("standdown"),
      "Cancel record 45 before it takes effect.",
    ),
    c(
      "countermand",
      "countermand",
      bodyText("countermand", ref(46, bodyText("defend.pause", { reason: "Investigating" }, true)), true),
      facts("countermand"),
      "Undo record 46, which lowered a defense or canceled a change.",
    ),
    c("revoke", "revoke", bodyText("revoke", ref(45, suppress), true), facts("restraint"), "End record 45."),
    c(
      "genesis",
      "genesis",
      GENESIS,
      facts("special"),
      "Set up who approves changes, with Ada Founder as the first approver.",
    ),
    c(
      "regenesis",
      "regenesis",
      bodyText("regenesis", {
        recovery: { code: "RC-7Q2M-XK4P-9T3W" },
        keeper: { keeper_id: KEEPER_B, email_hmac: H("b"), display: "Bea Example", credentials: [CLAIM_2] },
        reason: "Every key lost in a fire",
        carry: "policy",
      }),
      facts("special"),
      "Start approvals over, with Bea Example as the first approver.",
    ),
    c(
      "release.adopt",
      "release.adopt",
      bodyText("release.adopt", {
        version: "1.1.0",
        release_sha256: H("1"),
        kernel_sha256: H("2"),
        trust: {
          roots: H("3"),
          license_keys: H("4"),
          never_quiet: H("5"),
          defaults: H("6"),
          floors: H("7"),
          duties: H("8"),
        },
      }),
      facts("root", { quorum: 2, lock_row: "root.long" }),
      "Adopt Warden release 1.1.0.",
    ),
    c(
      "defend.settings",
      "defend.settings",
      bodyText("defend.settings", {
        limits: { acts_per_day: 12 },
        protected_add: ["arn:aws:iam::123456789012:role/Ops"],
      }),
      facts("defend", { lock_row: "defend.settings" }),
      "Change what Defend may do and to whom.",
    ),
    // the night watch subtype has words of its own.
    c(
      "defend.order night_watch",
      "defend.order",
      bodyText("defend.order", {
        subtype: "night_watch",
        name: "night-watch",
        window: { mode: "nightly", start: "22:00", end: "07:00", time_zone: "Europe/Lisbon" },
        scope: { accounts: ["123456789012"], regions: ["eu-central-1"] },
        may_contain: { roles: [], users: [] },
        automation: ["arn:aws:iam::123456789012:role/ci-deploy"],
        max_per_night: 3,
        max_targets: 10,
        class: "standard",
        not_before: "2026-10-04T12:00:00Z",
        rehearse_until: "2026-10-11T12:00:00Z",
        expires: "2026-11-01T12:00:00Z",
      }),
      facts("defend", { lock_row: "defend.order" }),
      "Start night watch night-watch until 1 November 2026: freeze only what a principal made in the last 15 minutes that nothing has used, and hold the principal for an approver.",
    ),
    // the managed subtype has words of its own too.
    c(
      "defend.order managed",
      "defend.order",
      bodyText("defend.order", {
        subtype: "managed",
        template: { id: "T3-escalation", version: 1, sha256: templateSha("T3-escalation"), release: "0.3.0-alpha.3" },
        scope: { accounts: ["123456789012"], regions: ["eu-central-1"] },
        exclude: { principals: ["arn:aws:iam::123456789012:role/ci-deploy"], paths: ["/deploy/"] },
        protect: ["AROAEXAMPLEPROTECT01"],
        origin: {
          mode: "listed",
          roles: [{ arn: "arn:aws:iam::123456789012:role/app", unique_id: "AROAEXAMPLEAPPROLE01" }],
          users: [],
        },
        caps: { per_hour: 6, per_activation: 3, live: 6 },
        class: "critical",
        box_s: 14400,
        undo: "box_end",
        not_before: "2026-10-03T12:00:00Z",
        rehearse_until: "2026-10-04T12:00:00Z",
        expires: "2026-11-01T12:00:00Z",
      }),
      facts("defend", { lock_row: "defend.order" }),
      "Start the managed standing order T3-escalation until 1 November 2026: Defend acts on its own only as this template says, within the bounds below.",
    ),
    c(
      "witness.change",
      "witness.change",
      bodyText("witness.change", {
        release_sha256: H("1"),
        zip_sha256: H("2"),
        template_sha256: H("3"),
        duty_sha256: H("4"),
        runtime_version_arn: `arn:aws:lambda:eu-central-1::runtime:${H("5")}`,
        runtime_until: "2027-04-30T00:00:00Z",
      }),
      facts("root", { quorum: 2, lock_row: "root.long" }),
      "Change the Watchdog's code to the one in an adopted release, on a runtime supported until 30 April 2027.",
    ),
    c(
      "witness.channels loud",
      "witness.channels",
      bodyText("witness.channels", {
        channels: [
          { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: H("1") },
          { channel_id: "C-0000000b", role: "notice", kind: "email", fp: H("2"), keeper_id: KEEPER_A, confirm: true },
          { channel_id: "C-0000000c", role: "report", kind: "webhook", fp: H("3"), format: "chat", events: ["run"] },
        ],
      }),
      facts("loud"),
      "Set where the Watchdog sends alarms, notices and reports.",
    ),
    c(
      "witness.ack",
      "witness.ack",
      bodyText("witness.ack", { letter_date: "2026-10-03", seal: "abacus abbey acorn acre adage adder" }),
      facts("loud"),
      "Acknowledge the Watchdog's letter of 2026-10-03.",
    ),
    c(
      "witness.test",
      "witness.test",
      bodyText("witness.test", { route: "pager" }),
      facts("loud"),
      "Send one labelled test message to the selected alert route.",
    ),
    c(
      "ember.drill",
      "ember.drill",
      bodyText("ember.drill", {
        h: [H("1"), H("2")],
        principal_arn_sha256: H("3"),
        not_before: "2026-10-03T14:00:00Z",
        not_after: "2026-10-03T14:30:00Z",
      }),
      facts("quiet", { lock_row: "quiet" }),
      "Dry run on 2 Decoys as one principal, on 3 October 2026, for at most 30 minutes.",
    ),
    c(
      "ember.except",
      "ember.except",
      bodyText("ember.except", { principal_arn_sha256: H("3"), h: "all", expires: "2026-12-01T00:00:00Z" }),
      facts("quiet", { lock_row: "quiet" }),
      "Let one principal read Decoy values without an alarm, until 1 December 2026.",
    ),
    c(
      "cluster.enrol",
      "cluster.enrol",
      bodyText("cluster.enrol", {
        account: "123456789012",
        region: "eu-central-1",
        name: "prod-eks",
        arn: "arn:aws:eks:eu-central-1:123456789012:cluster/prod-eks",
        uid: "0b0c0d0e-1111-4222-8333-444455556666",
        role_arn: "arn:aws:iam::123456789012:role/WardensecClusterReader",
        sign_key_arn: "arn:aws:kms:eu-central-1:123456789012:key/0b0c0d0e-1111-4222-8333-444455556666",
        spki: "MFkwEwYHKoZIzj0CAQ",
        mac_key_arn: "arn:aws:kms:eu-central-1:123456789012:key/1b0c0d0e-1111-4222-8333-444455556666",
        max_age_minutes: 1440,
        field_policy_accept: [H("7")],
      }),
      facts("root", { quorum: 2, lock_row: "root" }),
      "Trust the inside view of cluster prod-eks in account 123456789012.",
    ),
    c(
      "cluster.rekey",
      "cluster.rekey",
      bodyText("cluster.rekey", {
        uid: "0b0c0d0e-1111-4222-8333-444455556666",
        sign_key_arn: "arn:aws:kms:eu-central-1:123456789012:key/2b0c0d0e-1111-4222-8333-444455556666",
        spki: "MFkwEwYHKoZIzj0CAQ",
      }),
      facts("root", { quorum: 2, lock_row: "root" }),
      "Trust a new signing key for cluster 0b0c0d0e-1111-4222-8333-444455556666.",
    ),
    c(
      "cluster.unenrol",
      "cluster.unenrol",
      bodyText("cluster.unenrol", { uid: ["0b0c0d0e-1111-4222-8333-444455556666"], reason: "decommissioned" }, true),
      facts("standdown"),
      "Stop trusting the inside view of 1 cluster, now.",
    ),
    c(
      "chain.acknowledge",
      "chain.acknowledge",
      bodyText("chain.acknowledge", {
        fork: { profile: "full", run_ids: ["01J9Q3ZK2M7HX8ABCDEFGHJKMN", "01J9Q0AAAAAAAAAAAAAAAAAAAA"] },
        reason: "Two scanners ran during the migration",
      }),
      facts("quiet", { lock_row: "quiet" }),
      "Acknowledge one fork in the full run chain.",
    ),
    // distribution's release.adopt form, install.params and install.decommission.
    c(
      "release.adopt, distribution's form, below the floor",
      "release.adopt",
      bodyText("release.adopt", {
        version: "1.0.4",
        release_sha256: H("1"),
        kernel_sha256: H("2"),
        trust: {
          roots: H("3"),
          license_keys: H("4"),
          never_quiet: H("5"),
          defaults: H("6"),
          floors: H("7"),
          duties: H("8"),
        },
        seq: 7,
        root_serial: 1,
        counted_kids: ["wdr-0123456789abcdef"],
        capabilities_sha256: H("9"),
        capabilities_defend_sha256: H("a"),
        detection_sha256: H("b"),
        params_sha256: H("c"),
        derived_sha256: H("d"),
        trust_paths: Object.fromEntries(TRUST_PATH_FILES.map((f) => [f, H("e")])),
        capability_delta: ["- write s3:PutObject wardensec-state"],
        detection_delta: [],
        source_delta_sha256: H("f"),
        from: { version: "1.1.0", seq: 9, release_sha256: H("0") },
        rollback: true,
        below_floor: true,
      }),
      facts("root", { quorum: 2, lock_row: "release.adopt.below_floor" }),
      "Adopt Warden release 1.0.4.",
    ),
    c(
      "install.params",
      "install.params",
      bodyText("install.params", {
        release_sha256: H("1"),
        changes: [
          {
            stack: "hub",
            name: "AlertEmail",
            before_sha256: H("2"),
            after_sha256: H("3"),
            shown: "alarms@example.test",
            effect: "widens",
          },
        ],
        expires: null,
      }),
      facts("root", { quorum: 2, lock_row: "root" }),
      "Change install settings that widen what can change Warden.",
    ),
    // Install › Parameters: the clear value before is a fact the console carries, proven by the change's
    // before_sha256, and OwnerEmail's warrant says the old address is mailed.
    c(
      "install.params OwnerEmail with the value before",
      "install.params",
      bodyText("install.params", {
        release_sha256: H("1"),
        changes: [
          {
            stack: "hub",
            name: "OwnerEmail",
            before_sha256: sha("old@example.test"),
            after_sha256: sha("new@example.test"),
            shown: "new@example.test",
            effect: "widens",
          },
        ],
        expires: null,
      }),
      facts("root", { quorum: 2, lock_row: "root", before: ["old@example.test"] }),
      "Change install settings that widen what can change Warden.",
    ),
    c(
      "install.decommission",
      "install.decommission",
      bodyText("install.decommission", {
        release_sha256: H("1"),
        reason: "retire",
        not_before: "2026-10-20T09:00:00Z",
        expires: "2026-10-23T09:00:00Z",
      }),
      facts("root", { quorum: 2, lock_row: "install.decommission" }),
      "Remove this Warden install as an expected event. Removal runs only inside both signed bounds and the effective window. The removal window is determined after the required approvals, any Witness notice or hold, and the applicable lock.",
    ),
    // teach the baseline one value the learn step kept out.
    c(
      "baseline.accept",
      "baseline.accept",
      bodyText("baseline.accept", {
        principal_h: "0123456789abcdef0123456789abcdef",
        dimension: "network",
        value: "fedcba9876543210fedcba9876543210",
        cites: ["f/2bWkFqL7nR"],
        reason: "The new office network",
      }),
      facts("quiet", { lock_row: "quiet" }),
      "Teach Warden that this network is normal for 0123456789abcdef0123456789abcdef for 400 days.",
    ),
    // the case kinds.
    c(
      "case.close",
      "case.close",
      bodyText("case.close", {
        case_id: H("c"),
        case_sha256: H("d"),
        through: "2026-10-03T11:55:00Z",
        reason: "resolved",
      }),
      facts("quiet", { lock_row: "quiet" }),
      `Close case ${H("c")} as seen up to 3 October 2026; anything recorded later opens it again.`,
    ),
    c(
      "case.downgrade",
      "case.downgrade",
      bodyText("case.downgrade", {
        case_id: H("c"),
        case_sha256: H("d"),
        through: "2026-10-03T11:55:00Z",
        reason: "false_positive",
      }),
      facts("quiet", { lock_row: "quiet" }),
      `Lower case ${H("c")} to suspected as seen up to 3 October 2026; a sign recorded later can raise it again.`,
    ),
    // the Proof kinds: a stolen-key test run's order as the console drafts it (console/authority/proof-forms.ts).
    c(
      "proof.order",
      "proof.order",
      proofOrder,
      facts("defend", { lock_row: "defend.order" }),
      "Allow test run r7k2m9qa in 1 account from 4 October 2026 to 5 October 2026: a role made for the run carries out the script whose hash is below, reads the names of the account's IAM users, roles and policies, and creates throwaway users, keys and roles under its own path, none able to do anything, for your standing orders to act on; its calls are recorded in CloudTrail and cannot be taken back, and nothing becomes public unless you sign that separately.",
    ),
    c(
      "proof.seal",
      "proof.seal",
      proofSeal,
      facts("loud"),
      "Sign the statement of the test run ordered at record 41: once signed, it cannot be changed.",
      statement,
      [proofOrder],
    ),
    c(
      "proof.publish",
      "proof.publish",
      bodyText("proof.publish", {
        note: PROOF_RECORD_NOTE,
        created: "2026-10-05T10:00:00Z",
        sign_by: "2026-10-05T10:15:00Z",
        ref: { seq: 42, body_sha256: sha(proofSeal) },
        statement_sha256: sha(statement),
        level: "public",
      }),
      facts("access", { lock_row: "access" }),
      "Publish the statement signed at record 42 to Warden's public log (public): anyone can then read its results, the domain it names and its date, and check its signature; the file also carries the signed order and statement records in full: your AWS account id, Region, install id, approvers' ids, signing host and note; it can be taken back later, but copies already made cannot.",
      statement,
      [proofOrder, proofSeal],
    ),
    c(
      "proof.end",
      "proof.end",
      bodyText("proof.end", { ref: { seq: 41, body_sha256: H("3") } }, true),
      facts("restraint"),
      "End the test run ordered at record 41, now.",
    ),
    c(
      "proof.withdraw",
      "proof.withdraw",
      bodyText(
        "proof.withdraw",
        { note: PROOF_RECORD_NOTE, ref: { seq: 43, body_sha256: H("3") }, reason: "superseded" },
        true,
      ),
      facts("restraint"),
      "Take back the publication at record 43: its public page says so once this is sent to the log.",
    ),
  ];
}
